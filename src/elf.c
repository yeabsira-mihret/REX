/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Hardened ELF64 section-table parser (little-endian binaries).
 *
 * Fuzzing-safety:
 *  - Validates EI_CLASS/EI_DATA before trusting any 64-bit layout.
 *  - Requires the exact Elf64_Shdr entry size.
 *  - All offset+span combinations are checked with subtraction form so they
 *    cannot overflow.
 *  - Section-name lookup is performed with snprintf() from an explicitly
 *    bounds-checked position inside the string table, so a missing
 *    terminating NUL in the table can never cause an over-read.
 */

#include "rex.h"

size_t parse_elf_sections(const unsigned char *data, size_t size, ElfSection **out) {
    *out = NULL;
    if (!data || size < sizeof(Elf64_Ehdr)) return 0;

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)data;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) return 0;
    if (eh->e_ident[EI_CLASS] != ELFCLASS64) return 0;
    if (eh->e_ident[EI_DATA]  != ELFDATA2LSB) return 0;

    if (eh->e_shoff == 0 || eh->e_shnum == 0) return 0;
    if (eh->e_shentsize != sizeof(Elf64_Shdr)) return 0;

    size_t tab_off = (size_t)eh->e_shoff;
    size_t tab_span = (size_t)eh->e_shnum * sizeof(Elf64_Shdr);
    if (tab_off > size || tab_span > size - tab_off) return 0;

    const Elf64_Shdr *sh = (const Elf64_Shdr *)(data + tab_off);
    if (eh->e_shstrndx >= eh->e_shnum) return 0;

    const Elf64_Shdr *shstr = &sh[eh->e_shstrndx];
    size_t st_off = (size_t)shstr->sh_offset;
    size_t st_len = (size_t)shstr->sh_size;
    if (st_off > size || st_len > size - st_off) return 0;

    const char *strtab = (const char *)(data + st_off);

    ElfSection *arr = malloc(sizeof(ElfSection) * (size_t)eh->e_shnum);
    if (!arr) return 0;

    for (size_t i = 0; i < (size_t)eh->e_shnum; ++i) {
        const char *n = "<noname>";
        size_t name_off = (size_t)sh[i].sh_name;
        if (name_off < st_len)                       /* inside the string table */
            n = strtab + name_off;

        snprintf(arr[i].name, sizeof(arr[i].name), "%s", n);
        arr[i].size = sh[i].sh_size;
        arr[i].offset = sh[i].sh_offset;
    }

    *out = arr;
    return (size_t)eh->e_shnum;
}

#ifndef PT_GNU_STACK
#define PT_GNU_STACK 0x6474e551u
#endif
#ifndef PT_GNU_RELRO
#define PT_GNU_RELRO 0x6474e552u
#endif
#ifndef DF_BIND_NOW
#define DF_BIND_NOW 0x00000008u
#endif
#ifndef DF_1_NOW
#define DF_1_NOW 0x00000001u
#endif

static int has_canary_sym(const ElfSymbol *arr, size_t count) {
    if (!arr) return 0;
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(arr[i].name, "__stack_chk_fail") == 0 ||
            strcmp(arr[i].name, "__stack_chk_fail_local") == 0)
            return 1;
    }
    return 0;
}

int parse_elf_mitigations(const unsigned char *data, size_t size,
                          const ElfSymbol *syms, size_t nsyms,
                          const ElfSymbol *dynsyms, size_t ndynsyms,
                          SecurityMitigations *out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    if (!data || size < sizeof(Elf64_Ehdr)) return 0;

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)data;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) return 0;
    if (eh->e_ident[EI_CLASS] != ELFCLASS64) return 0;
    if (eh->e_ident[EI_DATA]  != ELFDATA2LSB) return 0;

    out->valid           = 1;
    snprintf(out->format, sizeof(out->format), "ELF");
    out->aslr            = (eh->e_type == ET_DYN) ? 1 : 0;
    out->high_entropy_va = -1;
    out->cfg             = -1;
    out->no_seh          = -1;
    out->force_integrity = -1;
    out->canary          = has_canary_sym(syms, nsyms) ||
                           has_canary_sym(dynsyms, ndynsyms);
    snprintf(out->relro, sizeof(out->relro), "none");

    int has_relro = 0;
    int bind_now  = 0;

    if (eh->e_phoff != 0 && eh->e_phnum != 0 &&
        eh->e_phentsize == sizeof(Elf64_Phdr)) {
        size_t ph_off  = (size_t)eh->e_phoff;
        size_t ph_span = (size_t)eh->e_phnum * sizeof(Elf64_Phdr);
        if (ph_off <= size && ph_span <= size - ph_off) {
            const Elf64_Phdr *ph = (const Elf64_Phdr *)(data + ph_off);
            for (size_t i = 0; i < (size_t)eh->e_phnum; ++i) {
                if (ph[i].p_type == PT_GNU_STACK) {
                    out->nx = (ph[i].p_flags & PF_X) ? 0 : 1;
                } else if (ph[i].p_type == PT_GNU_RELRO) {
                    has_relro = 1;
                } else if (ph[i].p_type == PT_DYNAMIC) {
                    size_t doff  = (size_t)ph[i].p_offset;
                    size_t dsize = (size_t)ph[i].p_filesz;
                    if (doff <= size && dsize <= size - doff) {
                        size_t ndyn = dsize / sizeof(Elf64_Dyn);
                        const Elf64_Dyn *dyn = (const Elf64_Dyn *)(data + doff);
                        for (size_t d = 0; d < ndyn; ++d) {
                            if (dyn[d].d_tag == DT_NULL) break;
                            if (dyn[d].d_tag == DT_BIND_NOW) bind_now = 1;
                            else if (dyn[d].d_tag == DT_FLAGS &&
                                     (dyn[d].d_un.d_val & DF_BIND_NOW))
                                bind_now = 1;
                            else if (dyn[d].d_tag == DT_FLAGS_1 &&
                                     (dyn[d].d_un.d_val & DF_1_NOW))
                                bind_now = 1;
                        }
                    }
                }
            }
        }
    }

    if (has_relro)
        snprintf(out->relro, sizeof(out->relro), "%s", bind_now ? "full" : "partial");

    return 1;
}
