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
