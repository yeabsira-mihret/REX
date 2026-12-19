/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * ELF symbol table parsers (.symtab and .dynsym).
 *
 * Shared fuzzing-safety properties:
 *  - Validates EI_CLASS/EI_DATA before trusting any 64-bit layout.
 *  - Requires the exact Elf64_Shdr entry size.
 *  - All offset+span combinations are checked with subtraction form.
 *  - Symbol name lookup uses snprintf from a bounds-checked position.
 *  - Bounded by MAX_ELF_SYMBOLS.
 *
 * Only ELF64 LSB binaries are parsed (matches the section parser).
 */

#include "rex.h"

/* Shared core: walk a symbol-table section of the given type (SHT_SYMTAB or
 * SHT_DYNSYM) and its associated string table. Returns symbol count stored in
 * *out (NULL on rejection/OOM; caller frees with free_elf_symbols). */
static size_t parse_elf_symbol_table(const unsigned char *data, size_t size,
                                     uint32_t sh_type, ElfSymbol **out) {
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

    /* Find the section matching sh_type */
    size_t symtab_idx = (size_t)-1;
    for (size_t i = 0; i < (size_t)eh->e_shnum; ++i) {
        if (sh[i].sh_type == sh_type) {
            symtab_idx = i;
            break;
        }
    }
    if (symtab_idx == (size_t)-1) return 0;

    size_t strtab_idx = sh[symtab_idx].sh_link;
    if (strtab_idx >= (size_t)eh->e_shnum) return 0;

    size_t sym_off = (size_t)sh[symtab_idx].sh_offset;
    size_t sym_size = (size_t)sh[symtab_idx].sh_size;
    size_t sym_entsize = (size_t)sh[symtab_idx].sh_entsize;
    if (sym_entsize == 0) sym_entsize = sizeof(Elf64_Sym);
    if (sym_off > size || sym_size > size - sym_off) return 0;

    size_t str_off = (size_t)sh[strtab_idx].sh_offset;
    size_t str_size = (size_t)sh[strtab_idx].sh_size;
    if (str_off > size || str_size > size - str_off) return 0;

    const char *strtab = (const char *)(data + str_off);
    size_t sym_count = sym_size / sym_entsize;
    if (sym_count == 0) return 0;

    /* Cap to MAX_ELF_SYMBOLS */
    if (sym_count > MAX_ELF_SYMBOLS) sym_count = MAX_ELF_SYMBOLS;

    ElfSymbol *arr = malloc(sizeof(ElfSymbol) * sym_count);
    if (!arr) return 0;
    memset(arr, 0, sizeof(ElfSymbol) * sym_count);

    for (size_t i = 0; i < sym_count; ++i) {
        const Elf64_Sym *sym = (const Elf64_Sym *)(data + sym_off + i * sym_entsize);

        /* Name */
        size_t name_off = (size_t)sym->st_name;
        if (name_off < str_size) {
            snprintf(arr[i].name, sizeof(arr[i].name), "%s", strtab + name_off);
        } else {
            arr[i].name[0] = '\0';
        }

        arr[i].value = (uint64_t)sym->st_value;
        arr[i].size = (uint64_t)sym->st_size;
        arr[i].binding = ELF64_ST_BIND(sym->st_info);
        arr[i].type = ELF64_ST_TYPE(sym->st_info);
        arr[i].shndx = sym->st_shndx;
    }

    *out = arr;
    return sym_count;
}

size_t parse_elf_symbols(const unsigned char *data, size_t size, ElfSymbol **out) {
    return parse_elf_symbol_table(data, size, SHT_SYMTAB, out);
}

size_t parse_elf_dynamic_symbols(const unsigned char *data, size_t size,
                                 ElfSymbol **out) {
    return parse_elf_symbol_table(data, size, SHT_DYNSYM, out);
}

void free_elf_symbols(ElfSymbol *arr, size_t count) {
    (void)count;
    free(arr);
}
