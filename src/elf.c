#include "rex.h"

size_t parse_elf_sections(const unsigned char *data, size_t size, ElfSection **out) {
    if (size < sizeof(Elf64_Ehdr)) return 0;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr*)data;
    if (!(eh->e_ident[0]==0x7f && eh->e_ident[1]=='E' && eh->e_ident[2]=='L' && eh->e_ident[3]=='F')) return 0;
    if (eh->e_shoff == 0 || eh->e_shnum == 0) return 0;
    if ((size_t)eh->e_shoff + (size_t)eh->e_shnum * eh->e_shentsize > size) return 0;

    const Elf64_Shdr *sh = (const Elf64_Shdr*)(data + eh->e_shoff);
    if (eh->e_shstrndx >= eh->e_shnum) return 0;
    const Elf64_Shdr *shstr = &sh[eh->e_shstrndx];
    if (shstr->sh_offset + shstr->sh_size > size) return 0;

    const char *strtab = (const char*)(data + shstr->sh_offset);
    ElfSection *arr = malloc(sizeof(ElfSection) * eh->e_shnum);

    for (int i = 0; i < eh->e_shnum; ++i) {
        const char *n = "<noname>";
        if (sh[i].sh_name < shstr->sh_size) n = strtab + sh[i].sh_name;
        strncpy(arr[i].name, n, sizeof(arr[i].name)-1);
        arr[i].name[sizeof(arr[i].name)-1] = '\0';
        arr[i].size = sh[i].sh_size;
        arr[i].offset = sh[i].sh_offset;
    }
    *out = arr;
    return eh->e_shnum;
}
