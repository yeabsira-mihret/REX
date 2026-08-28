#ifndef REX_WIN_ELF_TYPES_H
#define REX_WIN_ELF_TYPES_H

/*
 * Minimal ELF64 definitions for Windows hosts, where <elf.h> is unavailable.
 * Field order/sizes mirror glibc's <elf.h> byte-for-byte; only what rex's
 * parsers touch is declared here.
 */

#include <stdint.h>

typedef uint16_t Elf64_Half;
typedef uint64_t Elf64_Xword;
typedef uint64_t Elf64_Off;
typedef uint64_t Elf64_Addr;

#define EI_CLASS   4
#define EI_DATA    5
#define SELFMAG    4
#define ELFMAG     "\177ELF"
#define ELFCLASS64 2
#define ELFDATA2LSB 1

typedef struct {
    unsigned char e_ident[16];
    uint16_t      e_type;
    uint16_t      e_machine;
    uint32_t      e_version;
    Elf64_Addr    e_entry;
    Elf64_Off     e_phoff;
    Elf64_Off     e_shoff;
    uint32_t      e_flags;
    uint16_t      e_ehsize;
    uint16_t      e_phentsize;
    uint16_t      e_phnum;
    uint16_t      e_shentsize;
    uint16_t      e_shnum;
    uint16_t      e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t     sh_name;
    uint32_t     sh_type;
    Elf64_Xword  sh_flags;
    Elf64_Addr   sh_addr;
    Elf64_Off    sh_offset;
    Elf64_Xword  sh_size;
    uint32_t     sh_link;
    uint32_t     sh_info;
    Elf64_Xword  sh_addralign;
    Elf64_Xword  sh_entsize;
} Elf64_Shdr;

#endif /* REX_WIN_ELF_TYPES_H */
