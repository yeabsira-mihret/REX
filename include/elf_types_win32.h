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

/* ELF symbol table entry */
typedef struct {
    uint32_t     st_name;
    unsigned char st_info;
    unsigned char st_other;
    uint16_t     st_shndx;
    Elf64_Addr   st_value;
    Elf64_Xword  st_size;
} Elf64_Sym;

/* Symbol binding/type macros */
#define ELF64_ST_BIND(info)    ((info) >> 4)
#define ELF64_ST_TYPE(info)    ((info) & 0xf)
#define ELF64_ST_INFO(bind, type) (((bind) << 4) + ((type) & 0xf))

/* Symbol bindings */
#define STB_LOCAL  0
#define STB_GLOBAL 1
#define STB_WEAK   2

/* Symbol types */
#define STT_NOTYPE  0
#define STT_OBJECT  1
#define STT_FUNC    2
#define STT_SECTION 3
#define STT_FILE    4

/* Special section indices */
#define SHN_UNDEF  0
#define SHN_ABS    0xfff1

/* Section types */
#define SHT_SYMTAB  2
#define SHT_STRTAB  3
#define SHT_DYNSYM  11   /* 0xB: dynamic symbol table */

/* Object types */
#define ET_EXEC     2
#define ET_DYN      3

/* Program header entry */
typedef struct {
    uint32_t     p_type;
    uint32_t     p_flags;
    Elf64_Off    p_offset;
    Elf64_Addr   p_vaddr;
    Elf64_Addr   p_paddr;
    Elf64_Xword  p_filesz;
    Elf64_Xword  p_memsz;
    Elf64_Xword  p_align;
} Elf64_Phdr;

#define PT_DYNAMIC   2
#define PT_GNU_STACK 0x6474e551u
#define PT_GNU_RELRO 0x6474e552u

#define PF_X         0x1u

/* Dynamic section entry */
typedef struct {
    int64_t      d_tag;
    union {
        Elf64_Xword d_val;
        Elf64_Addr  d_ptr;
    } d_un;
} Elf64_Dyn;

#define DT_NULL      0
#define DT_BIND_NOW  24
#define DT_FLAGS     30
#define DT_FLAGS_1   0x6ffffffbu

#define DF_BIND_NOW  0x00000008u
#define DF_1_NOW     0x00000001u

#endif /* REX_WIN_ELF_TYPES_H */
