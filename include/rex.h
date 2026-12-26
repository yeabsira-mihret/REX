/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


#ifndef REX_H
#define REX_H

/* Project version (single source of truth for rex_core output). */
#define REX_VERSION "2.2.0"

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <math.h>
#include <errno.h>
#include <openssl/sha.h>
#include <inttypes.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include "elf_types_win32.h"      /* <elf.h> is unavailable on MinGW hosts */
#else
#include <elf.h>
#endif
#include "pe.h"
#ifdef WITH_CAPSTONE
#include <capstone/capstone.h>
#endif
#ifdef WITH_YARA
#include <yara.h>
#endif

/* Configuration */
#define MIN_STR_LEN 4
#define WIN_SIZE 1024
#define WIN_STEP (WIN_SIZE/2)
#define MAX_JSON_STRINGS 200
#define MAX_JSON_UTF16 100
#define XOR_TOP 5
#define XOR_PREVIEW_MAX 64          /* characters kept in XorCand.preview    */

/* PE import/export table walking limits (also harden fuzzing) */
#define MAX_PE_IMPORT_DLLS 64       /* imported DLLs walked                  */
#define MAX_PE_IMPORT_FUNCS 128     /* per-DLL import entries                */
#define MAX_PE_EXPORTS 512          /* exported names                        */

/* Indicator-of-interest extraction */
#define MAX_JSON_INDICATORS 100     /* cap on emitted Indicators entries   */
#define IOC_SCAN_LIMIT 50000        /* max input strings scanned          */

/* Optional disassembly */
#define DISASM_LEN 256              /* bytes fed to Capstone              */
#define DISASM_BUF 16384            /* rendered-text buffer size          */

/* ELF symbol table walking limits */
#define MAX_ELF_SYMBOLS 1024        /* max symbols emitted                */

/* Embedded file carving limits */
#define MAX_EMBEDDED_FILES 32       /* max embedded blobs reported        */
#define CARVE_MIN_SIZE 64           /* minimum blob size to report        */

/* Function identification limits */
#define MAX_FUNCTION_HINTS 512      /* max function hints emitted         */

/* Types */
typedef struct { size_t offset; double entropy; } EntWindow;
typedef struct { char name[128]; uint64_t size; uint64_t offset; } ElfSection;
typedef struct {
    char             name[9];     /* NUL-terminated section name       */
    uint32_t         raw_size;    /* SizeOfRawData                     */
    uint32_t         raw_ptr;     /* PointerToRawData                  */
    uint32_t         virt_size;   /* Misc.VirtualSize                  */
    uint32_t         virt_addr;   /* VirtualAddress                    */
    uint32_t         chars;       /* Characteristics flags             */
    char             flags[64];   /* decoded flags (CODE/READ/WRITE..) */
} PeSection;
typedef struct { unsigned int key; int score; size_t offset; char preview[XOR_PREVIEW_MAX + 1]; } XorCand;

/* PE import/export records (populated by parse_pe_imports/parse_pe_exports) */
typedef struct {
    char    dll[80];        /* imported module name (NUL-terminated)      */
    char  **funcs;          /* heap array of function-name strings        */
    size_t  func_count;     /* number of entries in funcs                 */
} PeImportDll;

typedef struct {
    char    *name;          /* exported symbol name (heap, may be NULL)   */
    uint16_t ordinal;       /* adjusted ordinal (base included)           */
    uint32_t rva;           /* address (RVA) of the exported function     */
} PeExport;

/* PE header summary (populated by parse_pe_header) */
typedef struct {
    uint16_t machine;       /* COFF machine type (IMAGE_FILE_MACHINE_*)  */
    uint32_t timestamp;     /* TimeDateStamp                             */
    uint16_t characteristics; /* COFF characteristics flags              */
    uint16_t magic;         /* optional-header magic (0x10b=PE32, 0x20b=PE32+) */
    uint32_t entry_point;   /* AddressOfEntryPoint (RVA)                 */
    uint64_t image_base;    /* ImageBase                                 */
    uint32_t section_alignment;  /* SectionAlignment                        */
    uint32_t file_alignment;     /* FileAlignment                           */
    uint32_t size_of_image;    /* SizeOfImage                             */
    uint16_t subsystem;        /* Subsystem (2=GUI, 3=CUI, etc.)          */
    char     machine_str[16];  /* decoded machine name                      */
    char     subsystem_str[16]; /* decoded subsystem name                  */
} PeHeader;

/* Parse PE header (DOS + COFF + optional header summary). Returns 1 on
 * success, 0 on rejection. *out is zeroed on failure. */
int parse_pe_header(const unsigned char *data, size_t size, PeHeader *out);

/* Binary security mitigations summary (PE DllCharacteristics / ELF hardening). */
typedef struct {
    int      valid;             /* 1 when headers parsed cleanly            */
    char     format[8];         /* "PE" or "ELF"                            */
    int      aslr;              /* PE: DYNAMIC_BASE; ELF: ET_DYN (PIE)      */
    int      nx;                /* PE: NX_COMPAT; ELF: non-exec GNU_STACK   */
    int      high_entropy_va;   /* PE: HIGH_ENTROPY_VA (-1 for ELF)         */
    int      cfg;               /* PE: GUARD_CF (-1 for ELF)                */
    int      no_seh;            /* PE: NO_SEH (-1 for ELF)                  */
    int      force_integrity;   /* PE: FORCE_INTEGRITY (-1 for ELF)         */
    int      canary;            /* ELF: __stack_chk_fail symbol present     */
    char     relro[16];         /* ELF: "full"/"partial"/"none"; PE: "n/a"  */
    uint16_t dll_chars;         /* PE raw DllCharacteristics (0 for ELF)    */
} SecurityMitigations;

int parse_pe_mitigations(const unsigned char *data, size_t size,
                         SecurityMitigations *out);

/* ELF dynamic symbol record (populated by parse_elf_symbols) */
typedef struct {
    char     name[256];     /* symbol name (NUL-terminated)               */
    uint64_t value;         /* symbol value/address                       */
    uint64_t size;          /* symbol size in bytes                       */
    unsigned char binding;  /* STB_LOCAL/GLOBAL/WEAK                      */
    unsigned char type;     /* STT_NOTYPE/OBJECT/FUNC/SECTION/FILE        */
    uint16_t    shndx;      /* section index                              */
} ElfSymbol;

/* Embedded file/blob carving record (populated by carve_embedded_files) */
typedef struct {
    size_t   offset;        /* file offset where blob starts              */
    size_t   size;          /* detected blob size in bytes                */
    double   entropy;       /* Shannon entropy of the blob                */
    char     type[64];      /* detected type (PE/ELF/ZIP/PDF/PNG/etc)    */
    char     description[128]; /* human-readable description              */
} EmbeddedFile;

/* Function identification hint (populated by identify_functions) */
typedef struct {
    uint64_t offset;        /* file offset of detected function start     */
    size_t   size;          /* estimated size in bytes (0 = unknown)      */
    double   confidence;    /* 0..1 confidence score                      */
    char     type[32];      /* "prologue", "call-ref", etc.               */
    char     arch[16];      /* "x86", "x64"                               */
} FunctionHint;

/* Function declarations */
unsigned char *read_file(const char *path, size_t *out_size);
void sha256_hex(const unsigned char *data, size_t size, char out[65]);
double shannon_entropy(const unsigned char *data, size_t size);
EntWindow *sliding_entropy(const unsigned char *data, size_t size, size_t win, size_t *out_count);

char **extract_ascii(const unsigned char *data, size_t size, size_t *out_count);
char **extract_utf16le(const unsigned char *data, size_t size, size_t *out_count);

int looks_like_ipv4(const char *s);
int looks_like_url(const char *s);
int looks_like_path(const char *s);
int looks_like_api(const char *s);

/* Scan extracted strings with the heuristics above and return tagged
 * indicators ("[url] ...", "[ipv4] ...", "[path] ...", "[api] ..."),
 * deduplicated and capped at MAX_JSON_INDICATORS. Caller frees. */
size_t collect_ioc_strings(char **strings, size_t count, char ***out_indicators);

void detect_type(const unsigned char *data, size_t size, char *type, char *detail);

size_t parse_elf_sections(const unsigned char *data, size_t size, ElfSection **out);
size_t parse_pe_sections(const unsigned char *data, size_t size, PeSection **out);

/* Walk the PE import directory. Returns the number of imported DLLs stored
 * in *out (NULL on rejection/OOM; caller frees with free_pe_imports).
 * Bounded by MAX_PE_IMPORT_DLLS / MAX_PE_IMPORT_FUNCS. Ordinal-only thunks
 * are reported as "#<ordinal>" strings. */
size_t parse_pe_imports(const unsigned char *data, size_t size, PeImportDll **out);

/* Walk the PE export directory. On success stores the module self-name in
 * *out_module (may be NULL if unnamed) and the by-name export list in *out;
 * returns the entry count (callers free with free_pe_exports). */
size_t parse_pe_exports(const unsigned char *data, size_t size,
                        char **out_module, PeExport **out);
void free_pe_imports(PeImportDll *arr, size_t count);
void free_pe_exports(char *module, PeExport *arr, size_t count);

XorCand *xor_detect_top(const unsigned char *data, size_t size, size_t *out_count);

/* Parse ELF symbol table (.symtab + associated strtab). Returns symbol count
 * stored in *out (NULL on rejection/OOM; caller frees with free_elf_symbols).
 * Bounded by MAX_ELF_SYMBOLS. Only ELF64 LSB binaries are parsed. */
size_t parse_elf_symbols(const unsigned char *data, size_t size, ElfSymbol **out);

/* Parse ELF dynamic symbol table (.dynsym + associated .dynstr). Returns
 * symbol count stored in *out (NULL on rejection/OOM; caller frees with
 * free_elf_symbols). Bounded by MAX_ELF_SYMBOLS. Only ELF64 LSB binaries are
 * parsed. */
size_t parse_elf_dynamic_symbols(const unsigned char *data, size_t size,
                                 ElfSymbol **out);
void free_elf_symbols(ElfSymbol *arr, size_t count);

int parse_elf_mitigations(const unsigned char *data, size_t size,
                          const ElfSymbol *syms, size_t nsyms,
                          const ElfSymbol *dynsyms, size_t ndynsyms,
                          SecurityMitigations *out);

/* Carve embedded files/blobs from high-entropy windows. Detects nested PE/ELF,
 * ZIP, PDF, PNG, JPEG, GIF by magic bytes. Returns count stored in *out
 * (NULL on OOM; caller frees with free_embedded_files). */
size_t carve_embedded_files(const unsigned char *data, size_t size,
                            EmbeddedFile **out);
void free_embedded_files(EmbeddedFile *arr, size_t count);

/* Identify function boundaries via prologue scanning (x86/x64). Returns hint
 * count stored in *out (NULL on OOM; caller frees with free_function_hints). */
size_t identify_functions(const unsigned char *data, size_t size,
                          const char *ftype, FunctionHint **out);
void free_function_hints(FunctionHint *arr, size_t count);

/* Obfuscation / encryption type heuristic detection (probabilistic) */
typedef struct {
    char type[64];
    double confidence; /* 0..1 */
    char signals[8][128];
    size_t signal_count;
} ObfResult;

ObfResult detect_obfuscation(const unsigned char *data, size_t size,
                             const char *ftype,
                             double entropy_file,
                             size_t ascii_count,
                             size_t utf16_count,
                             size_t xor_count);

void json_escape_and_print(const char *s);


#ifdef WITH_CAPSTONE
int try_disasm_entry(const unsigned char *data, size_t size, char *outbuf, size_t outlen);
#endif
#ifdef WITH_YARA
/* Runs compiled rules against an in-memory buffer.
 * Returns 1 after a successful scan (*out_text = report text; empty when no
 * matches) or 0 on failure (*out_text carries a "* yara: ..." message). */
int run_yara_rules(const char *rules_path, const unsigned char *data, size_t size, char **out_text);
#endif

#endif
