/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


#ifndef REX_H
#define REX_H

/* Project version (single source of truth for rex_core output). */
#define REX_VERSION "2.1.1"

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

/* Types */
typedef struct { size_t offset; double entropy; } EntWindow;
typedef struct { char name[128]; uint64_t size; uint64_t offset; } ElfSection;
typedef struct { char name[9]; uint32_t raw_size; uint32_t raw_ptr; } PeSection;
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
