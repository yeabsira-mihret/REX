/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


#ifndef REX_H
#define REX_H

/* Project version (single source of truth for rex_core output). */
#define REX_VERSION "2.0.0"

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
#include <elf.h>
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
typedef struct { unsigned int key; int score; size_t offset; char preview[128]; } XorCand;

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
