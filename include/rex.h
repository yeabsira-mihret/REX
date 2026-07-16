#ifndef REX_H
#define REX_H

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
int run_yara_rules(const char *rules_path, const char *target, char **out_text);
#endif

#endif
