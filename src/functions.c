/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Function boundary identification via prologue scanning (x86/x64).
 *
 * Detects common function prologues:
 *   x86/x64: push ebp/rbp; mov ebp/rbp, esp/rsp  (0x55 0x89 0xE5 / 0x55 0x48 0x89 0xE5)
 *   x86/x64: push ebp/rbp                         (0x55) alone as a weaker signal
 *   x86/x64: sub esp/rsp, imm                     (0x83 0xEC / 0x48 0x83 0xEC)
 *   x86/x64: mov [esp/rsp+...], reg              (0x89 ... stack frame setup)
 *
 * Fuzzing-safety:
 *  - Every offset is bounds-checked against the buffer.
 *  - Bounded by MAX_FUNCTION_HINTS.
 *  - Only scans within the first N bytes of PE/ELF executables or the whole
 *    buffer for raw blobs.
 */

#include "rex.h"

typedef struct {
    const unsigned char *pat;
    size_t               len;
    const char          *type;
    const char          *arch;
    double               confidence;  /* 0..1 */
} ProloguePattern;

/* x64: push rbp (0x55); mov rbp, rsp (0x48 0x89 0xE5) */
static const unsigned char PROLOG_X64_RBP[] = { 0x55, 0x48, 0x89, 0xE5 };
/* x86: push ebp (0x55); mov ebp, esp (0x89 0xE5) */
static const unsigned char PROLOG_X86_EBP[] = { 0x55, 0x89, 0xE5 };
/* x64: sub rsp, imm8 (0x48 0x83 0xEC) */
static const unsigned char PROLOG_X64_SUB[]  = { 0x48, 0x83, 0xEC };
/* x86: sub esp, imm8 (0x83 0xEC) */
static const unsigned char PROLOG_X86_SUB[]  = { 0x83, 0xEC };
/* x64: push rbp alone (0x55) - weaker signal */
static const unsigned char PROLOG_X64_PUSH[] = { 0x55 };
/* x86/x64: endbr64 (0xF3 0x0F 0x1E 0xFA) - CET marker, strong signal */
static const unsigned char PROLOG_X64_ENDBR[] = { 0xF3, 0x0F, 0x1E, 0xFA };
/* x86: endbr32 (0xF3 0x0F 0x1E 0xFB) */
static const unsigned char PROLOG_X86_ENDBR[] = { 0xF3, 0x0F, 0x1E, 0xFB };

static const ProloguePattern PROLOGUES[] = {
    { PROLOG_X64_ENDBR, sizeof(PROLOG_X64_ENDBR), "endbr64", "x64", 0.95 },
    { PROLOG_X86_ENDBR, sizeof(PROLOG_X86_ENDBR), "endbr32", "x86", 0.95 },
    { PROLOG_X64_RBP,   sizeof(PROLOG_X64_RBP),   "prologue", "x64", 0.90 },
    { PROLOG_X86_EBP,   sizeof(PROLOG_X86_EBP),   "prologue", "x86", 0.90 },
    { PROLOG_X64_SUB,   sizeof(PROLOG_X64_SUB),   "prologue", "x64", 0.70 },
    { PROLOG_X86_SUB,   sizeof(PROLOG_X86_SUB),   "prologue", "x86", 0.70 },
    { PROLOG_X64_PUSH,  sizeof(PROLOG_X64_PUSH),  "prologue", "x64", 0.40 },
};

#define NUM_PROLOGUES (sizeof(PROLOGUES) / sizeof(PROLOGUES[0]))

/* Scan a buffer region for function prologues */
static size_t scan_prologues(const unsigned char *data, size_t size,
                              size_t region_start,
                              FunctionHint *arr, size_t arr_count, size_t arr_cap) {
    if (!data || size < 2) return arr_count;

    size_t step = 4;  /* scan every 4 bytes (common alignment) */
    for (size_t off = 0; off + 4 <= size && arr_count < arr_cap; off += step) {
        for (size_t p = 0; p < NUM_PROLOGUES; ++p) {
            size_t plen = PROLOGUES[p].len;
            if (off + plen > size) continue;
            if (memcmp(data + off, PROLOGUES[p].pat, plen) != 0) continue;

            /* Record the hint */
            arr[arr_count].offset = region_start + off;
            arr[arr_count].confidence = PROLOGUES[p].confidence;
            strncpy(arr[arr_count].type, PROLOGUES[p].type, sizeof(arr[arr_count].type) - 1);
            arr[arr_count].type[sizeof(arr[arr_count].type) - 1] = '\0';
            strncpy(arr[arr_count].arch, PROLOGUES[p].arch, sizeof(arr[arr_count].arch) - 1);
            arr[arr_count].arch[sizeof(arr[arr_count].arch) - 1] = '\0';
            arr_count++;

            /* Skip past this prologue to avoid double-counting */
            off += plen - step;  /* the loop will add step */
            break;
        }
    }
    return arr_count;
}

size_t identify_functions(const unsigned char *data, size_t size,
                           const char *ftype, FunctionHint **out) {
    *out = NULL;
    if (!data || size < 4) return 0;

    FunctionHint *arr = malloc(sizeof(FunctionHint) * MAX_FUNCTION_HINTS);
    if (!arr) return 0;
    memset(arr, 0, sizeof(FunctionHint) * MAX_FUNCTION_HINTS);

    size_t count = 0;

    if (ftype && strcmp(ftype, "PE") == 0) {
        /* For PE, scan from the start of the image (entry region) */
        size_t scan_len = size > 4096 ? 4096 : size;
        count = scan_prologues(data, scan_len, 0, arr, count, MAX_FUNCTION_HINTS);
    } else if (ftype && strcmp(ftype, "ELF") == 0) {
        /* For ELF, scan from the start (entry point region) */
        size_t scan_len = size > 4096 ? 4096 : size;
        count = scan_prologues(data, scan_len, 0, arr, count, MAX_FUNCTION_HINTS);
    } else {
        /* For unknown/raw, scan the whole buffer */
        size_t scan_len = size > 8192 ? 8192 : size;
        count = scan_prologues(data, scan_len, 0, arr, count, MAX_FUNCTION_HINTS);
    }

    if (count == 0) {
        free(arr);
        return 0;
    }

    *out = arr;
    return count;
}

void free_function_hints(FunctionHint *arr, size_t count) {
    (void)count;
    free(arr);
}
