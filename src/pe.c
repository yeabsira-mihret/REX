/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


/*
 * Hardened PE section-table parser.
 *
 * Design notes (fuzzing-safe):
 *  - All multi-byte fields are read through explicit little-endian byte
 *    readers (rd16/rd32) so no alignment assumptions are made.
 *  - Every offset consumed is bounds-checked against the buffer BEFORE use;
 *    multiplications are safe because nsec <= 65535 and the section header
 *    stride is fixed at 40 bytes.
 *  - Allocation results are checked; *out is always initialized (NULL when
 *    the file is rejected) so callers can free unconditionally.
 */

#include "rex.h"

static uint16_t rd16(const unsigned char *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

size_t parse_pe_sections(const unsigned char *data, size_t size, PeSection **out) {
    *out = NULL;
    if (!data || size < 64) return 0;                 /* DOS header minimal span */

    if (rd16(data) != 0x5A4D) return 0;               /* "MZ" */

    uint32_t nt_off_u32 = rd32(data + 60);            /* e_lfanew */
    size_t nt_off = (size_t)nt_off_u32;
    if (nt_off == 0 || nt_off + 4 > size) return 0;   /* nt_off <= size so no overflow */

    if (rd32(data + nt_off) != 0x00004550) return 0;  /* "PE\0\0" */

    size_t coff = nt_off + 4;
    if (coff + 20 > size) return 0;                   /* COFF file header span */

    uint16_t nsec   = rd16(data + coff + 2);          /* NumberOfSections */
    uint16_t optsz  = rd16(data + coff + 16);         /* SizeOfOptionalHeader */

    size_t sect_off = coff + 20 + (size_t)optsz;
    size_t sect_span = (size_t)nsec * 40;             /* fixed 40-byte section entries */
    if ((size_t)nsec == 0 || sect_off > size || sect_span > size - sect_off) return 0;

    PeSection *arr = malloc(sizeof(PeSection) * (size_t)nsec);
    if (!arr) return 0;

    for (size_t i = 0; i < (size_t)nsec; ++i) {
        const unsigned char *sh = data + sect_off + i * 40;
        memcpy(arr[i].name, sh, 8);
        arr[i].name[8] = '\0';                        /* handles non-NUL-padded names */
        arr[i].raw_size = rd32(sh + 16);              /* SizeOfRawData */
        arr[i].raw_ptr  = rd32(sh + 20);              /* PointerToRawData */
    }

    *out = arr;
    return (size_t)nsec;
}
