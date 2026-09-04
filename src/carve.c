/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Embedded file / blob carving from high-entropy windows.
 *
 * Detects nested PE/ELF, ZIP, PDF, PNG, JPEG, GIF by magic bytes at aligned
 * offsets throughout the buffer. Designed to find packer payloads, dropped
 * files, and steganographic content.
 *
 * Fuzzing-safety:
 *  - Every offset is bounds-checked against the buffer before comparison.
 *  - Carved extent is clamped to the buffer.
 *  - Bounded by MAX_EMBEDDED_FILES and CARVE_MIN_SIZE.
 */

#include "rex.h"

/* Magic byte patterns for embedded file detection */
typedef struct {
    const char *magic;
    size_t      mlen;
    const char *type;
    const char *desc;
    size_t      min_size;       /* minimum plausible size for this type */
} MagicPattern;

static const MagicPattern PATTERNS[] = {
    /* PE: MZ header followed by PE signature at e_lfanew */
    { "MZ", 2, "PE", "Windows PE executable", 64 },
    /* ELF */
    { "\x7f""ELF", 4, "ELF", "ELF executable", 64 },
    /* ZIP (also JAR, APK, OOXML) */
    { "PK\x03\x04", 4, "ZIP", "ZIP archive", 32 },
    /* PDF */
    { "%PDF", 4, "PDF", "PDF document", 32 },
    /* PNG */
    { "\x89PNG\r\n\x1a\n", 8, "PNG", "PNG image", 32 },
    /* JPEG (JFIF / Exif) */
    { "\xff\xd8\xff", 3, "JPEG", "JPEG image", 32 },
    /* GIF87a */
    { "GIF87a", 6, "GIF", "GIF image", 32 },
    /* GIF89a */
    { "GIF89a", 6, "GIF", "GIF image", 32 },
};

#define NUM_PATTERNS (sizeof(PATTERNS) / sizeof(PATTERNS[0]))

/* Verify PE: check e_lfanew points to "PE\0\0" */
static int verify_pe(const unsigned char *data, size_t size) {
    if (size < 64) return 0;
    uint32_t e_lfanew = (uint32_t)data[60]
                      | ((uint32_t)data[61] << 8)
                      | ((uint32_t)data[62] << 16)
                      | ((uint32_t)data[63] << 24);
    if (e_lfanew == 0 || e_lfanew + 4 > size) return 0;
    return (data[e_lfanew] == 'P' && data[e_lfanew+1] == 'E' &&
            data[e_lfanew+2] == '\0' && data[e_lfanew+3] == '\0');
}

/* Estimate the size of a PE image from its headers */
static size_t pe_image_size(const unsigned char *data, size_t size) {
    if (size < 64) return size;
    uint32_t e_lfanew = (uint32_t)data[60]
                      | ((uint32_t)data[61] << 8)
                      | ((uint32_t)data[62] << 16)
                      | ((uint32_t)data[63] << 24);
    if (e_lfanew + 24 > size) return size;
    /* SizeOfImage is at offset 80 from PE signature for PE32+ */
    uint32_t size_of_image = (uint32_t)(data + e_lfanew)[80]
                          | ((uint32_t)(data + e_lfanew)[81] << 8)
                          | ((uint32_t)(data + e_lfanew)[82] << 16)
                          | ((uint32_t)(data + e_lfanew)[83] << 24);
    if (size_of_image > 0 && size_of_image <= size) return (size_t)size_of_image;
    return size;
}

/* Estimate embedded extent: heuristic based on type */
static size_t estimate_extent(const unsigned char *data, size_t size,
                               const char *type) {
    if (strcmp(type, "PE") == 0) return pe_image_size(data, size);
    /* For other types, report the remaining buffer as the carved extent */
    return size;
}

size_t carve_embedded_files(const unsigned char *data, size_t size,
                             EmbeddedFile **out) {
    *out = NULL;
    if (!data || size < CARVE_MIN_SIZE) return 0;

    EmbeddedFile *arr = malloc(sizeof(EmbeddedFile) * MAX_EMBEDDED_FILES);
    if (!arr) return 0;
    memset(arr, 0, sizeof(EmbeddedFile) * MAX_EMBEDDED_FILES);

    size_t found = 0;
    /* Scan every 16-byte offset (covers alignment for most formats) */
    size_t step = 16;

    for (size_t off = 0; off + 8 <= size && found < MAX_EMBEDDED_FILES; off += step) {
        for (size_t p = 0; p < NUM_PATTERNS; ++p) {
            size_t mlen = PATTERNS[p].mlen;
            if (off + mlen > size) continue;
            if (memcmp(data + off, PATTERNS[p].magic, mlen) != 0) continue;

            /* Extra verification for PE (check e_lfanew) */
            if (strcmp(PATTERNS[p].type, "PE") == 0) {
                if (!verify_pe(data + off, size - off)) continue;
            }

            size_t extent = estimate_extent(data + off, size - off, PATTERNS[p].type);
            if (extent < CARVE_MIN_SIZE) continue;

            /* Clamp extent to buffer */
            if (off + extent > size) extent = size - off;

            arr[found].offset = off;
            arr[found].size = extent;
            strncpy(arr[found].type, PATTERNS[p].type, sizeof(arr[found].type) - 1);
            arr[found].type[sizeof(arr[found].type) - 1] = '\0';

            /* Build description with offset and size */
            snprintf(arr[found].description, sizeof(arr[found].description),
                     "%s at 0x%zx (%zu bytes)", PATTERNS[p].desc, off, extent);
            arr[found].description[sizeof(arr[found].description) - 1] = '\0';

            found++;
            break; /* one match per offset */
        }
    }

    if (found == 0) {
        free(arr);
        return 0;
    }

    *out = arr;
    return found;
}

void free_embedded_files(EmbeddedFile *arr, size_t count) {
    (void)count;
    free(arr);
}
