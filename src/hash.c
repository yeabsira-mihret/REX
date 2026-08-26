/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */

#include "rex.h"

void sha256_hex(const unsigned char *data, size_t size, char out[65]) {
    unsigned char h[SHA256_DIGEST_LENGTH];
    SHA256(data, size, h);
    for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i)
        sprintf(out + i*2, "%02x", h[i]);
    out[64] = '\0';
}
