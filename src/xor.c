/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


#include "rex.h"

static int printable_score(const unsigned char *buf, size_t len) {
    int score = 0, consec = 0;
    for (size_t i = 0; i < len; ++i) {
        if (isprint(buf[i])) { 
            consec++; 
            score += consec; 
        } else consec = 0;
    }
    return score;
}

XorCand *xor_detect_top(const unsigned char *data, size_t size, size_t *out_count) {
    size_t step = WIN_STEP ? WIN_STEP : 512;
    XorCand *best = calloc(256, sizeof(XorCand));
    for (unsigned int k = 0; k < 256; ++k) {
        best[k].key = k; best[k].score = 0; best[k].offset = 0; best[k].preview[0] = '\0';
    }

    for (size_t off = 0; off + WIN_SIZE <= size; off += step) {
        const unsigned char *blk = data + off;
        for (unsigned int k = 1; k < 256; ++k) {
            unsigned char tmp[WIN_SIZE];
            for (size_t i = 0; i < WIN_SIZE; ++i) tmp[i] = blk[i] ^ (unsigned char)k;
            int sc = printable_score(tmp, WIN_SIZE);
            if (sc > best[k].score) {
                best[k].score = sc;
                best[k].offset = off;
                size_t p = 0, j = 0;
                while (j < WIN_SIZE && p < sizeof(best[k].preview)-1) {
                    if (isprint(tmp[j])) best[k].preview[p++] = tmp[j++];
                    else { if (p > 0) break; j++; }
                }
                best[k].preview[p] = '\0';
            }
        }
    }

    XorCand *cands = malloc(sizeof(XorCand) * XOR_TOP);
    for (int i = 0; i < XOR_TOP; ++i) cands[i].score = 0;
    for (unsigned int k = 1; k < 256; ++k) {
        for (int pos = 0; pos < XOR_TOP; ++pos) {
            if (best[k].score > cands[pos].score) {
                for (int s = XOR_TOP-1; s > pos; --s) cands[s] = cands[s-1];
                cands[pos] = best[k];
                break;
            }
        }
    }
    free(best);
    *out_count = XOR_TOP;
    return cands;
}
