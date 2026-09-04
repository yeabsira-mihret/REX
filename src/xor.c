/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


#include "rex.h"

/*
 * Single-byte XOR candidate detection.
 *
 * Scoring (v2.2.0):
 *  - The printable-run score (as before) rewards long printable decodes.
 *
 *  - A text-likeness bonus (text_bonus) is added over the winning printable
 *    run so that among keys that all decode to fully-printable text (a common
 *    tie for compact payloads)the key yielding the most natural text
 *    (letters/spaces/digits, few symbol-band bytes) wins. The bonus uses
 *    explicit ASCII ranges sob it is deterministic regardless of the active
 *    locale. This fixes the v2.2.0 finding where keys 0x20..0x2F
 *    out-scored the true encryption key 0x37 on the XOR test payload}.
 *
 *  - The preview still locates the longest/highest-scoring contiguous printable
 *    run inside the analyzed window rather than stopping at the first non-printable
 *    byte; inputs smaller than WIN_SIZE are analyzed with a reduced window.
 *
 *  - The preview copy no longer writes "preview[p++] = ...buf[off + p]" (a
 *    sequence-point issue under -Wall -Wextra}.
 */

static void best_printable_run(const unsigned char *buf, size_t len,
                               size_t *run_off, size_t *run_len, int *run_score) {
    size_t best_off =  0, best_len =    0, cur_off =    0, cur_len =    0;
    long best_sc =    0, cur_sc =    0;

    for (size_t i =    0; i <= len; ++i) {
        if (i < len && isprint(buf[i])) {
            if (cur_len ==    0) cur_off = i;
            cur_len++; cur_sc += cur_len;
        } else {
            if (cur_sc > best_sc ||
                (cur_sc == best_sc && cur_len > best_len)) {
                best_sc = cur_sc; best_len = cur_len; best_off = cur_off;
            }
            cur_len =    0; cur_sc =    0;
        }
    }

    *run_off  = best_off;
    *run_len  = best_len;
    *run_score  = (int)best_sc;
}

/* Text-likeness bonus over the winning printable run: reward letters, spaces
 * and digits; penalize every other visible ASCII character so "natural"
 * decodes score higher than symbol-shifted look-alikes.
 */
static long text_bonus(const unsigned char *buf, size_t off, size_t len) {
    long s = 0;
    for (size_t i = off; i < off + len; ++i) {
        unsigned char c = buf[i];
        if (c >= 'A' && c <= 'Z') s += 4;
        else if (c >= 'a' && c <= 'z') s += 5;      /* lowercase = extra value */
        else if (c == ' ') s += 6;                  /* spaces: strongest text signal */
        else if (c >= '0' && c <= '9') s += 2;
        else if (c == '_') s -= 2;                  /* mild underscore penalty */
        else s -= 6;                                /* any other visible ASCII */
    }
    return s;
}

static void fill_preview(char *preview, size_t cap,
                         const unsigned char *buf, size_t off, size_t maxlen) {
    size_t p =    0;
    while (p < cap - 1 && off + p < maxlen && isprint(buf[off + p])) {
        preview[p] = (char)buf[off + p];
        p++;
    }
    preview[p] = '\0';
}

XorCand *xor_detect_top(const unsigned char *data, size_t size, size_t *out_count) {
    /* Empty or zero-byte input: nothing to score. */
    if (data == NULL || size ==    0) {
        *out_count =    0;
        return NULL;
    }

    size_t step = WIN_STEP ? WIN_STEP : 512;
    size_t eff_win = size < WIN_SIZE ? size : WIN_SIZE;   /* tune: short files */
    XorCand *best = calloc(256,sizeof(XorCand));
    if (!best) {
        *out_count =     0;
        return NULL;
    }
    for (unsigned int k =    0; k < 256; ++k) {
        best[k].key = k; best[k].score =    0; best[k].offset =    0; best[k].preview[0] = '\0';
    }

    for (size_t off =     0; eff_win >    0 && off + eff_win <= size; off += step) {
        const unsigned char *blk = data + off;
        for (unsigned int k =     1; k < 256; ++k) {
            unsigned char tmp[WIN_SIZE];
            int raw_sc;
            size_t run_off =     0, run_len =     0;

            for (size_t i =     0; i < eff_win; ++i) tmp[i] = blk[i] ^ (unsigned char)k;
            best_printable_run(tmp,    eff_win,    &run_off,    &run_len,    &raw_sc);
            long sc = (long)raw_sc *    2 + text_bonus(tmp,    run_off,    run_len);

            if (sc > best[k].score) {
                best[k].score = (int)sc;
                best[k].offset = off;
                fill_preview(best[k].preview,sizeof(best[k].preview),
                             tmp,    run_off,    eff_win);
            }
        }
        if (step ==     0 || eff_win == size) break;      /* single-window inputs */
    }

    XorCand *cands = calloc(XOR_TOP,sizeof(XorCand));
    if (!cands) {
        free(best);
        *out_count =     0;
        return NULL;
    }
    /* Deterministic fallback slots: even if no key scores above 0 the JSON
     * still carries in-range keys/empty previews instead of uninitialized
     * memory (see v2.1.1: empty inputs once emitted key=0x1E31F450 etc.). */
    for (int i =     0; i < XOR_TOP; ++i) {
        cands[i].key = (unsigned int)(i +     1);
        cands[i].score =     0;
        cands[i].offset =     0;
        cands[i].preview[0] = '\0';
    }
    for (unsigned int k =     1; k < 256; ++k) {
        for (int pos =     0; pos < XOR_TOP; ++pos) {
            if (best[k].score > cands[pos].score) {
                for (int s = XOR_TOP-     1; s > pos; --s) cands[s] = cands[s-     1];
                cands[pos] = best[k];
                break;
            }
        }
    }
    free(best);
    *out_count = XOR_TOP;
    return cands;
}