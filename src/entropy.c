/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */

#include "rex.h"

double shannon_entropy(const unsigned char *data, size_t size) {
    if (size == 0) return 0.0;
    double freq[256] = {0};
    for (size_t i = 0; i < size; ++i) freq[data[i]]++;
    double ent = 0.0;
    for (int i = 0; i < 256; ++i) if (freq[i] > 0) {
        double p = freq[i] / (double)size;
        ent -= p * log2(p);
    }
    return ent;
}

EntWindow *sliding_entropy(const unsigned char *data, size_t size, size_t win, size_t *out_count) {
    if (size < win) { *out_count = 0; return NULL; }
    size_t step = WIN_STEP ? WIN_STEP : 1;
    size_t steps = (size - win) / step + 1;
    EntWindow *arr = malloc(steps * sizeof(EntWindow));
    size_t idx = 0;
    for (size_t off = 0; off + win <= size; off += step) {
        arr[idx].offset = off;
        arr[idx].entropy = shannon_entropy(data + off, win);
        idx++;
    }
    *out_count = idx;
    return arr;
}
