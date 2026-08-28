/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


#include "rex.h"

/*
 * Simple static heuristics for obfuscation/encryption likelihood.
 * This is NOT cryptographic identification; it produces probabilistic signals.
 */


static void add_signal(ObfResult *r, const char *s) {
    if (r->signal_count >= 8) return;
    strncpy(r->signals[r->signal_count], s, sizeof(r->signals[0]) - 1);
    r->signals[r->signal_count][sizeof(r->signals[0]) - 1] = '\0';
    r->signal_count++;
}

static double clamp01(double x) {
    if (x < 0.0) return 0.0;
    if (x > 1.0) return 1.0;
    return x;
}

/*
 * Public entry point called from main.c (declared in header via weak method below).
 */
ObfResult detect_obfuscation(const unsigned char *data, size_t size,
                             const char *ftype,
                             double entropy_file,
                             size_t ascii_count,
                             size_t utf16_count,
                             size_t xor_count) {
    ObfResult r;
    memset(&r, 0, sizeof(r));
    strncpy(r.type, "Unknown", sizeof(r.type) - 1);
    r.confidence = 0.0;
    (void)data;                                       /* heuristics use size/counts only */

    /* Heuristics based on strings + entropy + XOR candidate existence */
    if (size == 0) {
        return r;
    }

    /* High entropy tends to indicate packing/encryption */
    if (entropy_file >= 7.2) {
        add_signal(&r, "High overall entropy (packed/encrypted likely)");
        r.confidence += 0.45;
    } else if (entropy_file >= 6.5) {
        add_signal(&r, "Moderately high entropy (obfuscation likely)");
        r.confidence += 0.25;
    }

    /* Few strings relative to size: indicative of packing */
    /* (Keep it coarse; we don't want hard false positives.) */
    if (ascii_count == 0 && utf16_count == 0) {
        add_signal(&r, "No readable strings detected");
        r.confidence += 0.25;
    } else {
        if (ascii_count < 10 && utf16_count < 10) {
            add_signal(&r, "Low string density");
            r.confidence += 0.15;
        }
    }

    if (xor_count > 0) {
        add_signal(&r, "Single-byte XOR candidates found");
        r.confidence += 0.20;
    }

    /* Type-specific light hints */
    if (ftype && (strcmp(ftype, "PE") == 0 || strcmp(ftype, "ELF") == 0)) {
        /* Binary container + the above signals increases confidence */
        if (r.confidence > 0.0) r.confidence += 0.10;
    }

    r.confidence = clamp01(r.confidence);

    /* Best-guess type label */
    if (r.confidence < 0.15) {
        strncpy(r.type, "Likely-Unpacked/Low-Signal", sizeof(r.type) - 1);
    } else if (entropy_file >= 7.2 && xor_count > 0) {
        strncpy(r.type, "Packed/Encrypted + Simple XOR-like", sizeof(r.type) - 1);
    } else if (entropy_file >= 7.2) {
        strncpy(r.type, "Packed/Encrypted (high entropy)", sizeof(r.type) - 1);
    } else if (xor_count > 0) {
        strncpy(r.type, "Likely Simple XOR Obfuscation", sizeof(r.type) - 1);
    } else {
        strncpy(r.type, "Obfuscation Likely", sizeof(r.type) - 1);
    }

    return r;
}

/* JSON helpers are emitted directly in main.c for now; no extra exports needed. */

