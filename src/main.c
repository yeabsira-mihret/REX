/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */

#include "rex.h"

/*
 * NOTE: try_disasm_entry() lives in src/disasm.c (Capstone) and
 * run_yara_rules() lives in src/yara_scan.c (libyara). Both provide safe
 * inactive stubs when built without their respective feature flags.
 */

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <file> [--json] [--yara rules.yar] [--version]\n", argv[0]);
        return 1;
    }

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
            printf("rex_core %s\n", REX_VERSION);
            return 0;
        }
    }

    const char *path = argv[1];
    int json_flag = 0;
    const char *yara_rules = NULL;

    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--json") == 0) json_flag = 1;
        else if (strcmp(argv[i], "--yara") == 0 && i + 1 < argc) yara_rules = argv[++i];
    }

#if !defined(WITH_YARA)
    if (yara_rules)
        fprintf(stderr,
                "[!] rex_core built without YARA support: --yara ignored "
                "(rebuild with: make YARA=1)\n");
#endif

    size_t size;
    unsigned char *data = read_file(path, &size);
    if (!data) {
        fprintf(stderr, "Failed to read %s\n", path);
        return 2;
    }

    /* Optional native YARA scan over the in-memory buffer. */
    char *yara_report = NULL;
#if defined(WITH_YARA)
    if (yara_rules)
        run_yara_rules(yara_rules, data, size, &yara_report);
#endif

    char hash[65];
    sha256_hex(data, size, hash);
    double ent = shannon_entropy(data, size);

    char ftype[32] = {0}, fdetail[128] = {0};
    detect_type(data, size, ftype, fdetail);

    size_t ascii_count = 0, utf16_count = 0, win_count = 0, elf_count = 0, pe_count = 0, xor_count = 0;

    char **ascii = extract_ascii(data, size, &ascii_count);
    char **utf16 = extract_utf16le(data, size, &utf16_count);

    EntWindow *wins = sliding_entropy(data, size, WIN_SIZE, &win_count);
    (void)wins; /* computed but not emitted in JSON (yet) */

    ElfSection *elf_secs = NULL;
    PeSection *pe_secs = NULL;
    XorCand *xors = xor_detect_top(data, size, &xor_count);

    /* Tag indicators of interest among extracted ASCII strings. */
    char **iocs = NULL;
    size_t ioc_count = collect_ioc_strings(ascii, ascii_count, &iocs);

    /* Optional Capstone disassembly of the entry region. */
    char disbuf[DISASM_BUF];
    disbuf[0] = '\0';
#ifdef WITH_CAPSTONE
    int disasm_ok = try_disasm_entry(data, size, disbuf, sizeof(disbuf));
#else
    int disasm_ok = 0;
#endif

    elf_count = parse_elf_sections(data, size, &elf_secs);
    pe_count = parse_pe_sections(data, size, &pe_secs);

    /* === Output === */
    if (json_flag) {
        printf("{\n");

        printf("  \"ToolVersion\":");
        json_escape_and_print(REX_VERSION);
        printf(",\n");

        printf("  \"File\":");
        json_escape_and_print(path);
        printf(",\n");

        printf("  \"Size\":%zu,\n", size);
        printf("  \"SHA256\":");
        json_escape_and_print(hash);
        printf(",\n");

        printf("  \"Type\":");
        json_escape_and_print(ftype);
        printf(",\n");

        printf("  \"TypeDetail\":");
        json_escape_and_print(fdetail);
        printf(",\n");

        printf("  \"Entropy\":%.6f,\n", ent);

        /* Obfuscation signals */
        ObfResult obf = detect_obfuscation(data, size, ftype, ent, ascii_count, utf16_count, xor_count);
        printf("  \"ObfuscationType\":");
        json_escape_and_print(obf.type);
        printf(",\n");
        printf("  \"ObfuscationConfidence\":%.3f,\n", obf.confidence);
        printf("  \"ObfuscationSignals\":[\n");
        for (size_t i = 0; i < obf.signal_count; ++i) {
            if (i) printf(",\n");
            printf("    ");
            json_escape_and_print(obf.signals[i]);
        }
        printf("\n  ],\n");

        /* Indicators of interest */
        printf("  \"Indicators\":[\n");
        for (size_t i = 0; i < ioc_count; ++i) {
            if (i) printf(",\n");
            printf("    ");
            json_escape_and_print(iocs[i]);
        }
        printf("\n  ],\n\n");

        /* ASCII strings */
        printf("  \"AsciiStrings\":[\n");
        for (size_t i = 0; i < ascii_count; ++i) {
            if (i) printf(",\n");
            printf("    ");
            json_escape_and_print(ascii[i]);
        }
        printf("\n  ],\n");

        /* UTF-16LE strings */
        printf("  \"Utf16Strings\":[\n");
        for (size_t i = 0; i < utf16_count; ++i) {
            if (i) printf(",\n");
            printf("    ");
            json_escape_and_print(utf16[i]);
        }
        printf("\n  ],\n");

        /* XOR candidates */
        printf("  \"XorCandidates\":[\n");
        for (size_t i = 0; i < xor_count; ++i) {
            if (i) printf(",\n");
            printf("    {\"key\":%u,\"score\":%d,\"offset\":%zu,\"preview\":",
                   xors[i].key, xors[i].score, xors[i].offset);
            json_escape_and_print(xors[i].preview);
            printf("}");
        }
        printf("\n  ],\n");

        /* ELF sections */
        printf("  \"ElfSections\":[\n");
        for (size_t i = 0; i < elf_count; ++i) {
            if (i) printf(",\n");
            printf("    {\"name\":");
            json_escape_and_print(elf_secs[i].name);
            printf(",\"size\":%llu,\"offset\":%llu}",
                   (unsigned long long)elf_secs[i].size,
                   (unsigned long long)elf_secs[i].offset);
        }
        printf("\n  ],\n");

        /* PE sections */
        printf("  \"PeSections\":[\n");
        for (size_t i = 0; i < pe_count; ++i) {
            if (i) printf(",\n");
            printf("    {\"name\":");
            json_escape_and_print(pe_secs[i].name);
            printf(",\"raw_size\":%u,\"raw_ptr\":%u}",
                   pe_secs[i].raw_size, pe_secs[i].raw_ptr);
        }
        printf("\n  ]\n");

        if (disasm_ok) {
            printf(",\n  \"Disassembly\":");
            json_escape_and_print(disbuf);
        }
        if (yara_report) {
            const char *status =
                strncmp(yara_report, "* ", 2) ? "scanned" : "error";
            printf(",\n  \"Yara\":{\"Rules\":");
            json_escape_and_print(yara_rules ? yara_rules : "");
            printf(",\"Status\":");
            json_escape_and_print(status);
            printf(",\"Output\":");
            json_escape_and_print(yara_report);
            printf("}");
        }

        printf("\n}\n");
    } else {
        printf("REX v%s - Reverse Engineering Explorer\n", REX_VERSION);
        printf("File: %s\nSize: %zu\nSHA256: %s\nType: %s (%s)\nEntropy: %.6f\n",
               path, size, hash, ftype, fdetail, ent);

        ObfResult obf = detect_obfuscation(data, size, ftype, ent,
                                           ascii_count, utf16_count, xor_count);
        printf("Obfuscation: %s (confidence %.2f)\n", obf.type, obf.confidence);
        for (size_t i = 0; i < obf.signal_count; ++i)
            printf("  signal: %s\n", obf.signals[i]);

        printf("Strings: ascii=%zu utf16=%zu | sections: elf=%zu pe=%zu\n",
               ascii_count, utf16_count, elf_count, pe_count);

        if (ioc_count) {
            printf("Indicators (%zu):\n", ioc_count);
            for (size_t i = 0; i < ioc_count; ++i)
                printf("  %s\n", iocs[i]);
        }

        for (size_t i = 0; i < xor_count; ++i)
            printf("XOR candidate: key=0x%02x score=%d offset=%zu preview=\"%s\"\n",
                   xors[i].key, xors[i].score, xors[i].offset, xors[i].preview);

#ifdef WITH_CAPSTONE
        if (disasm_ok)
            printf("\nDisassembly (first %d bytes):\n%s\n", DISASM_LEN, disbuf);
#endif

#if defined(WITH_YARA)
        if (yara_rules) {
            printf("\n-- YARA report (%s) --\n%s",
                   yara_rules, yara_report ? yara_report : "(unavailable)");
            if (yara_report && yara_report[0] &&
                yara_report[strlen(yara_report) - 1] != '\n')
                putchar('\n');
        }
#endif
    }

    /* Cleanup */
    for (size_t i = 0; i < ascii_count; ++i) free(ascii[i]);
    free(ascii);

    for (size_t i = 0; i < utf16_count; ++i) free(utf16[i]);
    free(utf16);

    if (iocs) {
        for (size_t i = 0; i < ioc_count; ++i) free(iocs[i]);
        free(iocs);
    }
    free(yara_report);

    free(wins);
    free(elf_secs);
    free(pe_secs);
    free(xors);
    free(data);

    return 0;
}

