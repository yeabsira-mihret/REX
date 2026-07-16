#include "rex.h"

#ifdef WITH_CAPSTONE
int try_disasm_entry(const unsigned char *data, size_t size, char *outbuf, size_t outlen) {
    if (size < 4) return 0;
    csh handle;
    cs_err err = cs_open(CS_ARCH_X86, CS_MODE_64, &handle);
    if (err != CS_ERR_OK) return 0;
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);
    cs_disasm(handle, data, size > 256 ? 256 : size, 0x0, 0, NULL);
    cs_close(&handle);
    snprintf(outbuf, outlen, "capstone_available");
    return 1;
}
#endif

#ifdef WITH_YARA
int run_yara_rules(const char *rules_path, const char *target, char **out_text) {
    *out_text = strdup("yara-integration-not-fully-implemented-in-demo");
    return 1;
}
#endif

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <file> [--json] [--yara rules.yar]\n", argv[0]);
        return 1;
    }

    const char *path = argv[1];
    int json_flag = 0;
    const char *yara_rules = NULL;

    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--json") == 0) json_flag = 1;
        else if (strcmp(argv[i], "--yara") == 0 && i + 1 < argc) yara_rules = argv[++i];
    }

    (void)yara_rules;

    size_t size;
    unsigned char *data = read_file(path, &size);
    if (!data) {
        fprintf(stderr, "Failed to read %s\n", path);
        return 2;
    }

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

    elf_count = parse_elf_sections(data, size, &elf_secs);
    pe_count = parse_pe_sections(data, size, &pe_secs);

    /* === Output === */
    if (json_flag) {
        printf("{\n");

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

        printf("}\n");
    } else {
        printf("File: %s\nSize: %zu\nSHA256: %s\nType: %s (%s)\nEntropy: %.6f\n",
               path, size, hash, ftype, fdetail, ent);
    }

    /* Cleanup */
    for (size_t i = 0; i < ascii_count; ++i) free(ascii[i]);
    free(ascii);

    for (size_t i = 0; i < utf16_count; ++i) free(utf16[i]);
    free(utf16);

    free(wins);
    free(elf_secs);
    free(pe_secs);
    free(xors);
    free(data);

    return 0;
}

