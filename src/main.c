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
    fprintf(stderr, "[DEBUG] read %zu bytes\n", size);

    /* Optional native YARA scan over the in-memory buffer. */
    char *yara_report = NULL;
#if defined(WITH_YARA)
    if (yara_rules)
        run_yara_rules(yara_rules, data, size, &yara_report);
#endif

    char hash[65];
    sha256_hex(data, size, hash);
    fprintf(stderr, "[DEBUG] sha256 done: %s\n", hash);
    double ent = shannon_entropy(data, size);
    fprintf(stderr, "[DEBUG] entropy done\n");

    char ftype[32] = {0}, fdetail[128] = {0};
    detect_type(data, size, ftype, fdetail);
    fprintf(stderr, "[DEBUG] type=%s\n", ftype);

    size_t ascii_count = 0, utf16_count = 0, win_count = 0, elf_count = 0, pe_count = 0, xor_count = 0;

    char **ascii = extract_ascii(data, size, &ascii_count);
    fprintf(stderr, "[DEBUG] ascii done: %zu\n", ascii_count);
    char **utf16 = extract_utf16le(data, size, &utf16_count);
    fprintf(stderr, "[DEBUG] utf16 done: %zu\n", utf16_count);

    EntWindow *wins = sliding_entropy(data, size, WIN_SIZE, &win_count);
    (void)wins; /* computed but not emitted in JSON (yet) */
    fprintf(stderr, "[DEBUG] sliding entropy done\n");

    ElfSection *elf_secs = NULL;
    PeSection *pe_secs = NULL;
    XorCand *xors = xor_detect_top(data, size, &xor_count);
    fprintf(stderr, "[DEBUG] xor done: %zu\n", xor_count);

    /* Tag indicators of interest among extracted ASCII strings. */
    char **iocs = NULL;
    size_t ioc_count = collect_ioc_strings(ascii, ascii_count, &iocs);
    fprintf(stderr, "[DEBUG] iocs done: %zu\n", ioc_count);

    /* Optional Capstone disassembly of the entry region. */
    char disbuf[DISASM_BUF];
    disbuf[0] = '\0';
#ifdef WITH_CAPSTONE
    int disasm_ok = try_disasm_entry(data, size, disbuf, sizeof(disbuf));
    fprintf(stderr, "[DEBUG] disasm done\n");
#else
    int disasm_ok = 0;
#endif

    elf_count = parse_elf_sections(data, size, &elf_secs);
    fprintf(stderr, "[DEBUG] elf sections done: %zu\n", elf_count);
    PeHeader pe_hdr;
    int has_pe_hdr = parse_pe_header(data, size, &pe_hdr);
    pe_count = parse_pe_sections(data, size, &pe_secs);
    fprintf(stderr, "[DEBUG] pe sections done: %zu (hdr=%d)\n", pe_count, has_pe_hdr);

    /* PE import/export directory walking (v2.1.0). */
    PeImportDll *imports = NULL;
    PeExport *exports = NULL;
    char *export_module = NULL;
    size_t import_dlls  = parse_pe_imports(data, size, &imports);
    fprintf(stderr, "[DEBUG] pe imports done: %zu\n", import_dlls);
    size_t export_count = parse_pe_exports(data, size, &export_module, &exports);
    fprintf(stderr, "[DEBUG] pe exports done: %zu\n", export_count);

    /* ELF symbol table parsing (v2.2.0). */
    ElfSymbol *symbols = NULL;
    ElfSymbol *dyn_symbols = NULL;
    size_t symbol_count = parse_elf_symbols(data, size, &symbols);
    fprintf(stderr, "[DEBUG] elf symbols done: %zu\n", symbol_count);

    /* ELF dynamic symbol table parsing (.dynsym). */
    size_t dyn_symbol_count = parse_elf_dynamic_symbols(data, size, &dyn_symbols);
    fprintf(stderr, "[DEBUG] elf dynamic symbols done: %zu\n", dyn_symbol_count);

    /* Embedded file carving (v2.2.0). */
    EmbeddedFile *embedded = NULL;
    size_t embedded_count = carve_embedded_files(data, size, &embedded);
    fprintf(stderr, "[DEBUG] embedded files done: %zu\n", embedded_count);

    /* Function identification (v2.2.0). */
    FunctionHint *funcs = NULL;
    size_t func_count = identify_functions(data, size, ftype, &funcs);
    fprintf(stderr, "[DEBUG] functions done: %zu\n", func_count);

    /* Security mitigations (PE DllCharacteristics / ELF hardening). */
    SecurityMitigations mitigations;
    memset(&mitigations, 0, sizeof(mitigations));
    if (strcmp(ftype, "PE") == 0)
        parse_pe_mitigations(data, size, &mitigations);
    else if (strcmp(ftype, "ELF") == 0)
        parse_elf_mitigations(data, size, symbols, symbol_count,
                              dyn_symbols, dyn_symbol_count, &mitigations);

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
            printf(",\"raw_size\":%u,\"raw_ptr\":%u"
                   ",\"virt_size\":%u,\"virt_addr\":%u"
                   ",\"chars\":%u,\"flags\":",
                   pe_secs[i].raw_size, pe_secs[i].raw_ptr,
                   pe_secs[i].virt_size, pe_secs[i].virt_addr,
                   pe_secs[i].chars);
            json_escape_and_print(pe_secs[i].flags);
            printf("}");
        }
        printf("\n  ]");

        /* PE imports */
        printf(",\n  \"PeImports\":[");
        for (size_t i = 0; i < import_dlls; ++i) {
            if (i) printf(",");
            printf("\n    {\"Dll\":");
            json_escape_and_print(imports[i].dll);
            printf(",\"Functions\":[");
            for (size_t j = 0; j < imports[i].func_count; ++j) {
                if (j) printf(",");
                json_escape_and_print(imports[i].funcs[j]);
            }
            printf("]}");
        }
        printf("],\n");

        /* PE exports */
        printf("  \"PeExports\":{\"Module\":");
        json_escape_and_print(export_module ? export_module : "");
        printf(",\"Count\":%zu,\"Entries\":[", export_count);
        for (size_t i = 0; i < export_count; ++i) {
            if (i) printf(",");
            printf("\n    {\"Name\":");
            if (exports[i].name)
                json_escape_and_print(exports[i].name);
            else
                printf("null");
            printf(",\"Ordinal\":%u,\"Rva\":%u}",
                   (unsigned)exports[i].ordinal,
                   (unsigned)exports[i].rva);
        }
        printf("\n  ]}");

        /* Comma-tracking for optional sections: after this point every
         * section is conditional, so we print a comma BEFORE each one
         * that actually emits output. This avoids the fragile "leading
         * comma on every section" pattern that breaks when several
         * sections are skipped in a row. */
        int need_comma = 1;  /* PeExports always printed; next field needs a comma first */

        if (has_pe_hdr) {
            if (need_comma) printf(",\n  ");
            printf("\"PeHeader\":{\"Machine\":");
            json_escape_and_print(pe_hdr.machine_str);
            printf(",\"MachineRaw\":%u,\"Magic\":%u,\"Format\":",
                   (unsigned)pe_hdr.machine, (unsigned)pe_hdr.magic);
            json_escape_and_print(pe_hdr.magic == 0x20Bu ? "PE32+" : "PE32");
            printf(",\"Timestamp\":%u,\"Characteristics\":%u"
                   ",\"EntryPoint\":%u,\"ImageBase\":%" PRIu64
                   ",\"SectionAlignment\":%u,\"FileAlignment\":%u"
                   ",\"SizeOfImage\":%u,\"Subsystem\":",
                   pe_hdr.timestamp, (unsigned)pe_hdr.characteristics,
                   pe_hdr.entry_point, pe_hdr.image_base,
                   pe_hdr.section_alignment, pe_hdr.file_alignment,
                   pe_hdr.size_of_image);
            json_escape_and_print(pe_hdr.subsystem_str);
            printf(",\"SubsystemRaw\":%u}", (unsigned)pe_hdr.subsystem);
            need_comma = 1;
        }
        if (mitigations.valid) {
            if (need_comma) printf(",\n  ");
            printf("\"SecurityMitigations\":{\"Format\":");
            json_escape_and_print(mitigations.format);
            printf(",\"ASLR\":%s,\"NX\":%s,\"Canary\":%s,\"RELRO\":",
                   mitigations.aslr ? "true" : "false",
                   mitigations.nx ? "true" : "false",
                   mitigations.canary ? "true" : "false");
            json_escape_and_print(mitigations.relro);
            printf(",\"HighEntropyVA\":%s,\"CFG\":%s,\"NoSEH\":%s,\"ForceIntegrity\":%s",
                   mitigations.high_entropy_va < 0 ? "null" : (mitigations.high_entropy_va ? "true" : "false"),
                   mitigations.cfg < 0 ? "null" : (mitigations.cfg ? "true" : "false"),
                   mitigations.no_seh < 0 ? "null" : (mitigations.no_seh ? "true" : "false"),
                   mitigations.force_integrity < 0 ? "null" : (mitigations.force_integrity ? "true" : "false"));
            if (strcmp(mitigations.format, "PE") == 0)
                printf(",\"DllCharacteristics\":%u}", (unsigned)mitigations.dll_chars);
            else
                printf(",\"DllCharacteristics\":null}");
            need_comma = 1;
        }

        if (disasm_ok) {
            if (need_comma) printf(",\n  ");
            printf("\"Disassembly\":");
            json_escape_and_print(disbuf);
            need_comma = 1;
        }
        if (yara_report) {
            const char *status =
                strncmp(yara_report, "* ", 2) ? "scanned" : "error";
            if (need_comma) printf(",\n  ");
            printf("\"Yara\":{\"Rules\":");
            json_escape_and_print(yara_rules ? yara_rules : "");
            printf(",\"Status\":");
            json_escape_and_print(status);
            printf(",\"Output\":");
            json_escape_and_print(yara_report);
            printf("}");
            need_comma = 1;
        }

        /* ELF symbols (v2.2.0). */
        if (symbol_count > 0) {
            if (need_comma) printf(",\"");
            else printf("\"");
            printf("ElfSymbols\":[");
            for (size_t i = 0; i < symbol_count; ++i) {
                const char *bstr = "LOCAL";
                if (symbols[i].binding == STB_GLOBAL) bstr = "GLOBAL";
                else if (symbols[i].binding == STB_WEAK) bstr = "WEAK";
                const char *tstr = "NOTYPE";
                if (symbols[i].type == STT_FUNC) tstr = "FUNC";
                else if (symbols[i].type == STT_OBJECT) tstr = "OBJECT";
                else if (symbols[i].type == STT_SECTION) tstr = "SECTION";
                else if (symbols[i].type == STT_FILE) tstr = "FILE";
                printf("%s{\"name\":", i ? "," : "");
                json_escape_and_print(symbols[i].name);
                printf(",\"value\":%" PRIu64 ",\"size\":%" PRIu64
                       ",\"binding\":\"%s\",\"type\":\"%s\",\"shndx\":%u}",
                       symbols[i].value, symbols[i].size, bstr, tstr,
                       symbols[i].shndx);
            }
            printf("]");
            need_comma = 1;
        }

         /* ELF dynamic symbols (.dynsym). */
         if (dyn_symbol_count > 0) {
             if (need_comma) printf(",\"");
             else printf("\"");
             printf("ElfDynamicSymbols\":[");
             for (size_t i = 0; i < dyn_symbol_count; ++i) {
                 const char *bstr = "LOCAL";
                 if (dyn_symbols[i].binding == STB_GLOBAL) bstr = "GLOBAL";
                 else if (dyn_symbols[i].binding == STB_WEAK) bstr = "WEAK";
                 const char *tstr = "NOTYPE";
                 if (dyn_symbols[i].type == STT_FUNC) tstr = "FUNC";
                 else if (dyn_symbols[i].type == STT_OBJECT) tstr = "OBJECT";
                 else if (dyn_symbols[i].type == STT_SECTION) tstr = "SECTION";
                 else if (dyn_symbols[i].type == STT_FILE) tstr = "FILE";
                 printf("%s{\"name\":\"", i ? "," : "");
                 json_escape_and_print(dyn_symbols[i].name);
                 printf(",\"value\":%" PRIu64 ",\"size\":%" PRIu64
                        ",\"binding\":\"%s\",\"type\":\"%s\",\"shndx\":%u}",
                        dyn_symbols[i].value, dyn_symbols[i].size, bstr, tstr,
                        dyn_symbols[i].shndx);
             }
             printf("]");
             need_comma = 1;
         }

        /* Embedded files (v2.2.0). */
        if (embedded_count > 0) {
            if (need_comma) printf(",\"");
            else printf("\"");
            printf("EmbeddedFiles\":[");
            for (size_t i = 0; i < embedded_count; ++i) {
                printf("%s{\"offset\":%zu,\"size\":%zu,\"type\":",
                       i ? "," : "", embedded[i].offset, embedded[i].size);
                json_escape_and_print(embedded[i].type);
                printf(",\"description\":");
                json_escape_and_print(embedded[i].description);
                printf("}");
            }
            printf("]");
            need_comma = 1;
        }

        /* Function hints (v2.2.0). */
        if (func_count > 0) {
            if (need_comma) printf(",\"");
            else printf("\"");
            printf("FunctionHints\":[");
            for (size_t i = 0; i < func_count; ++i) {
                printf("%s{\"offset\":%" PRIu64 ",\"type\":",
                       i ? "," : "", (uint64_t)funcs[i].offset);
                json_escape_and_print(funcs[i].type);
                printf(",\"arch\":");
                json_escape_and_print(funcs[i].arch);
                printf(",\"confidence\":%.3f}", funcs[i].confidence);
            }
            printf("]");
            need_comma = 1;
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

        if (has_pe_hdr) {
            printf("PE Header: %s (%s) entry=0x%x base=0x%" PRIx64
                   " image=0x%x subsys=%s ts=%u\n",
                   pe_hdr.magic == 0x20Bu ? "PE32+" : "PE32",
                   pe_hdr.machine_str, pe_hdr.entry_point, pe_hdr.image_base,
                   pe_hdr.size_of_image, pe_hdr.subsystem_str, pe_hdr.timestamp);
        }
        if (mitigations.valid) {
            if (strcmp(mitigations.format, "PE") == 0) {
                printf("Mitigations (PE): ASLR=%s NX=%s HighEntropyVA=%s CFG=%s NoSEH=%s ForceIntegrity=%s (0x%04x)\n",
                       mitigations.aslr ? "yes" : "no",
                       mitigations.nx ? "yes" : "no",
                       mitigations.high_entropy_va > 0 ? "yes" : "no",
                       mitigations.cfg > 0 ? "yes" : "no",
                       mitigations.no_seh > 0 ? "yes" : "no",
                       mitigations.force_integrity > 0 ? "yes" : "no",
                       (unsigned)mitigations.dll_chars);
            } else {
                printf("Mitigations (ELF): PIE/ASLR=%s NX=%s Canary=%s RELRO=%s\n",
                       mitigations.aslr ? "yes" : "no",
                       mitigations.nx ? "yes" : "no",
                       mitigations.canary ? "yes" : "no",
                       mitigations.relro);
            }
        }

        if (pe_count) {
            printf("PE sections (%zu):\n", pe_count);
            for (size_t i = 0; i < pe_count; ++i) {
                printf("  %-8s va=0x%08x vsize=%-6u raw=0x%08x rsize=%-6u [%s]\n",
                       pe_secs[i].name, pe_secs[i].virt_addr, pe_secs[i].virt_size,
                       pe_secs[i].raw_ptr, pe_secs[i].raw_size, pe_secs[i].flags);
            }
        }

        if (ioc_count) {
            printf("Indicators (%zu):\n", ioc_count);
            for (size_t i = 0; i < ioc_count; ++i)
                printf("  %s\n", iocs[i]);
        }

        for (size_t i = 0; i < xor_count; ++i)
            printf("XOR candidate: key=0x%02x score=%d offset=%zu preview=\"%s\"\n",
                   xors[i].key, xors[i].score, xors[i].offset, xors[i].preview);

        if (import_dlls) {
            printf("PE imports (%zu):\n", import_dlls);
            for (size_t i = 0; i < import_dlls; ++i) {
                printf("  %s (%zu):", imports[i].dll, imports[i].func_count);
                for (size_t j = 0; j < imports[i].func_count && j < 8; ++j)
                    printf(" %s", imports[i].funcs[j]);
                if (imports[i].func_count > 8) printf(" ...");
                putchar('\n');
            }
        }

        if (export_count || export_module) {
            printf("PE exports (%zu)", export_count);
            if (export_module && export_module[0])
                printf(" from %s", export_module);
            printf(":\n");
            for (size_t i = 0; i < export_count && i < 16; ++i)
                printf("  ord=%u rva=0x%x %s\n",
                       (unsigned)exports[i].ordinal, exports[i].rva,
                       exports[i].name ? exports[i].name : "(unnamed)");
            if (export_count > 16) printf("  ...\n");
        }

        /* ELF symbols (v2.2.0). */
        if (symbol_count > 0) {
            printf("\nELF symbols (%zu):\n", symbol_count);
            for (size_t i = 0; i < symbol_count && i < 32; ++i) {
                const char *tstr = "NOTYPE";
                if (symbols[i].type == STT_FUNC) tstr = "FUNC";
                else if (symbols[i].type == STT_OBJECT) tstr = "OBJECT";
                printf("  %-32s val=0x%" PRIx64 " sz=%" PRIu64 " %s\n",
                       symbols[i].name[0] ? symbols[i].name : "(unnamed)",
                       symbols[i].value, symbols[i].size, tstr);
            }
            if (symbol_count > 32) printf("  ...\n");
        }

        /* ELF dynamic symbols (.dynsym). */
        if (dyn_symbol_count > 0) {
            printf("\nELF dynamic symbols (%zu):\n", dyn_symbol_count);
            for (size_t i = 0; i < dyn_symbol_count && i < 32; ++i) {
                const char *tstr = "NOTYPE";
                if (dyn_symbols[i].type == STT_FUNC) tstr = "FUNC";
                else if (dyn_symbols[i].type == STT_OBJECT) tstr = "OBJECT";
                printf("  %-32s val=0x%" PRIx64 " sz=%" PRIu64 " %s\n",
                       dyn_symbols[i].name[0] ? dyn_symbols[i].name : "(unnamed)",
                       dyn_symbols[i].value, dyn_symbols[i].size, tstr);
            }
            if (dyn_symbol_count > 32) printf("  ...\n");
        }

        /* Embedded files (v2.2.0). */
        if (embedded_count > 0) {
            printf("\nEmbedded files (%zu):\n", embedded_count);
            for (size_t i = 0; i < embedded_count; ++i)
                printf("  %s\n", embedded[i].description);
        }

        /* Function hints (v2.2.0). */
        if (func_count > 0) {
            printf("\nFunction hints (%zu):\n", func_count);
            for (size_t i = 0; i < func_count && i < 32; ++i)
                printf("  0x%08" PRIx64 "  %-10s %-4s conf=%.2f\n",
                       (uint64_t)funcs[i].offset, funcs[i].type,
                       funcs[i].arch, funcs[i].confidence);
            if (func_count > 32) printf("  ...\n");
        }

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

    free_pe_imports(imports, import_dlls);
    free_pe_exports(export_module, exports, export_count);

    /* Cleanup v2.2.0 features */
    free_elf_symbols(symbols, symbol_count);
    free_elf_symbols(dyn_symbols, dyn_symbol_count);
    free_embedded_files(embedded, embedded_count);
    free_function_hints(funcs, func_count);

    free(wins);
    free(elf_secs);
    free(pe_secs);
    free(xors);
    free(data);

    return 0;
}

