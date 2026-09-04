# REX vNext TODO

- [x] Fix `rex_core --json` schema to include fields required by `rex.py` GUI:
  - [x] AsciiStrings / Utf16Strings / XorCandidates / PeSections / ElfSections / Entropy
- [x] Add obfuscation/encryption heuristic detector (`ObfuscationType/Confidence/Signals`)
- [x] Upgrade Tkinter UI with an Obfuscation Signals section
- [x] Update README with feature list + responsible-use/legal notes (Apache 2.0 context)

## Current milestone (vNext+1)

- [x] Wire IOC heuristics into reports: new `Indicators` field (url/ipv4/path/api),
      rendered in CLI output, Tkinter GUI and Python summaries
- [x] Fuzzer-resistant parsing:
  - [x] PE parser rewritten with unaligned-safe LE readers + overflow-safe bounds checks
  - [x] ELF parser hardened (class/endianness validation, exact shentsize,
        subtraction-form bounds, snprintf-based section-name copy)
  - [x] Allocation results checked; graceful empty-section rejection on malformed tables
- [x] Native YARA support in C core (`make YARA=1`): scans the in-memory buffer,
      emits `Yara:{Rules,Status,Output}` JSON; informative warning when unavailable
- [x] Capstone entry-region disassembly (`make CAPSTONE=1`): `Disassembly` field
      + human-readable rendering (replaces the old smoke-test stub)
- [x] Regression test suite: `tests/make_samples.py` + `tests/run_tests.py`,
      wired into `make test` and CI
- [x] Legal/compliance audit:
  - [x] `LICENSE` verified as canonical Apache-2.0 text (§1–9 + appendix)
  - [x] Added `THIRD-PARTY-NOTICES.md` (OpenSSL Apache-2.0/SSLeay-dual,
        YARA BSD-3-Clause, Capstone BSD-3-Clause; §4(c)/(d) attribution duty)
  - [x] Added copyright + `SPDX-License-Identifier: Apache-2.0` headers to all
        source/header/test/build files
  - [x] README License section cross-references the notices file
- [x] Release v2.0.0 (2026-08-27): `CHANGELOG.md`, `rex_core --version` /
      `rex.py --version`, `ToolVersion` JSON field, versioned GUI title,
      README badge + "What's New" section
- [x] Build + smoke test using your preferred Windows toolchain (local shells
      are currently broken here; CI runs Linux builds + tests):
      msys2 gcc build verified warning-clean with `-Wall -Wextra`, followed by
      the full `tests/run_tests.py` suite + CLI/GUI smoke invocations.
- [x] Optional next steps:
    - [x] YARA per-string match offsets in report (`$ident @ 0xOFFSET (n)`,
          capped per rule; compile-time support for libyara 4.2+ APIs)
    - [x] XOR single-byte decode preview limit tuning (longest printable run
          selection, reduced windows for sub-WIN_SIZE inputs, preview cap)
    - [x] HTML report generation (`rex.py --html`, GUI "Save HTML")
    - [x] Import/export table parsing (PE import directory + export
          directory -> `PeImports` / `PeExports` JSON + human output)
- [x] Release v2.2.0 (2026-09-04): ELF symbols, file carving, function hints
  - [x] ELF symbol table extraction (`src/elf_symbols.c` -> `ElfSymbols` JSON)
  - [x] Embedded file carving (`src/carve.c` -> `EmbeddedFiles` JSON)
  - [x] Function-hint disassembly (`src/functions.c` -> `FunctionHints` JSON)
  - [x] CLI summary + HTML report tables for all three feature groups
  - [x] GUI: ELF Symbols / Embedded Files sub-tabs + Functions tab
  - [x] Version bumped to 2.2.0 across rex.h / rex.py / README / CHANGELOG
- [x] Release v2.1.2 (2026-09-02): GUI redesign (all 8 design ideas)
  - [x] Modern dark theme (ttk/clam, palette matches HTML report)
  - [x] Tabbed interface (Overview / Strings / Tables / YARA / Raw JSON)
  - [x] Visual data: entropy + confidence meters, file-type badge
  - [x] Progress bar + animated spinner + status toasts
  - [x] Sortable / searchable / copyable tables
  - [x] File-info dashboard card with copyable SHA256
  - [x] Recent files (persisted JSON + toolbar menu)
  - [x] Icon-labeled toolbar + keyboard shortcuts
  - [x] Old viewer kept as `_start_gui_legacy()` fallback
- [x] Release v2.1.1 (2026-08-28): bugfix + cleanup pass
  - [x] Fixed malformed `PeExports` JSON (missing closing brace)
  - [x] Empty/zero-byte inputs no longer emit garbage XOR candidates
  - [x] Removed duplicate `XOR_TOP` macro; suppressed `-Wunused-parameter`
        in `detect_obfuscation()`
  - [x] Regression schema accepts 1..5 XorCandidates entries
  - [x] Removed diagnostic/probe artifacts + stray `.gitignore` entries

## Next candidates (v2.2+ backlog)

- ELF dynamic-symbol table parsing (mirrors the PE import/export work)
- Embedded file/blob carving from high-entropy windows
- Function identification heuristics (prologues, call-graph hints)


