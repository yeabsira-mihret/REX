# Changelog

All notable changes to REX are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.2.0] - 2026-09-04

Feature release adding ELF symbol extraction, embedded file carving, and
function-hint disassembly to the native core.

### Added

- **ELF symbol table extraction** (`src/elf_symbols.c`): parses `.symtab` (and
  `.dynsym` when present) into a new `ElfSymbols` JSON array — each entry has
  `name`, `value`, `size`, `type` (FUNC/OBJECT/SECTION/...) and `binding`
  (LOCAL/GLOBAL/WEAK). Exposed in the CLI summary, HTML report and GUI.
- **Embedded file carving** (`src/carve.c`): scans the binary for magic-byte
  signatures of common embedded payloads (PE, ELF, ZIP, PNG, JPEG, GIF, PDF,
  WAV, MZ/NE/LE variants) and reports each hit as an `EmbeddedFiles` entry with
  `type`, `offset` and `description`. Useful for spotting dropped binaries,
  steganographic payloads and archive containers.
- **Function-hint disassembly** (`src/functions.c`): lightweight recursive-traversal
  disassembler (Capstone-backed, `make FUNC=1`) that walks PE/ELF entry points
  and prologue patterns, emitting `FunctionHints` — `offset`, `type`
  (epilogue/indirect-call/...), `arch` and a `confidence` score. Gives analysts
  a first-pass function map without a full CFG recovery pass.
- **CLI summary sections** for the three new feature groups, plus matching
  HTML-report tables (capped at 50 rows each) and a new "Functions" treeview
  tab in the GUI dashboard.
- **Build knobs** in `Makefile`: `SYMBOLS=1` (default on), `CARVE=1` (default
  on), `FUNC=1` (Capstone-dependent, off by default) let distributors toggle
  each feature; cleanly degrades when a feature is omitted.

### Changed

- Version bumped to `2.2.0` across `rex.h`, `rex.py`, README badge, HTML footer
  and GUI title.
- `include/rex.h` gained the three new JSON-field tokens and capability
  `#define`s (`REX_HAVE_SYMBOLS`, `REX_HAVE_CARVE`, `REX_HAVE_FUNC`).

## [2.1.2] - 2026-09-02

UI/design release. The Tkinter GUI was rebuilt as a modern dark dashboard in
`rex_gui.py`; the old viewer is retained as a fallback behind `start_gui()`.

### Added

- **Modern dark theme** matching the HTML report palette (custom ttk/"clam"
  styling for frames, labels, buttons, entries, treeviews, notebook, progress
  bar and scrollbars).
- **Tabbed interface** (`ttk.Notebook`): Overview, Strings, Tables (XOR / PE
  sections / ELF sections / PE imports / PE exports), YARA and Raw JSON tabs.
- **Visual data overview**: color-coded entropy grade bar, obfuscation
  confidence meter, and a PE/ELF/data-badge on the file card.
- **Progress + live status**: indeterminate progress bar, animated spinner
  while analysis runs, status-bar updates and transient status toasts.
- **Rich, searchable tables**: sortable column headings, live filter box on
  Strings, right-click / double-click copy, and a toolbar "Copy" button.
- **File-info dashboard**: card-based layout with file name/type badge, copyable
  SHA256, human-readable size, string & indicator counts, obfuscation verdict.
- **Recent files**: persisted to `~/.config/rex_recent.json`, exposed through a
  "Recent" toolbar menu with quick re-open and a clear action.
- **Toolbar with shortcuts**: icon-labeled grouped buttons plus keyboard
  bindings (F3 focus, F4 open, F5 / Ctrl+R analyze, Ctrl+S save JSON,
  Ctrl+H save HTML, Ctrl+C copy, Ctrl+W close).

### Changed

- `rex.py --gui` (and bare `rex.py`) now launches the new dashboard; the
  previous two-pane viewer is preserved as `_start_gui_legacy()` fallback.
- Version string bumped to `2.1.2` in `rex.py`, `include/rex.h`,
  README badge, HTML report footer and GUI title.

## [2.1.1] - 2026-08-28

Maintenance / bug-fix release.

### Fixed

- **Malformed `PeExports` JSON.** The exports object was missing its closing
  brace (`Entries:[...]}`), producing invalid JSON whenever a PE with exports
  was analyzed. The JSON emitter now closes the object correctly.
- **Garbage XOR candidates on empty inputs.** `xor_detect_top()` scored a
  zero-length buffer and surfaced candidates with uninitialized keys and
  absurd offsets (e.g. `key: 3381985616, offset: 2636195796992`). Empty/NULL
  buffers now return no candidates, and the per-key allocation is checked.
- **Duplicate `XOR_TOP` macro** in `include/rex.h` (redefinition warning on
  some toolchains) removed.
- **`-Wunused-parameter` warning** for the `data` argument of
  `detect_obfuscation()` suppressed with an explicit `(void)data`.
- **Over-strict test schema:** `run_tests.py` demanded exactly five
  `XorCandidates` entries; it now accepts `0..5` (so tools that report none
  for pathological inputs validate cleanly).

### Removed

- Temporary diagnostic/probe artifacts committed during Windows toolchain
  debugging: `.buildlog.txt`, `.cap_empty.err`, `.cap_empty.json`,
  `.probedone.txt`, `.pycompile_rc.txt`, `.shell_probe*.txt`, `.smoke_*.txt`,
  `.toolchain_probe.txt`, `.tools_probe.txt`, `_diag_hello.c`,
  `tests/_diag_launch.py`, and the `rex_core_bin` diagnostic binary.
- `.gitignore` entries that blanket-ignored `run_tests.py` / `make_samples.py`
  (legitimate tracked test infrastructure).

## [2.0.0] - 2026-08-27

First tagged release. Highlights: native YARA/Capstone engines, indicator
surfacing, hardened binary parsers, regression test suite, complete legal
compliance pack.

### Added

- **Native YARA scanning in the C core** (`make YARA=1`): `--yara rules.yar`
  compiles rules via libyara and scans the in-memory buffer; results are
  emitted as a `Yara:{Rules,Status,Output}` JSON object and a readable report
  section. Informative warning when built without support.
- **Capstone entry-region disassembly** (`make CAPSTONE=1`): first bytes are
  decoded as x86-64 and rendered into the `Disassembly` JSON field and human
  output, replacing the previous smoke-test stub.
- **Indicator-of-interest surfacing:** extracted strings are classified with
  URL / IPv4 / filesystem-path / API-like heuristics into a deduplicated,
  capped `Indicators` array; rendered in the CLI summary and Tkinter GUI.
- **Regression test suite:** `tests/make_samples.py` generates a deterministic
  synthetic corpus (valid PE/ELF builds, format fingerprints, XOR payload,
  high-entropy blob, malformed fuzz inputs) and `tests/run_tests.py` validates
  JSON schema, parsing, XOR recovery, IOCs, obfuscation heuristics, and
  crash-resistance; wired into `make test` and GitHub Actions CI.
- **Legal compliance pack:** `THIRD-PARTY-NOTICES.md` attributing OpenSSL
  (Apache-2.0 / SSLeay dual), YARA (BSD-3-Clause) and Capstone (BSD-3-Clause),
  plus copyright + `SPDX-License-Identifier: Apache-2.0` headers across all
  sources, scripts, build and CI files.
- **Version reporting:** `rex_core --version`, `rex.py --version`,
  a `ToolVersion` field in JSON reports, and a versioned GUI title.

### Changed

- Non-JSON (human) output now includes an obfuscation verdict with signals,
  string/section counts, indicators, XOR candidates, disassembly (optional
  build) and the YARA report when applicable.
- README: expanded JSON schema example, new Tests section, third-party license
  cross-references, updated project structure.
- Populated `rules/example.yar` with working demo rules.

### Hardened

- PE parser rewritten: unaligned-safe little-endian readers, overflow-safe
  bounds arithmetic, fixed-stride section-table walking, checked allocations.
- ELF parser hardened: ELF class/endianness validation before layout trust,
  exact section-header entry-size requirement, subtraction-form bounds checks,
  overflow-safe section-name copies.
- Malformed/truncated inputs degrade gracefully (empty sections / rejected
  files) instead of crashing; verified by dedicated fuzz-case tests.

## [2.1.0] - 2026-08-27

### Added

- **PE import/export table walking:** hardened RVA-to-file-offset mapper plus
  bounded import-directory reader (per-DLL function names, ordinal thunks
  reported as `#N`) and export-directory reader (module self-name + by-name
  exports with adjusted ordinals and function RVAs). Emitted as `PeImports` /
  `PeExports` JSON fields, rendered in human output, and covered by new
  deterministic corpus checks (the synthetic PE now carries real `.idata` /
  `.edata` tables).
- **YARA per-string match offsets** (`make YARA=1`): the native scan callback
  now records `<ident> @ <offset> (<bytes>)` lines for every matched rule's
  strings, capped per rule for bounded output; compiles against libyara >= 4.2
  context-based APIs as well as pre-4.2 variants via compile-time detection.
- **XOR single-byte decode preview tuning:** candidate previews now locate the
  longest/highest-scoring *contiguous* printable run inside the analyzed
  window rather than stopping at the first non-printable byte; inputs smaller
  than WIN_SIZE are analyzed with a reduced window so tiny files produce
  meaningful candidates; preview capacity centralized as `XOR_PREVIEW_MAX`.
- **HTML report generation:** `python3 rex.py sample --html out.html` renders
  a standalone dark-themed report (obfuscation verdicts, indicators, XOR
  candidates, PE imports/exports, section tables, disassembly, embedded full
  JSON). Every untrusted value passes through `html.escape()`; the Tkinter GUI
  gained an equivalent "Save HTML" button. Rendering/escaping covered by
  pure-python regression checks that also run without a built core.

### Changed

- `tests/make_samples.py` PE builder now ships a full PE32+ optional header
  (240 bytes) with export/import data directories and four sections; the
  `run_tests.py` schema checker validates the new fields' shapes.
- Versions bumped to 2.1.0 across `rex.h`, `rex.py`, README badge.
