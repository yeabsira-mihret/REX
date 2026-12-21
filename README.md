# REX - Reverse Engineering Explorer

<p align="center">
  <b>A lightweight open-source reverse engineering automation platform for malware analysts, researchers, students, and security enthusiasts.</b>
</p>

<p align="center">
  Static Analysis • Binary Intelligence • Malware Research • Reverse Engineering
</p>

---

## Overview

**REX (Reverse Engineering Explorer)** is an open-source static analysis framework designed to simplify the early stages of binary analysis.

REX automates common reverse engineering tasks such as:

- File fingerprinting
- Hash calculation
- Entropy analysis
- String extraction
- PE/ELF structure analysis
- YARA rule matching
- Suspicious indicator identification
- Automated JSON reporting

The goal of REX is to help analysts spend less time collecting basic information and more time performing deeper investigation.

---

## What's New in 2.2.0

A feature release adding ELF symbol extraction, embedded file carving, and
function-hint disassembly to the native core.

- **ELF symbol extraction** (`src/elf_symbols.c`) — parses `.symtab`/`.dynsym`
  into an `ElfSymbols` JSON array (`name`, `value`, `size`, `type`, `binding`).
- **Embedded file carving** (`src/carve.c`) — magic-byte scan for hidden
  payloads (PE, ELF, ZIP, PNG, JPEG, GIF, PDF, WAV, MZ/NE/LE) reported as
  `EmbeddedFiles` (`type`, `offset`, `description`).
- **Function-hint disassembly** (`src/functions.c`, `make FUNC=1`) —
  Capstone-backed recursive-traversal prologue walker emitting `FunctionHints`
  (`offset`, `type`, `arch`, `confidence`).
- **CLI / HTML / GUI** all surface the three new feature groups; build knobs
  `SYMBOLS=1`, `CARVE=1`, `FUNC=1` let distributors toggle each feature.

---

## What's New in 2.1.2

A UI/design release: the Tkinter GUI was redesigned into a modern dark
dashboard (`rex_gui.py`). The legacy viewer stays available as a fallback.

- **Modern dark theme** — palette matches the HTML report; custom ttk/"clam"
  style, treeviews, scrollbars, progressbar and notebook all themed.
- **Tabbed interface** — Overview / Strings / Tables / YARA / Raw JSON
  (`ttk.Notebook`) replaces the single tree+text split.
- **Visual data** — entropy grade bar (LOW/MED/HIGH color-coded), obfuscation
  confidence meter, file-type badge (PE/ELF/unknown) on the file card.
- **Progress + live status** — indeterminate progress bar and animated spinner
  while `rex_core`/YARA run, plus status-bar messages and toasts.
- **Rich tables** — sortable columns, per-table search/filter (Strings),
  copy-on-right-click, double-click-to-copy, and a global "Copy" toolbar button.
- **File-info dashboard** — card layout showing file, type badge, SHA256 with a
  copy button, size, string/indicator counts and obfuscation verdict.
- **Recent files** — persisted (JSON in `~/.config/rex_recent.json`) with a
  "Recent" toolbar menu and quick re-open.
- **Toolbar + shortcuts** — grouped, icon-labeled buttons; F3 (focus),
  F4 (open), F5 / Ctrl+R (analyze), Ctrl+S (save JSON), Ctrl+H (save HTML),
  Ctrl+C (copy), Ctrl+W (close).

### Fixed

N/A (UI-only release).

---

## What's New in 2.1.1

A maintenance release focused on correctness and repo hygiene.

- **Bug fixes**
  - `PeExports` JSON object is now properly closed (`...Entries:[...]}`); the
    previous missing brace produced malformed JSON for PE files with exports.
  - Empty / zero-byte inputs no longer emit garbage XOR candidates (e.g. a
    random `key` with an impossibly large `offset`); the XOR analyzer now
    returns zero candidates for empty files and checks its allocations.
  - Removed a duplicate `XOR_TOP` macro definition in `include/rex.h` that
    caused a compiler redefinition warning.
  - Suppressed the `-Wunused-parameter` warning for `detect_obfuscation`'s
    `data` argument (heuristics rely on `size`/counts only).
  - The regression suite's JSON schema now accepts `0..5` XOR candidates
    (instead of demanding exactly five), so tools reporting no candidates
    for pathological inputs validate cleanly.

- **Repo hygiene**
  - Removed temporary diagnostic/probe artifacts (`.buildlog.txt`,
    `.cap_empty.*`, `.shell_probe*`, `.smoke_*`, `.toolchain_probe.txt`,
    `_diag_hello.c`, `tests/_diag_launch.py`, ...) that had accumulated
    during Windows toolchain debugging.
  - `.gitignore` no longer blanket-ignores `run_tests.py` / `make_samples.py`
    (they are tracked test infrastructure) or the `rex_core_bin` diagnostic.

---

## What's New in 2.1.0

- **PE import/export table parsing**
  - `rex_core --json` now emits `PeImports` (`Dll` + `Functions`, with
    ordinal-only thunks rendered as `#N`) and `PeExports` (`Module`, `Count`,
    named entries carrying `Ordinal` and `Rva`).
  - Human output lists imports per DLL and exported symbols (bounded).

- **YARA per-string match offsets** (`make YARA=1`)
  - Native scans render every matched string with its byte offset and length:
    `$a @ 0xf000 (64 bytes)`, capped per rule to keep reports small.

- **XOR decode preview tuning**
  - Candidate previews select the longest contiguous printable run inside the
    analysis window instead of bailing at the first non-printable byte, and
    files smaller than the analysis window are now processed correctly.

- **HTML report generation**
  - `python3 rex.py sample.bin --html report.html` produces a standalone,
    escaping-safe report page; the GUI has a "Save HTML" button.

---

## What’s New in 2.0.0

- **Obfuscation / encryption heuristics (probabilistic)**
  - Adds report fields: `ObfuscationType`, `ObfuscationConfidence`, `ObfuscationSignals`.
  - Useful for triage: identifies patterns consistent with packing/encoding and simple XOR-like behavior.
  - Not a cryptographic identification engine.

- **Richer JSON output compatible with the GUI**
  - Ensures fields required by `rex.py` are present for visualization.

- **Indicator surfacing**
  - Extracted strings are classified into URL / IPv4 / filesystem-path / API-like hits.
  - Emitted as the report field `Indicators`.

- **Optional native YARA scanning** (`make YARA=1`)
  - `--yara rules.yar` now scans the in-memory image via libyara and reports matched rule IDs.
  - Without that build flag, the Python layer (`yara-python` or the `yara` CLI) still covers it.

- **Optional Capstone disassembly** (`make CAPSTONE=1`)
  - Entry-region instructions rendered in human output and the `Disassembly` JSON field.

---

## Disclaimer & Responsible Use (Legal)

REX is intended for **authorized** and **lawful** security research and education.

- **Static analysis only**: results are heuristics and may be inaccurate.
- **No malware distribution**: REX does not include or distribute malware samples.
- Analyze binaries only in an **isolated environment** (VM/sandbox/offline lab).

This project is licensed under the **Apache License 2.0**.

---

## Features

### Binary Fingerprinting

REX provides:

- SHA-256 hash calculation
- File size detection
- File type identification (basic magic-byte heuristics)

Supported formats:

- Windows PE
- Linux ELF
- ZIP/APK/JAR
- PDF
- Scripts

### String Analysis

REX extracts:

- ASCII strings
- UTF-16LE strings

It also attempts to surface likely indicators inside extracted data (best-effort heuristics).

### Entropy Analysis

Entropy analysis helps identify:

- Packed binaries
- Encrypted/obfuscated sections
- Encoded payload characteristics

Features:

- Full file entropy calculation
- Sliding-window entropy analysis

### Binary Structure Parsing

#### ELF Support

Current analysis:

- ELF header validation
- Section extraction (name/size/offset)

#### PE Support

Current analysis:

- DOS header validation
- PE signature detection
- Section extraction (name/raw size/raw pointers)

### YARA Integration

REX supports YARA-based detection workflows.

Example:

```bash
python3 rex.py malware.exe --yara rules/example.yar
```

### XOR / Simple Encoding Hints

REX includes basic single-byte XOR analysis to suggest candidate keys and offsets.

---

## JSON Output

REX supports machine-readable JSON reports.

Example (schema highlights):

```json
{
  "File": "sample.exe",
  "SHA256": "...",
  "Type": "PE",
  "Entropy": 6.8,
  "Indicators": ["[url] http://c2.example.com/p", "[ipv4] 192.168.13.37"],
  "AsciiStrings": ["..."],
  "Utf16Strings": ["..."],
  "XorCandidates": [{"key": 55, "score": 40210, "offset": 0, "preview": "..."}],
  "ElfSections": [],
  "PeSections": [{"name": ".text", "raw_size": 64, "raw_ptr": 148}],
  "ObfuscationType": "...",
  "ObfuscationConfidence": 0.85,
  "ObfuscationSignals": ["..."]
}
```

JSON reports allow integration with:

- Security pipelines
- Research automation
- Training environments

---

## Project Structure

```
REX/
├── src/
│   ├── main.c
│   ├── file.c
│   ├── hash.c
│   ├── entropy.c
│   ├── strings.c
│   ├── pe.c
│   ├── elf.c
│   ├── xor.c
│   ├── obfuscation.c
│   ├── json.c
│   ├── yara_scan.c     # native YARA scanning (WITH_YARA builds)
│   └── disasm.c        # Capstone entry-region disassembly (WITH_CAPSTONE)
├── include/
│   └── rex.h
├── rules/
│   └── example.yar
├── tests/
│   ├── make_samples.py # deterministic synthetic sample generator
│   └── run_tests.py    # regression/smoke harness (`make test`)
├── docs/
├── rex.py              # CLI + HTML report + GUI launcher
├── rex_gui.py          # redesigned dark dashboard (v2.1.2 GUI)
├── Makefile
└── README.md
```

---

## Installation

### Requirements

#### Linux

Install dependencies:

```bash
sudo apt update
sudo apt install build-essential libssl-dev
```

Optional YARA support:

```bash
sudo apt install yara libyara-dev
```

Optional Capstone support:

```bash
sudo apt install libcapstone-dev
```

---

## Build

Clone the repository:

```bash
git clone https://github.com/yeabsira-mihret/REX.git
cd REX
```

Compile (Linux):

```bash
make
```

Compile (Windows / MSYS2):

```bash
make winbuild
```

Optionally enable features:

```bash
make CAPSTONE=1 YARA=1
```

```bash
make
```

Run:

```bash
./rex_core sample.bin
```

### Tests

Generate a synthetic corpus (no real malware) and validate the engine:

```bash
make test          # builds rex_core, then runs python3 tests/run_tests.py
```

With the optional engines enabled:

```bash
sudo apt install libyara-dev libcapstone-dev
make clean && make CAPSTONE=1 YARA=1 && make test
```

---

## Python Interface

REX provides a Python interface for easier usage.

Run:

```bash
python3 rex.py sample.bin
```

Generate JSON output:

```bash
python3 rex.py sample.bin --json
```

Save report:

```bash
python3 rex.py sample.bin --json -o report.json
```

Generate standalone HTML report (escaping-safe):

```bash
python3 rex.py sample.bin --html report.html
```

---

## Analysis Workflow

```
Suspicious Binary
        |
        v
REX Analysis Engine
        |
        +---- File Identification
        +---- Hash Calculation
        +---- String Extraction
        +---- Entropy Analysis
        +---- PE/ELF Parsing
        +---- XOR / Encoding Hints
        +---- Obfuscation Heuristics
        +---- YARA Detection
        |
        v
Automated Report
        |
        v
Manual Reverse Engineering
```

---

## Roadmap

### Version 2.x

Planned features:

- [ ] Improved PE parser
- [ ] Improved ELF parser
- [x] Import/export analysis *(PE directories landed in 2.1.0; ELF dynamic
        symbols remain on the backlog)*
- [ ] Function identification
- [ ] Embedded file detection
- [x] Improved YARA engine *(native libyara scanning shipped in 2.0.0; PE/ELF hardening also landed — see CHANGELOG)*
- [x] HTML report generation *(shipped in 2.1.0 via `rex.py --html`)*
- [ ] Interactive GUI dashboard

---

## Future Goals

Long-term vision:

- Multi-platform support
- Malware triage automation
- Plugin architecture
- Community rule sharing
- Educational reverse engineering labs
- Collaboration between security researchers

---

## Contributing

Contributions are welcome.

You can contribute through:

- Bug reports
- Feature requests
- Code improvements
- Documentation
- Detection rules
- Testing

Please read `CONTRIBUTING.md` before submitting changes.

---

## Security

If you discover a security issue, please read `SECURITY.md` for responsible disclosure instructions.

---

## License

REX is licensed under the Apache License 2.0.

Copyright © 2026 Yeabsira Mihret

See [`LICENSE`](LICENSE) for details. Source files carry
`SPDX-License-Identifier: Apache-2.0` headers.

### Third-party components

Built binaries link against **OpenSSL** (`libcrypto`, required) and may also
link optional **YARA** and **Capstone** libraries depending on build flags.
Their licenses (Apache-2.0 / BSD-3-Clause / OpenSSL-SSLeay dual) govern those
components and require attribution when redistributing — attributions live in
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md). Keep that file together
with `LICENSE` in any redistribution of REX or derivative works.

---

## Author

**Yeabsira Mihret**

Reverse Engineer | Software Developer | Security Researcher

GitHub: [https://github.com/yeabsira-mihret](https://github.com/yeabsira-mihret)

---

<p align="center">
Built for learning, research, and the future of reverse engineering.
</p>

![Version](https://img.shields.io/badge/version-2.1.2-blue)

![Build](https://github.com/yeabsira-mihret/REX/actions/workflows/build.yml/badge.svg)

![License](https://img.shields.io/badge/license-Apache%202.0-blue)

![Language](https://img.shields.io/badge/C-C11-blue)

