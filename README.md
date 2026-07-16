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

## What’s new (vNext)

- **Obfuscation / encryption heuristics (probabilistic)**
  - Adds report fields: `ObfuscationType`, `ObfuscationConfidence`, `ObfuscationSignals`.
  - Useful for triage: identifies patterns consistent with packing/encoding and simple XOR-like behavior.
  - Not a cryptographic identification engine.

- **Richer JSON output compatible with the GUI**
  - Ensures fields required by `rex.py` are present for visualization.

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
  "AsciiStrings": ["..."],
  "Utf16Strings": ["..."],
  "XorCandidates": [
    {"key": 42, "score": 1234, "offset": 9876, "preview": "..."}
  ],
  "ElfSections": [
    {"name": ".text", "size": 123, "offset": 456}
  ],
  "PeSections": [
    {"name": ".text", "raw_size": 123, "raw_ptr": 456}
  ],
  "ObfuscationType": "Packed/Encrypted + Simple XOR-like",
  "ObfuscationConfidence": 0.63,
  "ObfuscationSignals": [
    "High overall entropy (packed/encrypted likely)",
    "Single-byte XOR candidates found"
  ]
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
│   └── json.c
├── include/
│   └── rex.h
├── rules/
│   └── example.yar
├── tests/
├── docs/
├── rex.py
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

---

## Build

Clone the repository:

```bash
git clone https://github.com/yeabsira-mihret/REX.git
cd REX
```

Compile:

```bash
make
```

Run:

```bash
./rex_core sample.bin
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
- [ ] Import/export analysis
- [ ] Function identification
- [ ] Embedded file detection
- [ ] Improved YARA engine
- [ ] HTML report generation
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

See `LICENSE` for details.

---

## Author

**Yeabsira Mihret**

Reverse Engineer | Software Developer | Security Researcher

GitHub: [https://github.com/yeabsira-mihret](https://github.com/yeabsira-mihret)

---

<p align="center">
Built for learning, research, and the future of reverse engineering.
</p>

![Build](https://github.com/yeabsira-mihret/REX/actions/workflows/build.yml/badge.svg)

![License](https://img.shields.io/badge/license-Apache%202.0-blue)

![Language](https://img.shields.io/badge/C-C11-blue)

