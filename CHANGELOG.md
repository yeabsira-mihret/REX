# Changelog

All notable changes to REX are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

## [Unreleased]

See `TODO.md` for the active backlog: YARA per-string match offsets, XOR
preview tuning, HTML report generation, import/export table parsing,
deeper PE/ELF feature extraction.
