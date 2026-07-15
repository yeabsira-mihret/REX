# Contributing to REX

Thank you for your interest in contributing to **REX (Reverse Engineering Explorer)**.

REX is an open-source reverse engineering automation platform built for security researchers, malware analysts, students, and developers.

Every contribution helps improve the project and grow the reverse engineering community.

---

# Ways to Contribute

There are many ways to contribute:

## Code Contributions

You can help by improving:

- Binary parsing
- PE/ELF analysis
- String extraction
- Entropy analysis
- YARA integration
- Reporting systems
- Performance improvements
- Cross-platform support

---

## Documentation

Documentation improvements are highly appreciated:

- Fixing errors
- Improving explanations
- Adding tutorials
- Creating examples
- Translating documentation

---

## Security Research

Security researchers can contribute:

- Bug reports
- Parser improvements
- Detection rules
- Test samples
- Research findings

---

## Testing

Help by testing REX on:

- Different operating systems
- Different binary formats
- Different architectures
- Large files
- Malformed files

---

# Before You Start

Before contributing:

1. Read the project documentation.
2. Check existing issues.
3. Avoid duplicate work.
4. Discuss large changes before implementation.

For major features, open an issue first.

---

# Development Setup

## Clone the Repository

```bash
git clone https://github.com/yeabsira-mihret/REX.git

cd REX
```

---

## Build REX

Install dependencies:

```bash
sudo apt update

sudo apt install build-essential libssl-dev
```

Optional:

```bash
sudo apt install yara libyara-dev
```

Build:

```bash
make
```

---

# Project Structure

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
│   └── json.c
│
├── include/
│   └── rex.h
│
├── rules/
│   └── example.yar
│
├── tests/
│
├── docs/
│
├── rex.py
└── Makefile
```

---

# Creating a Branch

Do not commit directly to `main`.

Create a feature branch:

```bash
git checkout -b feature/my-feature
```

Examples:

```bash
git checkout -b feature/elf-parser
git checkout -b feature/html-report
git checkout -b fix/parser-crash
```

---

# Commit Guidelines

Write clear commit messages.

Good examples:

```
Add PE import table parser

Improve entropy calculation performance

Fix ELF section parsing bug

Add YARA rule examples
```

Avoid:

```
update
changes
fix stuff
test
```

---

# Pull Request Guidelines

Before submitting a pull request:

Make sure:

- Code compiles successfully
- Existing functionality still works
- Changes are documented
- Commit messages are clear
- No unnecessary files are included

A good pull request should contain:

## Description

Explain:

- What changed
- Why it was changed
- How it was tested

Example:

```
Added ELF architecture detection.

Testing:
- Ubuntu 24.04
- ELF64 binaries
- GCC compiled samples
```

---

# Coding Guidelines

## C Code

Follow:

- Clear function names
- Modular design
- Proper memory management
- Error checking
- Comments for complex logic

Example:

Good:

```c
parse_pe_sections();
calculate_entropy();
extract_strings();
```

Avoid:

```c
doStuff();
process();
test();
```

---

## Python Code

Follow:

- PEP8 style
- Clear variable names
- Error handling
- Documentation for functions

---

# Security Guidelines

Because REX analyzes potentially malicious files:

Never include:

- Real malware samples
- Private company data
- Credentials
- Sensitive information

in pull requests.

For security vulnerabilities:

Please follow:

```
SECURITY.md
```

Do not create public issues containing:

- Exploit details
- Weaponized samples
- Sensitive information

---

# Adding Detection Rules

When adding YARA rules:

Include:

- Rule description
- Author information
- Detection purpose
- Test information

Example:

```yara
rule Example_Test_Rule
{
    meta:
        author = "Your Name"
        description = "Example detection rule"

    strings:
        $a = "example"

    condition:
        $a
}
```

---

# Community Guidelines

Please:

- Be respectful
- Help beginners
- Share knowledge
- Provide constructive feedback

Security communities grow through collaboration.

---

# License Agreement

By contributing to REX, you agree that your contributions will be licensed under the:

**Apache License 2.0**

unless otherwise stated.

---

# Thank You

Every contribution helps make REX better.

Together we can build a stronger reverse engineering and security research community.
