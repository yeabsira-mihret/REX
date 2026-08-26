#!/usr/bin/env python3

# REX - Reverse Engineering Explorer
# Copyright 2026 Yeabsira Mihret
# SPDX-License-Identifier: Apache-2.0

"""
make_samples.py - synthetic sample generator for the REX test suite.

Builds a deterministic corpus (stdlib only, no real malware) exercising every
analysis path in rex_core: type fingerprinting, PE/ELF parsing, string/IOC
extraction, XOR candidate recovery, high-entropy heuristics and malformed
inputs for crash-resistance checks.

Usage:
    python3 tests/make_samples.py [outdir]

Importable: build_all(outdir) -> dict[sample_name, absolute_path]
"""

import os
import struct
import random

SEED = 1337


# --------------------------------------------------------------------------
# Format builders
# --------------------------------------------------------------------------

def build_elf():
    """Minimal but valid ELF64 with a null section, .text and .shstrtab."""
    text = bytes(range(0x100)) * 4                       # 1024-byte payload
    strtab = b"\x00.text\x00.shstrtab\x00"

    text_off = 64
    st_off = text_off + len(text)
    base = st_off + len(strtab)
    shoff = base + ((-base) % 8)                          # align to 8
    total = shoff + 3 * 64                                # Elf64_Shdr = 64 bytes

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8,   # ELF64, LSB, SysV
        2,            # ET_EXEC
        62,           # EM_X86_64
        1,            # version
        0x401000,     # entry
        0,            # phoff
        shoff,
        0,            # flags
        64,           # ehsize
        0, 0,         # phentsize, phnum
        64,           # shentsize
        3,            # shnum (null, .text, .shstrtab)
        2,            # shstrndx
    )

    def shdr(name, typ, off_, size_):
        return struct.pack("<IIQQQQIIQQ", name, typ, 0, 0, off_, size_,
                           0, 0, 16, 0)

    img = bytearray(total)
    img[0:64] = ehdr
    img[text_off:text_off + len(text)] = text
    img[st_off:st_off + len(strtab)] = strtab

    tab = shdr(0, 0, 0, 0)
    tab += shdr(1, 1, text_off, len(text))                # .text  PROGBITS
    tab += shdr(7, 3, st_off, len(strtab))                # .shstrtab STRTAB
    img[shoff:shoff + len(tab)] = tab
    return bytes(img)


def build_pe():
    """Minimal valid PE32+ style image: DOS header, COFF, two sections."""
    nsec = 2
    content = 0x40
    header_end = 0x40 + 4 + 20 + nsec * 40
    raw1 = header_end
    raw2 = raw1 + content
    total = raw2 + content

    dos = b"MZ" + b"\x00" * 58 + struct.pack("<i", 0x40)

    def sechdr(name, vsize, va, rsize, rptr, chars):
        return struct.pack("<8sIIIIIIHHI", name, vsize, va, rsize, rptr,
                           0, 0, 0, 0, chars)

    img = bytearray(total)
    img[0:64] = dos
    img[0x40:0x44] = b"PE\x00\x00"
    img[0x44:0x44 + 20] = struct.pack("<HHIIIHH",
                                      0x8664,            # Machine x64
                                      nsec,
                                      0x60000000,        # TimeDateStamp
                                      0, 0,              # symbol table
                                      0,                 # SizeOfOptionalHeader
                                      0x0022)            # Characteristics

    sectab = 0x40 + 4 + 20
    table = (sechdr(b".text", content, 0x1000, content, raw1, 0x60000020) +
             sechdr(b".rdata", content, 0x2000, content, raw2, 0x40000040))
    img[sectab:sectab + len(table)] = table

    blob = bytes((i * 7 + 11) & 0xFF for i in range(content))
    img[raw1:raw1 + content] = blob
    img[raw2:raw2 + content] = blob[::-1]
    return bytes(img)


def build_xor_payload(key=0x37):
    """Single-byte-XOR-encoded repeating ASCII text; recoverable by rex_core."""
    tile = b"REXPAYLOAD_MARKER_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789 "
    data = (tile * 48)[:2048]
    return bytes(b ^ key for b in data)


PLAIN_TEXT = (
    b"REX_PAYLOAD_MARKER\n"
    b"http://evil.example.com/payload.php\n"
    b"ftp://drop.test.invalid/c2.exe\n"
    b"192.168.13.37\n"
    b"C:\\Users\\victim\\AppData\\Local\\Temp\\svchost.exe\n"
    b"VirtualAlloc CreateProcess WriteFile Recv\n"
    b"kernel32.dll user32.dll\n"
)


# --------------------------------------------------------------------------
# Corpus assembly
# --------------------------------------------------------------------------

def _rand_bytes(rng, n):
    return bytes(rng.randrange(256) for _ in range(n))


def build_all(outdir=None):
    outdir = outdir or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    "samples")
    os.makedirs(outdir, exist_ok=True)

    rng = random.Random(SEED)

    samples = {
        "plain.bin": PLAIN_TEXT,
        "pe_sample.exe": build_pe(),
        "elf_sample.bin": build_elf(),
        "zipish.zip": b"PK\x03\x04" + _rand_bytes(rng, 512),
        "doc.pdf": b"%PDF-1.7\n% synthetic test document\n%%EOF\n",
        "script.sh": b"#!/bin/sh\necho hello from rex test\n",
        "randpack.bin": _rand_bytes(rng, 6144),           # high entropy
        "xor_payload.bin": build_xor_payload(),

        # Malformed inputs: parsers must reject them gracefully (no crash).
        "fuzz_truncated_pe.bin": build_pe()[:12],
        "fuzz_bad_lfanew.exe": (build_pe()[:60] +
                                struct.pack("<i", 0xFFFFFFF0) +
                                build_pe()[64:]),
        "fuzz_nsec_huge.exe": bytearray(build_pe())[:96],
        "fuzz_elf_shnum_huge.elf": build_elf()[:120],
        "empty.bin": b"",
        "tiny.bin": b"MZ",
    }
    # Claim an absurd NumberOfSections inside the truncated COFF header.
    nb = bytearray(samples["fuzz_nsec_huge.exe"])
    if len(nb) >= 70:
        nb[68:70] = struct.pack("<H", 0xFFFF)
        samples["fuzz_nsec_huge.exe"] = bytes(nb)

    paths = {}
    for name, blob in samples.items():
        p = os.path.join(outdir, name)
        with open(p, "wb") as f:
            f.write(blob)
        paths[name] = os.path.abspath(p)
    return paths


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else None
    made = build_all(target)
    print(f"[+] wrote {len(made)} samples:")
    for name, p in sorted(made.items()):
        print(f"    {name:28s} {os.path.getsize(p):>8d} bytes")

