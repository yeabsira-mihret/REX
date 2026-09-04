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
    """Deterministic PE32+ style image exercising every parser path:
    four sections plus working import and export data directories."""
    optsz = 240                                  # full PE32+ optional header
    coff_off = 0x44                              # PE\0\0 then COFF
    opt_off = coff_off + 20                      # 0x58
    sectab_off = opt_off + optsz                 # 0x148
    nsec = 4                                     # .text .rdata .idata .edata
    sectab_len = nsec * 40                       # 160
    raw_start = ((sectab_off + sectab_len) + 15) // 16 * 16   # 496

    text_b = bytes((i * 7 + 11) & 0xFF for i in range(0x40))
    rdata_b = bytes(reversed(text_b))

    # ------------------------- import directory -------------------------
    dll_n = b"kernel32.dll\x00"
    ib1 = struct.pack("<H", 0) + b"CreateFileA\x00"
    ib2 = struct.pack("<H", 0) + b"VirtualAlloc\x00"
    ib1_sp = (len(ib1) + 1) // 2 * 2             # even-align each entry
    ib2_sp = (len(ib2) + 1) // 2 * 2
    ia_va = 0x3000                               # .idata virtual address

    off_thunk = (ib1_sp + ib2_sp + 7) // 8 * 8   # 8-align thunk arrays
    thunks = [(ia_va + 0), (ia_va + ib1_sp), 0]  # hint/name RVAs
    off_ft = off_thunk + 8 * len(thunks)
    off_dll = off_ft + 8 * len(thunks)
    off_desc = (off_dll + len(dll_n) + 7) // 8 * 8

    idata = bytearray(off_desc + 2 * 20)
    idata[0:len(ib1)] = ib1
    idata[ib1_sp:ib1_sp + len(ib2)] = ib2
    arr = struct.pack("<QQQ", *[t or 0 for t in (thunks[0], thunks[1], 0)])
    idata[off_thunk:off_thunk + 24] = arr
    idata[off_ft:off_ft + 24] = arr              # bound FirstThunk copy
    idata[off_dll:off_dll + len(dll_n)] = dll_n
    desc_of = struct.pack("<IIIII", ia_va + off_thunk, 0, 0,
                          ia_va + off_dll, ia_va + off_ft)
    idata[off_desc:off_desc + 20] = desc_of      # followed by zero descriptor
    idata_len = len(idata)

    # ------------------------- export directory -------------------------
    ea_va = 0x4000                               # .edata virtual address
    exp_self = b"rexsample.dll\x00"
    exp_a = b"OpenEvilPayload\x00"
    exp_b = b"WriteDropperFile\x00"
    str_off = 40 + 8 + 4 + 4 + 4                 # dir + EAT + names + ords
    o_self = str_off
    o_a = o_self + len(exp_self)
    o_b = o_a + len(exp_a)

    edata = bytearray(str_off + len(exp_self) + len(exp_a) + len(exp_b))
    struct.pack_into("<IIHHIIIIIII", edata, 0,
                     0, 0, 0, 0,                 # flags / timestamp / ver
                     ea_va + o_self,             # module name RVA
                     1,                          # OrdinalBase
                     2,                          # NumberOfFunctions
                     2,                          # NumberOfNames
                     ea_va + 40,                 # AddressOfFunctions
                     ea_va + 48,                 # AddressOfNames
                     ea_va + 56)                 # AddressOfNameOrdinals
    struct.pack_into("<II", edata, 40, 0x1000, 0x1010)     # function RVAs
    struct.pack_into("<II", edata, 48, ea_va + o_a, ea_va + o_b)
    struct.pack_into("<HH", edata, 56, 0, 1)               # ordinal indices
    edata[o_self:o_self + len(exp_self)] = exp_self
    edata[o_a:o_a + len(exp_a)] = exp_a
    edata[o_b:o_b + len(exp_b)] = exp_b
    edata_len = len(edata)

    secs = [(".text",  text_b,        0x1000, 0x60000020),
            (".rdata", rdata_b,       0x2000, 0x40000040),
            (".idata", bytes(idata),  ia_va,  0xC0000040),
            (".edata", bytes(edata),  ea_va,  0x40000040)]

    def align16(x):
        return (x + 15) // 16 * 16

    p = raw_start
    for _n, _b, _va, _c in secs:
        p += align16(len(_b))
    total = p                                    # end of last raw region

    dos = b"MZ" + b"\x00" * 58 + struct.pack("<i", 0x40)

    def sechdr(name, vsize, va, rsize, rptr, chars):
        return struct.pack("<8sIIIIIIHHI", name, vsize, va, rsize, rptr,
                           0, 0, 0, 0, chars)

    img = bytearray(total)
    img[0:64] = dos
    img[0x40:0x44] = b"PE\x00\x00"
    img[coff_off:coff_off + 20] = struct.pack("<HHIIIHH",
                                              0x8664,          # Machine x64
                                              nsec,
                                              0x60000000,      # TimeDateStamp
                                              0, 0,            # symbol table
                                              optsz,           # SizeOfOptionalHeader
                                              0x0022)          # Characteristics

    # PE32+ optional header with export/import data directories.
    opt = bytearray(optsz)
    struct.pack_into("<H", opt, 0, 0x20B)        # Magic PE32+
    struct.pack_into("<I", opt, 16, 0x1000)      # AddressOfEntryPoint
    struct.pack_into("<Q", opt, 24, 0x140000000) # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)      # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x10)        # FileAlignment
    struct.pack_into("<I", opt, 56, 0x6000)      # SizeOfImage
    struct.pack_into("<I", opt, 60, raw_start)   # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)           # Subsystem console
    struct.pack_into("<I", opt, 108, 16)         # NumberOfRvaAndSizes
    struct.pack_into("<II", opt, 112, ea_va, edata_len)         # dir0 exports
    struct.pack_into("<II", opt, 120, ia_va + off_desc,         # dir1 imports
                     idata_len)                                 # -> descriptors
    img[opt_off:opt_off + optsz] = opt

    table_len = sectab_len
    buf = bytearray()
    q = raw_start
    for name, blob, va, chars in secs:
        nb = name.encode() if isinstance(name, str) else name
        buf += sechdr(nb, len(blob), va, len(blob), q, chars)
        q += align16(len(blob))
    img[sectab_off:sectab_off + table_len] = buf[:table_len]

    q = raw_start
    for _name, blob, _va, _chars in secs:
        img[q:q + len(blob)] = blob
        q += align16(len(blob))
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


# Printable ASCII range is excluded so the "high entropy -> packed/encrypted"
# sample is also genuinely string-free (extract_ascii requires printable runs
# of >= MIN_STR_LEN). Uniform over the 161 non-printable byte values keeps the
# entropy at log2(161) ~= 7.33, comfortably above the 7.2 heuristic threshold.
_NONPRINT = tuple(b for b in range(256) if not (0x20 <= b <= 0x7E))


def _rand_bytes_np(rng, n):
    return bytes(rng.choice(_NONPRINT) for _ in range(n))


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
        "randpack.bin": _rand_bytes_np(rng, 6144),      # high entropy + string-free
        "xor_payload.bin": build_xor_payload(),

        # Malformed inputs: parsers must reject them gracefully (no crash).
        "fuzz_truncated_pe.bin": build_pe()[:12],
        "fuzz_bad_lfanew.exe": (build_pe()[:60] +
                                struct.pack("<I", 0xFFFFFFF0) +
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

