#!/usr/bin/env python3

# REX - Reverse Engineering Explorer
# Copyright 2026 Yeabsira Mihret
# SPDX-License-Identifier: Apache-2.0

"""
run_tests.py - regression/smoke test harness for rex_core.

Checks JSON report schema, format detection, PE/ELF parsing, XOR candidate
recovery, IOC extraction, obfuscation heuristics, and verifies that malformed
inputs never crash the tool.

Usage:
    make test                     (or: python3 tests/run_tests.py)

Requires a built rex_core binary; skips politely (exit 0) when absent.
"""

import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from make_samples import build_all   # noqa: E402

RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append(ok)
    tag = "PASS" if ok else "FAIL"
    suffix = f" :: {detail}" if detail and not ok else ""
    print(f"[{tag}] {name}{suffix}", flush=True)


def find_core():
    cands = []
    env = os.environ.get("REX_CORE_PATH")
    if env:
        cands.append(env)
    for n in ("rex_core", "rex_core.exe"):
        cands.append(os.path.join(ROOT, n))
        which = shutil.which(n)
        if which:
            cands.append(which)
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def analyze(core, path):
    """Run rex_core --json; return (dict_or_None, problem_or_None)."""
    p = subprocess.run([core, path, "--json"],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=120)
    problem = None
    if p.returncode < 0:
        problem = f"CRASHED: killed by signal {-p.returncode}"
    elif p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace").strip()
        problem = f"exit={p.returncode} stderr={err!r}"
    try:
        doc = json.loads(p.stdout.decode("utf-8"))
    except Exception as exc:
        problem = f"invalid JSON ({exc})" + (f" | {problem}" if problem else "")
        return None, problem
    return doc, problem


HEX64 = re.compile(r"^[0-9a-f]{64}$")


def check_schema(tag, d):
    """Validate the common JSON contract emitted by rex_core --json."""
    ok = True
    reasons = []

    def need(cond, why):
        nonlocal ok
        if not cond:
            ok = False
            reasons.append(why)

    need(isinstance(d.get("File"), str), "File not str")
    need(isinstance(d.get("Size"), int) and d["Size"] >= 0, "Size invalid")
    need(bool(HEX64.match(d.get("SHA256") or "")), "SHA256 not hex64")
    need(isinstance(d.get("Type"), str), "Type not str")
    ent = d.get("Entropy")
    need(isinstance(ent, (int, float)) and 0.0 <= float(ent) <= 8.0,
         f"Entropy out of range: {ent}")
    need(isinstance(d.get("ObfuscationType"), str), "ObfuscationType missing")
    conf = d.get("ObfuscationConfidence")
    need(isinstance(conf, (int, float)) and 0.0 <= float(conf) <= 1.0,
         f"ObfuscationConfidence invalid: {conf}")
    for k in ("AsciiStrings", "Utf16Strings", "Indicators",
              "ElfSections", "PeSections", "ObfuscationSignals"):
        need(isinstance(d.get(k), list), f"{k} not a list")
    xors = d.get("XorCandidates")
    need(isinstance(xors, list) and len(xors) == 5,
         f"XorCandidates must have 5 entries, got {xors!r:.60}")
    if isinstance(xors, list) and len(xors) == 5:
        need(all(isinstance(c.get("key"), int) and 0 < c["key"] < 256
                 for c in xors), "bad xor keys")
        need(all(isinstance(c.get("score"), int) for c in xors),
             "non-int xor score")
    record(f"{tag}: schema", ok, "; ".join(reasons))
    return ok


def main():
    core = find_core()
    if not core:
        print("[SKIP] rex_core binary not found -- build it first (make).")
        return 0

    print(f"[*] using rex_core: {core}\n")
    S = build_all()

    # ---- schema over the well-formed corpus -------------------------------
    for name in ("plain.bin", "pe_sample.exe", "elf_sample.bin", "zipish.zip",
                 "doc.pdf", "script.sh", "randpack.bin", "xor_payload.bin"):
        d, prob = analyze(core, S[name])
        if prob is not None or d is None:
            record(f"{name}: ran clean", False, prob or "no output")
            continue
        check_schema(name.replace(".", "_"), d)

    # ---- type fingerprinting ----------------------------------------------
    expect = {"pe_sample.exe": "PE", "elf_sample.bin": "ELF",
              "zipish.zip": "ZIP", "doc.pdf": "PDF", "script.sh": "Script"}
    for name, want in sorted(expect.items()):
        d, prob = analyze(core, S[name])
        got = (d or {}).get("Type")
        record(f"{name}: detected as {want}", prob is None and got == want,
               f"got {got!r}, problem={prob}")

    # ---- section parsing ---------------------------------------------------
    d, _ = analyze(core, S["elf_sample.bin"])
    names = [s.get("name") for s in (d or {}).get("ElfSections", [])]
    record("elf: '.text' section parsed", ".text" in names, f"sections={names}")

    d, _ = analyze(core, S["pe_sample.exe"])
    psecs = (d or {}).get("PeSections", [])
    pnames = [s.get("name") for s in psecs]
    record("pe: '.text'/'.rdata' parsed",
           pnames == [".text", ".rdata"], f"sections={pnames}")
    sized_ok = bool(psecs) and all(
        isinstance(s.get("raw_size"), int) and s["raw_size"] == 0x40
        for s in psecs)
    record("pe: raw section sizes correct", sized_ok)

    # ---- XOR candidate recovery ---------------------------------------------
    d, _ = analyze(core, S["xor_payload.bin"])
    keys = [c.get("key") for c in (d or {}).get("XorCandidates", [])]
    record("xor: 0x37 recovered in top-5", 0x37 in keys, f"keys={keys}")
    if 0x37 in keys:
        top = next(c for c in d["XorCandidates"] if c["key"] == 0x37)
        record("xor: plaintext marker in preview",
               "REXPAYLOAD_MARKER" in top.get("preview", ""),
               f"preview={top.get('preview')!r}")

    # ---- IOC extraction -----------------------------------------------------
    d, _ = analyze(core, S["plain.bin"])
    inds = [str(x) for x in (d or {}).get("Indicators", [])]
    record("ioc: url surfaced",
           any("[url]" in x and "http://" in x for x in inds), f"inds={inds}")
    record("ioc: ipv4 surfaced", any("[ipv4]" in x for x in inds))
    record("ioc: windows path surfaced",
           any("[path]" in x and "svchost" in x for x in inds))
    record("ioc: api-like name surfaced",
           any("[api]" in x and "CreateProcess" in x for x in inds))

    # ---- obfuscation heuristic ----------------------------------------------
    d, _ = analyze(core, S["randpack.bin"])
    ent = float((d or {}).get("Entropy") or 0.0)
    conf = float((d or {}).get("ObfuscationConfidence") or 0.0)
    ascii_n = len((d or {}).get("AsciiStrings", []))
    record("obf: high entropy flag (>=7.2)", ent >= 7.2, f"entropy={ent}")
    record("obf: confident verdict (>0.6)", conf > 0.6, f"conf={conf}")
    record("obf: zero ascii strings", ascii_n == 0, f"ascii={ascii_n}")

    # ---- malformed-input resistance -----------------------------------------
    for name in ("fuzz_truncated_pe.bin", "fuzz_bad_lfanew.exe",
                 "fuzz_nsec_huge.exe", "fuzz_elf_shnum_huge.elf",
                 "empty.bin", "tiny.bin"):
        d, prob = analyze(core, S[name])
        record(f"fuzz: {name} no crash", d is not None and prob is None,
               prob or "")

    passed = sum(1 for r in RESULTS if r)
    failed = len(RESULTS) - passed
    print(f"\n=== REX self-test: {passed} passed, {failed} failed ===")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

