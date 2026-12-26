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


def python_selfcheck():
    """Pure-python regression coverage that runs even without a built core."""
    try:
        sys.path.insert(0, ROOT)
        import rex                                        # noqa: E402
    except Exception as exc:
        record("py: rex importable", False, repr(exc))
        return False

    doc = {
        "File": "evil.bin", "Size": 42, "SHA256": "a" * 64,
        "Type": "Unknown", "TypeDetail": "", "Entropy": 7.53,
        "ObfuscationType": "Test-Packed", "ObfuscationConfidence": 0.91,
        "ObfuscationSignals": ["High overall entropy"],
        "Indicators": ["[url] http://x.example/<script>evil"],
        "AsciiStrings": ["<img src=x onerror=alert(1)>"],
        "Utf16Strings": [],
        "XorCandidates": [{"key": 55, "score": 900, "offset": 3,
                           "preview": "REXPAYLOAD_MARKER"}],
        "ElfSections": [],
        "PeHeader": {"Machine": "X64", "MachineRaw": 34404, "Magic": 523,
                     "Format": "PE32+", "Timestamp": 1610612736,
                     "Characteristics": 34, "EntryPoint": 4096,
                     "ImageBase": 5368709120, "SectionAlignment": 4096,
                     "FileAlignment": 16, "SizeOfImage": 24576,
                     "Subsystem": "WINDOWS_CUI", "SubsystemRaw": 3},
        "SecurityMitigations": {"Format": "PE", "ASLR": True, "NX": True,
                                "Canary": False, "RELRO": "n/a",
                                "HighEntropyVA": True, "CFG": False,
                                "NoSEH": False, "ForceIntegrity": False,
                                "DllCharacteristics": 352},
        "PeSections": [{"name": ".text", "raw_size": 64, "raw_ptr": 496,
                        "virt_size": 64, "virt_addr": 4096,
                        "chars": 0x60000020, "flags": "CODE EXEC READ"}],
        "PeImports": [{"Dll": "kernel32.dll",
                       "Functions": ["CreateFileA", "#7"]}],
        "PeExports": {"Module": "rexsample.dll", "Count": 2,
                      "Entries": [{"Name": "OpenEvilPayload",
                                   "Ordinal": 1, "Rva": 4096}]},
    }
    try:
        page = rex.build_html_report(doc)
    except Exception as exc:
        record("py: html generation", False, repr(exc))
        return False

    good = ("<html" in page.lower()
            and "&lt;script&gt;" in page          # untrusted data escaped
            and "<img src=x" not in page
            and "REXPAYLOAD_MARKER" in page       # xor preview rendered
            and "kernel32.dll" in page            # imports rendered
            and "OpenEvilPayload" in page         # exports rendered
            and "PE32+" in page                   # PE header rendered
            and "CODE EXEC READ" in page          # section flags rendered
            and "Security mitigations" in page)   # mitigations rendered
    record("py: html render + escaping", good)
    return good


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
              "ElfSections", "PeSections", "ObfuscationSignals",
              "ElfSymbols", "ElfDynamicSymbols"):
        need(isinstance(d.get(k), list), f"{k} not a list")
    xors = d.get("XorCandidates")
    need(isinstance(xors, list) and 0 <= len(xors) <= 5,
         f"XorCandidates must have 0..5 entries, got {xors!r:.60}")
    if isinstance(xors, list) and 0 <= len(xors) <= 5:
        need(all(isinstance(c.get("key"), int) and 0 < c["key"] < 256
                 for c in xors), "bad xor keys")
        need(all(isinstance(c.get("score"), int) for c in xors),
             "non-int xor score")

    imps = d.get("PeImports")
    need(isinstance(imps, list), "PeImports not a list")
    need(all(isinstance(x.get("Dll"), str)
             and isinstance(x.get("Functions"), list)
             for x in (imps or [])), "bad PeImports shape")

    exps = d.get("PeExports")
    need(isinstance(exps, dict) and isinstance(exps.get("Entries"), list),
         "bad PeExports shape")
    need(all(isinstance(e.get("Name"), str)
             and isinstance(e.get("Ordinal"), int)
             for e in (exps.get("Entries") or [])), "bad export entries")

    psecs = d.get("PeSections") or []
    need(all(isinstance(s.get("virt_size"), int)
             and isinstance(s.get("virt_addr"), int)
             and isinstance(s.get("chars"), int)
             and isinstance(s.get("flags"), str)
             for s in psecs), "bad PeSections extended fields")

    ph = d.get("PeHeader")
    if ph is not None:
        need(isinstance(ph, dict)
             and isinstance(ph.get("Machine"), str)
             and isinstance(ph.get("Format"), str)
             and isinstance(ph.get("EntryPoint"), int)
             and isinstance(ph.get("ImageBase"), int)
             and isinstance(ph.get("Subsystem"), str), "bad PeHeader shape")

    sm = d.get("SecurityMitigations")
    if sm is not None:
        need(isinstance(sm, dict)
             and sm.get("Format") in ("PE", "ELF")
             and isinstance(sm.get("ASLR"), bool)
             and isinstance(sm.get("NX"), bool)
             and isinstance(sm.get("Canary"), bool)
             and isinstance(sm.get("RELRO"), str),
             "bad SecurityMitigations shape")
    record(f"{tag}: schema", ok, "; ".join(reasons))
    return ok


def main():
    html_ok = python_selfcheck()                      # runs regardless of core

    core = find_core()
    if not core:
        print("[SKIP] rex_core binary not found -- build it first (make).")
        passed = sum(1 for r in RESULTS if r)
        failed = len(RESULTS) - passed
        if failed:
            print(f"\n=== REX self-test (python-only): "
                  f"{passed} passed, {failed} failed ===")
            return 1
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
           pnames[:2] == [".text", ".rdata"], f"sections={pnames}")
    record("pe: import/export sections parsed",
           pnames[2:] == [".idata", ".edata"], f"sections={pnames}")
    sized_ok = bool(psecs) and all(
        isinstance(s.get("raw_size"), int) and s["raw_size"] > 0
        for s in psecs)
    record("pe: raw section sizes positive", sized_ok)
    sec_flags_ok = (bool(psecs)
                    and "CODE" in psecs[0].get("flags", "")
                    and "EXEC" in psecs[0].get("flags", "")
                    and psecs[0].get("virt_addr") == 0x1000)
    record("pe: section flags and VA decoded", sec_flags_ok,
           f"text={psecs[0] if psecs else None}")

    ph = (d or {}).get("PeHeader") or {}
    hdr_ok = (ph.get("Format") == "PE32+"
              and ph.get("Machine") == "X64"
              and ph.get("Subsystem") == "WINDOWS_CUI"
              and ph.get("EntryPoint") == 0x1000
              and ph.get("ImageBase") == 0x140000000
              and ph.get("SizeOfImage") == 0x6000)
    record("pe: header fields parsed", hdr_ok, f"PeHeader={ph}")

    # ---- PE import/export table walking --------------------------------------
    imps = (d or {}).get("PeImports") or []
    dll0 = imps[0].get("Dll") if imps else None
    fnames = list(imps[0].get("Functions", [])) if imps else []
    record("pe: kernel32.dll import parsed",
           dll0 == "kernel32.dll" and len(fnames) >= 2,
           f"dll={dll0!r} funcs={fnames!r:.120}")
    record("pe: imported names recovered",
           "CreateFileA" in fnames and "VirtualAlloc" in fnames,
           f"funcs={fnames!r:.120}")

    exps_obj = (d or {}).get("PeExports") or {}
    enames = [e.get("Name") for e in exps_obj.get("Entries", [])]
    eords = [e.get("Ordinal") for e in exps_obj.get("Entries", [])]
    wanted = {"OpenEvilPayload", "WriteDropperFile"}
    missing = wanted - set(x for x in enames if x)
    record("pe: export module named",
           exps_obj.get("Module") == "rexsample.dll",
           f"module={exps_obj.get('Module')!r}")
    record("pe: exports recovered",
           not missing and all(isinstance(o, int) and o >= 1 for o in eords),
           f"missing={sorted(missing)} ordinals={eords}")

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

