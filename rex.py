# REX - Reverse Engineering Explorer
# Copyright 2026 Yeabsira Mihret
# SPDX-License-Identifier: Apache-2.0

import os
import sys
import json
import html
import shutil
import subprocess
import argparse
from datetime import datetime

# GUI libs
try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    TK_AVAILABLE = True
except Exception:
    TK_AVAILABLE = False

# optional yara lib
try:
    import yara
    YARA_PY_PRESENT = True
except Exception:
    YARA_PY_PRESENT = False

__version__ = "2.2.0"

REX_CORE_BIN = "./rex_core"

# ====================== HELPERS ======================
def find_rex_core():
    env = os.environ.get("REX_CORE_PATH")
    if env and os.path.isfile(env) and os.access(env, os.X_OK):
        return env
    # On Windows the binary has a .exe extension.
    for name in ("rex_core.exe", "rex_core"):
        here = os.path.join(os.getcwd(), name)
        if os.path.isfile(here) and os.access(here, os.X_OK):
            return here
    which = shutil.which("rex_core")
    if which:
        return which
    which = shutil.which("rex_core.exe")
    if which:
        return which
    return None


def run_rex_core(path, json_out=True):
    binpath = find_rex_core()
    if not binpath:
        raise FileNotFoundError("rex_core binary not found. Build it with 'make' first.")
    cmd = [binpath, path]
    if json_out:
        cmd.append("--json")
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"rex_core failed: {p.stderr.strip()}")
    return p.stdout


def run_yara_cli(rules, path):
    yara_bin = shutil.which("yara")
    if not yara_bin:
        return None
    cmd = [yara_bin, "-s", rules, path]
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode > 1:
        return f"[yara error] {p.stderr.strip()}"
    return p.stdout


def run_yara_python(rules, path):
    if not YARA_PY_PRESENT:
        return None
    try:
        rules_compiled = yara.compile(filepath=rules)
        matches = rules_compiled.match(path)
        out_lines = []
        for m in matches:
            out_lines.append(f"Rule: {m.rule}, tags={m.tags}, meta={m.meta}")
            for s in m.strings:
                out_lines.append(f" {s[0]} @ {hex(s[1])}: {s[2]}")
        return "\n".join(out_lines) if out_lines else ""
    except Exception as e:
        return f"[yara-python error] {e}"


def merge_json(core_json, yara_text):
    if yara_text:
        core_json["yara"] = yara_text
    return core_json


def print_pretty_summary(j):
    print(f"File: {j.get('File')}")
    print(f"Size: {j.get('Size')} bytes")
    print(f"SHA256: {j.get('SHA256')}")
    print(f"Type: {j.get('Type')} {j.get('TypeDetail','')}")
    print(f"Entropy: {j.get('Entropy')}")

    ph = j.get("PeHeader")
    if isinstance(ph, dict):
        print(
            f"PE Header: {ph.get('Format')} ({ph.get('Machine')}) "
            f"entry=0x{int(ph.get('EntryPoint', 0)):x} "
            f"base=0x{int(ph.get('ImageBase', 0)):x} "
            f"subsys={ph.get('Subsystem')}"
        )

    sm = j.get("SecurityMitigations")
    if isinstance(sm, dict):
        if sm.get("Format") == "PE":
            print(
                f"Mitigations (PE): ASLR={'yes' if sm.get('ASLR') else 'no'} "
                f"NX={'yes' if sm.get('NX') else 'no'} "
                f"CFG={'yes' if sm.get('CFG') else 'no'} "
                f"HighEntropyVA={'yes' if sm.get('HighEntropyVA') else 'no'}"
            )
        else:
            print(
                f"Mitigations (ELF): PIE={'yes' if sm.get('ASLR') else 'no'} "
                f"NX={'yes' if sm.get('NX') else 'no'} "
                f"Canary={'yes' if sm.get('Canary') else 'no'} "
                f"RELRO={sm.get('RELRO', 'none')}"
            )

    inds = j.get("Indicators") or []
    if inds:
        print(f"\nIndicators ({len(inds)}):")
        for s in inds[:15]:
            print(f" {s}")

    if j.get("XorCandidates"):
        print("\nTop XOR candidates:")
        for c in j["XorCandidates"][:5]:
            print(f" key=0x{c['key']:02x} score={c['score']} offset={c['offset']} preview={c['preview']}")

    # ELF symbols (v2.2.0).
    syms = j.get("ElfSymbols") or []
    if syms:
        print(f"\nELF symbols ({len(syms)}):")
        for s in syms[:10]:
            print(f"  {s['name']:<32s} val=0x{s['value']:x} sz={s['size']} {s['type']}/{s['binding']}")

    # Embedded files (v2.2.0).
    emb = j.get("EmbeddedFiles") or []
    if emb:
        print(f"\nEmbedded files ({len(emb)}):")
        for e in emb[:10]:
            print(f"  [{e['type']}] {e['description']}")

    # Function hints (v2.2.0).
    fns = j.get("FunctionHints") or []
    if fns:
        print(f"\nFunction hints ({len(fns)}):")
        for f in fns[:10]:
            print(f"  0x{f['offset']:08x}  {f['type']:<10s} {f['arch']:<4s} conf={f['confidence']}")

    if j.get("yara"):
        print("\nYARA output (summary):")
        print(j["yara"] if isinstance(j["yara"], str) else json.dumps(j["yara"], indent=2))


# ====================== HTML REPORT ======================
_CSS = """
:root { --bg:#0e1116; --card:#161b22; --ink:#d7dde3; --muted:#8b949e;
        --acc:#58a6ff; --warn:#f0883e; --border:#21262d; }
* { box-sizing:border-box }
body { margin:0; padding:24px; color:var(--ink); background:var(--bg);
       font-family:'Segoe UI',system-ui,-apple-system,sans-serif; }
h1 { margin:0 0 2px; font-size:24px }
h2 { margin-top:30px; padding-bottom:6px; border-bottom:1px solid var(--border);
     font-size:17px }
.sub { color:var(--muted); margin-bottom:18px }
.card { background:var(--card); border:1px solid var(--border);
        border-radius:10px; padding:16px 18px; margin:14px 0 }
.meta { display:flex; flex-wrap:wrap; gap:20px }
.meta > div { min-width:190px }
.meta b { display:block; color:var(--muted); font-size:11px;
          letter-spacing:.07em; text-transform:uppercase }
table { width:100%; border-collapse:collapse; font-size:13px }
th, td { text-align:left; padding:6px 10px; border-bottom:1px solid var(--border);
         vertical-align:top }
th { color:var(--muted) }
pre { background:#0b0f14; border:1px solid var(--border); padding:12px;
      overflow:auto; border-radius:8px;
      font-family:Consolas,'Cascadia Mono',monospace; font-size:12px }
code { font-family:Consolas,'Cascadia Mono',monospace; font-size:12px }
.badge { display:inline-block; margin:2px 6px 2px 0; padding:2px 10px;
         border-radius:999px; background:#12233b; color:var(--acc);
         font-size:12px }
.badge.warn { background:#3a2312; color:var(--warn) }
ul.signals { margin:4px 0; padding-left:18px }
details summary { cursor:pointer; color:var(--acc) }
.muted { color:var(--muted) }
"""


def _hx(value):
    """HTML-escape anything that came out of an untrusted analysis."""
    return "" if value is None else html.escape(str(value))


def _table(headers, rows):
    if not rows:
        return '<p class="muted">No entries.</p>'
    head = "".join(f"<th>{_hx(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>"
                   for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def build_html_report(report_json):
    """Render a merged REX JSON report as a standalone HTML document.

    Every dynamic value passes through html.escape(): extracted strings,
    indicators and section names originate from untrusted binaries.
    """
    j = report_json or {}
    obf_type = _hx(j.get("ObfuscationType"))
    obf_conf = j.get("ObfuscationConfidence")
    conf_txt = (f"{float(obf_conf):.0%}"
                if isinstance(obf_conf, (int, float)) else "-")

    ind_rows = [str(s) for s in (j.get("Indicators") or [])]
    xor_rows = []
    for c in (j.get("XorCandidates") or []):
        key = c.get("key")
        xor_rows.append(
            [f"0x{int(key):02x}" if isinstance(key, int) else _hx(key),
             _hx(c.get("score")), _hx(c.get("offset")),
             f"<code>{_hx(c.get('preview'))}</code>"])

    imp_rows = [[f"<code>{_hx(d.get('Dll'))}</code>",
                 _hx(", ".join(d.get("Functions") or []))]
                for d in (j.get("PeImports") or [])]

    exp_obj = j.get("PeExports") or {}
    exp_rows = [[_hx(e.get("Name")), _hx(e.get("Ordinal")), _hx(e.get("Rva"))]
                for e in (exp_obj.get("Entries") or [])]
    mod = _hx(exp_obj.get("Module"))

    psec_rows = [[
        _hx(s.get("name")),
        f"0x{int(s.get('virt_addr')):x}" if isinstance(s.get("virt_addr"), int) else _hx(s.get("virt_addr")),
        _hx(s.get("virt_size")),
        f"0x{int(s.get('raw_ptr')):x}" if isinstance(s.get("raw_ptr"), int) else _hx(s.get("raw_ptr")),
        _hx(s.get("raw_size")),
        f"<code>{_hx(s.get('flags'))}</code>",
    ] for s in (j.get("PeSections") or [])]

    ph = j.get("PeHeader")
    pe_hdr_block = ""
    if isinstance(ph, dict):
        pe_hdr_block = (
            "<h2>PE header</h2><div class=\"card\"><div class=\"meta\">"
            f"<div><b>Format / Machine</b>{_hx(ph.get('Format'))} ({_hx(ph.get('Machine'))})</div>"
            f"<div><b>Subsystem</b>{_hx(ph.get('Subsystem'))}</div>"
            f"<div><b>Entry Point</b><code>0x{int(ph.get('EntryPoint', 0)):x}</code></div>"
            f"<div><b>Image Base</b><code>0x{int(ph.get('ImageBase', 0)):x}</code></div>"
            f"<div><b>Size of Image</b><code>0x{int(ph.get('SizeOfImage', 0)):x}</code></div>"
            f"<div><b>Align (Sec / File)</b><code>0x{int(ph.get('SectionAlignment', 0)):x} / 0x{int(ph.get('FileAlignment', 0)):x}</code></div>"
            f"<div><b>Timestamp</b>{_hx(ph.get('Timestamp'))}</div>"
            f"<div><b>Characteristics</b><code>0x{int(ph.get('Characteristics', 0)):04x}</code></div>"
            "</div></div>"
        )
    esec_rows = [[_hx(s.get("name")), _hx(s.get("size")),
                  _hx(s.get("offset"))] for s in (j.get("ElfSections") or [])]

    # ELF symbols (v2.2.0).
    syms = j.get("ElfSymbols") or []
    sym_rows = [[_hx(s.get("name")), f"0x{s.get('value'):x}",
                 _hx(s.get("size")), f"{s.get('type')}/{s.get('binding')}"]
                for s in syms]

    # Embedded files (v2.2.0).
    emb = j.get("EmbeddedFiles") or []
    emb_rows = [[_hx(e.get("type")), _hx(e.get("description"))] for e in emb]

    # Function hints (v2.2.0).
    fns = j.get("FunctionHints") or []
    fn_rows = [[f"0x{f.get('offset'):08x}", _hx(f.get("type")),
                _hx(f.get("arch")), _hx(f.get("confidence"))] for f in fns]

    sm = j.get("SecurityMitigations")
    mit_block = ""
    if isinstance(sm, dict):
        def _flag_badge(label, val):
            if val is None:
                return ""
            cls = "badge" if val else "badge warn"
            return f'<span class="{cls}">{_hx(label)}: {"ON" if val else "OFF"}</span>'

        badges = [
            _flag_badge("ASLR/PIE", sm.get("ASLR")),
            _flag_badge("NX/DEP", sm.get("NX")),
        ]
        if sm.get("Format") == "PE":
            badges.extend([
                _flag_badge("HighEntropyVA", sm.get("HighEntropyVA")),
                _flag_badge("CFG", sm.get("CFG")),
                _flag_badge("NoSEH", sm.get("NoSEH")),
                _flag_badge("ForceIntegrity", sm.get("ForceIntegrity")),
            ])
        else:
            relro = str(sm.get("RELRO") or "none").upper()
            rcls = "badge" if relro == "FULL" else "badge warn"
            badges.extend([
                _flag_badge("Canary", sm.get("Canary")),
                f'<span class="{rcls}">RELRO: {_hx(relro)}</span>',
            ])
        mit_block = (
            f"<h2>Security mitigations ({_hx(sm.get('Format'))})</h2>"
            f"<div class=\"card\">{''.join(badges)}</div>"
        )
    disasm = j.get("Disassembly")
    yara = j.get("yara", j.get("Yara"))
    yara_block = ""
    if yara:
        yara_text = (yara if isinstance(yara, str)
                     else json.dumps(yara, indent=2))
        yara_block = (f"<h2>YARA</h2><div class='card'>"
                      f"<pre>{_hx(yara_text)}</pre></div>")
    sig_html = "".join(f'<span class="badge warn">{_hx(s)}</span>'
                       for s in (j.get("ObfuscationSignals") or []))
    raw_json = json.dumps(j, indent=2, default=str)

    parts = [
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">',
        f"<title>REX Report - "
        f"{_hx(os.path.basename(str(j.get('File', ''))))}</title>",
        f"<style>{_CSS}</style>\n</head>\n<body>",
        "<h1>REX Analysis Report</h1>",
        f"<div class=\"sub\">Generated by REX v{_hx(__version__)} - "
        "static heuristics only, verify manually.</div>",

        "<div class=\"card\"><div class=\"meta\">"
        f"<div><b>File</b>{_hx(j.get('File'))}</div>"
        f"<div><b>Type</b>{_hx(j.get('Type'))} {_hx(j.get('TypeDetail') or '')}"
        "</div>"
        f"<div><b>Size</b>{_hx(j.get('Size'))} bytes</div>"
        f"<div><b>Entropy</b>{_hx(j.get('Entropy'))}</div>"
        "</div>"
        "<p style=\"margin-bottom:0\"><b>SHA256</b><br>"
        f"<code>{_hx(j.get('SHA256'))}</code></p></div>",

        f"<h2>Obfuscation heuristics</h2><div class=\"card\">{obf_type}"
        f" &mdash; confidence <strong>{conf_txt}</strong><br>"
        f"{sig_html or '<span class=muted>none</span>'}</div>",

        f"<h2>Indicators ({len(ind_rows)})</h2><div class=\"card\">"
        + "".join(f'<span class="badge">{_hx(x)}</span>' for x in ind_rows[:60])
        + ('' if len(ind_rows) <= 60 else
           f"<p class=\"muted\">...and {len(ind_rows) - 60} more "
           "(see JSON).</p>")
        + "</div>",

        "<h2>XOR candidates</h2><div class=\"card\">"
        + _table(["Key", "Score", "Offset", "Preview"], xor_rows) + "</div>",

        f"<h2>PE imports ({len(imp_rows)} modules)</h2>"
        "<div class=\"card\">"
        + _table(["DLL", "Functions"], imp_rows) + "</div>",

        (f"<h2>PE exports{f' of {mod}' if mod else ''} "
         f"({len(exp_rows)} names)</h2><div class=\"card\">"
         + _table(["Name", "Ordinal", "RVA"], exp_rows) + "</div>"),

        pe_hdr_block,
        mit_block,
        "<h2>PE sections</h2><div class=\"card\">"
        + _table(["Name", "Virt Addr", "Virt Size", "Raw Ptr", "Raw Size", "Flags"], psec_rows) + "</div>",
        "<h2>ELF sections</h2><div class=\"card\">"
        + _table(["Name", "Size", "Offset"], esec_rows) + "</div>",

        (f"<h2>ELF symbols ({len(sym_rows)})</h2><div class=\"card\">"
         + _table(["Name", "Value", "Size", "Type/Binding"],
                  sym_rows[:50]) + "</div>") if sym_rows else "",

        (f"<h2>Embedded files ({len(emb_rows)})</h2><div class=\"card\">"
         + _table(["Type", "Description"],
                  emb_rows[:50]) + "</div>") if emb_rows else "",

        (f"<h2>Function hints ({len(fn_rows)})</h2><div class=\"card\">"
         + _table(["Offset", "Type", "Arch", "Confidence"],
                  fn_rows[:50]) + "</div>") if fn_rows else "",

        yara_block,
        ("" if not disasm else
         "<h2>Disassembly (entry region)</h2><div class=\"card\">"
         f"<pre>{_hx(disasm)}</pre></div>"),

        "<details><summary>Full JSON report</summary>"
        f"<pre>{_hx(raw_json)}</pre></details>",
        "\n</body>\n</html>\n",
    ]
    return "\n".join(parts)


# ====================== GUI ======================
def start_gui():
    """Launch the redesigned v2.1.2 dashboard (rex_gui.py); fall back to the
    legacy Tk viewer if the new module cannot be loaded."""
    if not TK_AVAILABLE:
        print("Tkinter not available. Install python3-tk")
        return
    try:
        import rex_gui
    except Exception as exc:
        print("rex_gui unavailable, falling back to legacy GUI:", exc)
        _start_gui_legacy()
        return
    rex_gui.start_gui()


def _start_gui_legacy():
    if not TK_AVAILABLE:
        print("Tkinter not available. Install python3-tk")
        return

    app = tk.Tk()
    app.title(f"REX v{__version__} — Reverse Engineering Explorer")
    app.geometry("1100x750")

    top = ttk.Frame(app, padding=8)
    top.pack(side="top", fill="x")

    file_var = tk.StringVar()
    yara_var = tk.StringVar()
    status_var = tk.StringVar(value="Ready")

    def browse_file():
        p = filedialog.askopenfilename(title="Choose binary to analyze")
        if p:
            file_var.set(p)

    def browse_yara():
        p = filedialog.askopenfilename(title="Choose YARA rules (optional)")
        if p:
            yara_var.set(p)

    def save_report():
        if not hasattr(save_report, "last_json") or save_report.last_json is None:
            messagebox.showinfo("Save report", "No report available to save.")
            return
        out = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON","*.json")])
        if not out:
            return
        with open(out, "w") as f:
            json.dump(save_report.last_json, f, indent=2)
        messagebox.showinfo("Saved", f"Report saved to {out}")

    def save_html_report():
        j = getattr(save_report, "last_json", None)
        if j is None:
            messagebox.showinfo("Save HTML report", "Run an analysis first.")
            return
        out = filedialog.asksaveasfilename(defaultextension=".html",
                                           filetypes=[("HTML", "*.html")])
        if not out:
            return
        try:
            page = build_html_report(j)
        except Exception as exc:
            messagebox.showerror("HTML report error", str(exc))
            return
        with open(out, "w", encoding="utf-8") as f:
            f.write(page)
        messagebox.showinfo("Saved", f"HTML report saved to {out}")

    def run_analysis():
        path = file_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error", "Please select a valid file to analyze.")
            return

        status_var.set("Running rex_core...")
        app.update_idletasks()

        try:
            raw = run_rex_core(path, json_out=True)
            core_json = json.loads(raw)
        except Exception as e:
            messagebox.showerror("rex_core error", str(e))
            status_var.set("Error running rex_core")
            return

        yara_text = None
        if yara_var.get().strip():
            rules_path = yara_var.get().strip()
            status_var.set("Running YARA...")
            app.update_idletasks()
            if YARA_PY_PRESENT:
                yara_text = run_yara_python(rules_path, path)
            else:
                yara_text = run_yara_cli(rules_path, path)
            if yara_text is None:
                yara_text = "(yara not available)"

        merged = merge_json(core_json, yara_text)
        save_report.last_json = merged

        # Populate Treeview
        tree.delete(*tree.get_children())

        # Metadata
        tree.insert("", "end", "meta", text="Metadata")
        meta = merged
        for k in ("File", "Size", "SHA256", "Type", "TypeDetail", "Entropy"):
            v = meta.get(k)
            tree.insert("meta", "end", text=f"{k}: {v}")

        # Indicators of interest
        ind = merged.get("Indicators", [])
        ii = tree.insert("", "end", "ind", text=f"Indicators ({len(ind)})")
        for s in ind[:50]:
            tree.insert(ii, "end", text=s)

        # Obfuscation Signals (probabilistic)
        obf_type = merged.get("ObfuscationType")
        obf_conf = merged.get("ObfuscationConfidence")
        obf_signals = merged.get("ObfuscationSignals", [])
        ob = tree.insert("", "end", "obf", text="Obfuscation Signals")
        tree.insert(ob, "end", text=f"Type: {obf_type}")
        tree.insert(ob, "end", text=f"Confidence: {obf_conf}")
        for s in obf_signals[:50]:
            tree.insert(ob, "end", text=f"- {s}")

        # Strings
        si = tree.insert("", "end", "strings", 
                        text=f"Strings (ASCII: {len(merged.get('AsciiStrings',[]))}, UTF16: {len(merged.get('Utf16Strings',[]))})")
        for s in merged.get("AsciiStrings", [])[:200]:
            tree.insert(si, "end", text=s)

        # XOR Candidates
        xc = tree.insert("", "end", "xor", text="XOR Candidates")
        for c in merged.get("XorCandidates", []):
            tree.insert(xc, "end", text=f"key=0x{c['key']:02x} score={c['score']} offset={c['offset']} preview={c['preview']}")

        # ELF Sections
        es = tree.insert("", "end", "elf", text=f"ELF Sections ({len(merged.get('ElfSections',[]))})")
        for s in merged.get("ElfSections", []):
            tree.insert(es, "end", text=f"{s.get('name')} | size={s.get('size')} | offset={s.get('offset')}")

        # PE Sections
        ps = tree.insert("", "end", "pe", text=f"PE Sections ({len(merged.get('PeSections',[]))})")
        for s in merged.get("PeSections", []):
            tree.insert(ps, "end", text=f"{s.get('name')} | raw_size={s.get('raw_size')} | ptr={s.get('raw_ptr')}")


        # YARA
        if merged.get("yara"):
            yy = tree.insert("", "end", "yara", text="YARA Results")
            y_text = merged["yara"]
            if isinstance(y_text, str):
                for ln in y_text.splitlines()[:200]:
                    tree.insert(yy, "end", text=ln)
            else:
                tree.insert(yy, "end", text=json.dumps(y_text)[:500])

        # Raw JSON
        raw_text.delete("1.0", tk.END)
        raw_text.insert(tk.END, json.dumps(merged, indent=2))

        status_var.set(f"Done: {os.path.basename(path)} at {datetime.now().strftime('%H:%M:%S')}")

    # Controls
    ttk.Button(top, text="Browse file...", command=browse_file).pack(side="left", padx=4)
    ttk.Entry(top, textvariable=file_var, width=65).pack(side="left", padx=4)
    ttk.Button(top, text="YARA Rules...", command=browse_yara).pack(side="left", padx=4)
    ttk.Entry(top, textvariable=yara_var, width=35).pack(side="left", padx=4)
    ttk.Button(top, text="Run Analysis", command=run_analysis).pack(side="left", padx=8)
    ttk.Button(top, text="Save Report", command=save_report).pack(side="left", padx=4)
    ttk.Button(top, text="Save HTML", command=save_html_report).pack(side="left", padx=4)

    # Center area
    center = ttk.Panedwindow(app, orient="horizontal")
    center.pack(fill="both", expand=True, padx=8, pady=8)

    left_frame = ttk.Frame(center)
    tree = ttk.Treeview(left_frame)
    tree.pack(fill="both", expand=True)
    center.add(left_frame, weight=1)

    right_frame = ttk.Frame(center)
    raw_text = tk.Text(right_frame, wrap="none", font=("Consolas", 10))
    raw_text.pack(fill="both", expand=True)
    center.add(right_frame, weight=2)

    # Bottom status
    bottom = ttk.Frame(app)
    bottom.pack(side="bottom", fill="x", pady=6)
    ttk.Label(bottom, textvariable=status_var).pack(side="left", padx=8)
    ttk.Button(bottom, text="Close", command=app.destroy).pack(side="right", padx=8)

    app.mainloop()


# ====================== CLI ======================
def cli_main(argv):
    ap = argparse.ArgumentParser(prog="rex.py")
    ap.add_argument("binary", nargs="?", help="binary to analyze")
    ap.add_argument("--json", action="store_true", help="print JSON to stdout")
    ap.add_argument("--yara", help="yara rules file")
    ap.add_argument("-o", "--out", help="write report to JSON file")
    ap.add_argument("--html", metavar="PATH",
                    help="write a standalone HTML report to PATH")
    ap.add_argument("--gui", action="store_true", help="start GUI")
    ap.add_argument("--version", action="version",
                    version=f"rex.py {__version__}")
    args = ap.parse_args(argv)

    if args.gui:
        if not TK_AVAILABLE:
            print("Tkinter not available. Install python3-tk")
            return 2
        start_gui()
        return 0

    if not args.binary:
        ap.print_usage()
        print("Error: missing binary")
        return 2

    try:
        core_out = run_rex_core(args.binary, json_out=True)
        core_json = json.loads(core_out)
    except Exception as e:
        print("Error running rex_core:", e, file=sys.stderr)
        return 3

    yara_result = None
    if args.yara:
        if YARA_PY_PRESENT:
            yara_result = run_yara_python(args.yara, args.binary)
        else:
            yara_result = run_yara_cli(args.yara, args.binary)

    merged = merge_json(core_json, yara_result)

    if args.out:
        with open(args.out, "w") as f:
            json.dump(merged, f, indent=2)
        print(f"[+] Report saved to {args.out}")

    if args.html:
        try:
            page = build_html_report(merged)
            with open(args.html, "w", encoding="utf-8") as f:
                f.write(page)
            print(f"[+] HTML report saved to {args.html}")
        except Exception as e:
            print("Error writing HTML report:", e, file=sys.stderr)
            return 4

    if args.json and not args.out:
        print(json.dumps(merged, indent=2))
    elif not args.json:
        print_pretty_summary(merged)

    return 0


# ====================== ENTRY POINT ======================
if __name__ == "__main__":
    if len(sys.argv) == 1:
        if TK_AVAILABLE:
            start_gui()
            sys.exit(0)
        else:
            print("No arguments provided. Use --gui or provide a binary.")
            sys.exit(2)
    sys.exit(cli_main(sys.argv[1:]))
