# REX - Reverse Engineering Explorer
# Copyright 2026 Yeabsira Mihret
# SPDX-License-Identifier: Apache-2.0

import os
import sys
import json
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

__version__ = "2.0.0"

REX_CORE_BIN = "./rex_core"

# ====================== HELPERS ======================
def find_rex_core():
    env = os.environ.get("REX_CORE_PATH")
    if env and os.path.isfile(env) and os.access(env, os.X_OK):
        return env
    here = os.path.join(os.getcwd(), "rex_core")
    if os.path.isfile(here) and os.access(here, os.X_OK):
        return here
    which = shutil.which("rex_core")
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

    inds = j.get("Indicators") or []
    if inds:
        print(f"\nIndicators ({len(inds)}):")
        for s in inds[:15]:
            print(f" {s}")

    if j.get("XorCandidates"):
        print("\nTop XOR candidates:")
        for c in j["XorCandidates"][:5]:
            print(f" key=0x{c['key']:02x} score={c['score']} offset={c['offset']} preview={c['preview']}")
    if j.get("yara"):
        print("\nYARA output (summary):")
        print(j["yara"] if isinstance(j["yara"], str) else json.dumps(j["yara"], indent=2))


# ====================== GUI ======================
def start_gui():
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
