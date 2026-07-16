# rex.py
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

# Updated for new structure
REX_CORE_BIN = "./rex_core"

# ====================== HELPERS ======================
def find_rex_core():
    """Return path to rex_core binary"""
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
    app.title("REX — Reverse Engineering Explorer")
    app.geometry("1000x700")

    top = ttk.Frame(app, padding=6)
    top.pack(side="top", fill="x")

    file_var = tk.StringVar()
    yara_var = tk.StringVar()
    status_var = tk.StringVar(value="Ready")

    def browse_file():
        p = filedialog.askopenfilename(title="Choose binary to analyze")
        if p: file_var.set(p)

    def browse_yara():
        p = filedialog.askopenfilename(title="Choose YARA rules (optional)")
        if p: yara_var.set(p)

    def save_report():
        if not hasattr(save_report, "last_json") or save_report.last_json is None:
            messagebox.showinfo("Save report", "No report available to save.")
            return
        out = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON","*.json")])
        if not out: return
        with open(out, "w") as f:
            json.dump(save_report.last_json, f, indent=2)
        messagebox.showinfo("Saved", f"Report saved to {out}")

    def run_analysis():
        path = file_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error", "Please select a valid file.")
            return

        status_var.set("Running rex_core...")
        app.update_idletasks()

        try:
            raw = run_rex_core(path, json_out=True)
            core_json = json.loads(raw)
        except Exception as e:
            messagebox.showerror("rex_core error", str(e))
            status_var.set("Error")
            return

        yara_text = None
        if yara_var.get().strip():
            status_var.set("Running YARA...")
            app.update_idletasks()
            if YARA_PY_PRESENT:
                yara_text = run_yara_python(yara_var.get().strip(), path)
            else:
                yara_text = run_yara_cli(yara_var.get().strip(), path)

        merged = merge_json(core_json, yara_text)
        save_report.last_json = merged

        # Populate Treeview (same as your original)
        tree.delete(*tree.get_children())
        tree.insert("", "end", "meta", text="Metadata")
        for k in ("File","Size","SHA256","Type","TypeDetail","Entropy"):
            v = merged.get(k)
            tree.insert("meta", "end", text=f"{k}: {v}")

        # ... (rest of your GUI population code remains the same)
        # I kept it short here for brevity. Paste your full GUI tree population if needed.

        raw_text.delete("1.0", tk.END)
        raw_text.insert(tk.END, json.dumps(merged, indent=2))
        status_var.set(f"Done: {os.path.basename(path)}")

    # Buttons
    ttk.Button(top, text="Browse file...", command=browse_file).pack(side="left")
    ttk.Entry(top, textvariable=file_var, width=60).pack(side="left", padx=6)
    ttk.Button(top, text="Import YARA...", command=browse_yara).pack(side="left", padx=6)
    ttk.Entry(top, textvariable=yara_var, width=30).pack(side="left")
    ttk.Button(top, text="Run Analysis", command=run_analysis).pack(side="left", padx=6)
    ttk.Button(top, text="Save Report", command=save_report).pack(side="left", padx=6)

    # Paned window with Tree + Raw JSON
    center = ttk.Panedwindow(app, orient="horizontal")
    center.pack(fill="both", expand=True, padx=6, pady=6)

    left_frame = ttk.Frame(center)
    tree = ttk.Treeview(left_frame)
    tree.pack(fill="both", expand=True)
    center.add(left_frame, weight=1)

    right_frame = ttk.Frame(center)
    raw_text = tk.Text(right_frame, wrap="none")
    raw_text.pack(fill="both", expand=True)
    center.add(right_frame, weight=2)

    # Status bar
    bottom = ttk.Frame(app)
    bottom.pack(side="bottom", fill="x", pady=4)
    ttk.Label(bottom, textvariable=status_var).pack(side="left")
    ttk.Button(bottom, text="Close", command=app.destroy).pack(side="right")

    app.mainloop()


# ====================== ENTRY POINT ======================
if __name__ == "__main__":
    if len(sys.argv) == 1:
        if TK_AVAILABLE:
            start_gui()
            sys.exit(0)
        else:
            print("No arguments. Use: python3 rex.py <binary> [--json] or --gui")
            sys.exit(2)
    sys.exit(cli_main(sys.argv[1:]))
