# REX - Reverse Engineering Explorer
# Copyright 2026 Yeabsira Mihret
# SPDX-License-Identifier: Apache-2.0
#
# v2.1.2 redesigned Tkinter dashboard.
# Implements the 8 UI/design ideas:
#   1. Modern dark theme        (custom ttk/ttktheme styling)
#   2. Tabbed interface         (ttk.Notebook: Overview/Strings/Tables/YARA/JSON)
#   3. Visual data              (entropy grade bar, confidence meter, file badge)
#   4. Progress + live status   (indeterminate progressbar, animated spinner text)
#   5. Rich tables              (sortable/searchable/copyable Treeviews)
#   6. File-info dashboard      (card layout, copyable SHA256)
#   7. Recent files menu        (persisted, quick re-open)
#   8. Toolbar + shortcuts      (grouped buttons, F3/F4/Ctrl+S/Ctrl+H/Ctrl+C)

import os
import json
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from datetime import datetime

# Reuse analysis + HTML tooling from rex.py without importing the CLI.
import rex

__version__ = rex.__version__

# ---------------------------------------------------------------------------
# Palette (matches the HTML report's dark theme)
# ---------------------------------------------------------------------------
BG      = "#0e1116"
BG_PAN  = "#161b22"
BG_INS  = "#0b0f14"
BG_HDR  = "#1c2129"
INK     = "#d7dde3"
MUTED   = "#8b949e"
ACC     = "#58a6ff"
ACC_HI  = "#79b8ff"
WARN    = "#f0883e"
DANGER  = "#f85149"
OK      = "#3fb950"
BORDER  = "#21262d"
SEL     = "#1f3a5f"
FNT     = ("Segoe UI", 10)
FNT_B   = ("Segoe UI", 10, "bold")
FNT_M   = ("Segoe UI", 9)
FNT_SM  = ("Segoe UI", 8)
MONO    = ("Consolas", 10)
MONO_S  = ("Consolas", 9)

MAX_STRINGS = 200
MAX_UTF16 = 100
MAX_INDICATORS = 100

# ---------------------------------------------------------------------------
# Small persistence helper (swallows every error; never blocks the UI)
# ---------------------------------------------------------------------------
def _data_file():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    try:
        os.makedirs(base, exist_ok=True)
    except Exception:
        pass
    return os.path.join(base, "rex_recent.json")

_RECENT_CACHE = None

def load_recent(maxlen=10):
    global _RECENT_CACHE
    if _RECENT_CACHE is not None:
        return _RECENT_CACHE
    try:
        with open(_data_file(), "r", encoding="utf-8") as f:
            data = json.load(f)
        items = [os.path.abspath(p) for p in data.get("recent", [])]
        items = [p for p in items if os.path.isfile(p)]
        _RECENT_CACHE = items[:maxlen]
    except Exception:
        _RECENT_CACHE = []
    return _RECENT_CACHE

def remember_recent(path):
    global _RECENT_CACHE
    try:
        path = os.path.abspath(path)
        items = [p for p in load_recent() if os.path.normcase(p) != os.path.normcase(path)]
        items.insert(0, path)
        items = items[:10]
        _RECENT_CACHE = items
        with open(_data_file(), "w", encoding="utf-8") as f:
            json.dump({"recent": items}, f, indent=2)
    except Exception:
        pass

def clear_recent():
    global _RECENT_CACHE
    _RECENT_CACHE = []
    try:
        with open(_data_file(), "w", encoding="utf-8") as f:
            json.dump({"recent": []}, f, indent=2)
    except Exception:
        pass

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _fmt_size(n):
    try:
        n = int(n)
    except Exception:
        return str(n)
    if n < 0:
        return str(n)
    if n < 1024:
        return f"{n} B"
    if n < 1024 ** 2:
        return f"{n / 1024:.1f} KiB"
    if n < 1024 ** 3:
        return f"{n / 1024 ** 2:.2f} MiB"
    return f"{n / 1024 ** 3:.2f} GiB"

def _entropy_grade(e):
    try:
        e = float(e)
    except Exception:
        return "?", MUTED
    if e >= 7.5:
        return "HIGH", DANGER
    if e >= 5.5:
        return "MED",  WARN
    return "LOW", OK

def _conf_grade(c):
    try:
        c = float(c)
    except Exception:
        return "?", MUTED
    if c >= 0.75:
        return "HIGH", DANGER
    if c >= 0.40:
        return "MED",  WARN
    return "LOW", OK

def _norm_path(p):
    try:
        return os.path.normpath(os.path.abspath(p))
    except Exception:
        return str(p)

def _ellipsis(s, n=180):
    s = str(s)
    return s if len(s) <= n else s[: n - 1] + "\u2026"
# ---------------------------------------------------------------------------
# Main dashboard window
# ---------------------------------------------------------------------------
class RexDashboard:
    """Redesigned REX GUI: dark themed, tabbed, with rich tables + recent files."""

    def __init__(self, root):
        self.root = root
        self.root.title(f"REX v{__version__} \u2014 Reverse Engineering Explorer")
        self.root.geometry("1280x800")
        self.root.configure(bg=BG)

        self.file_var = tk.StringVar()
        self.yara_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Ready")
        self.spin_idx = 0
        self._result = None
        self._spinner_after = None
        self._busy = False

        self.recent = load_recent()
        self._build_style()
        self._build_toolbar()
        self._build_main()
        self._build_statusbar()
        self._bind_shortcuts()

    # ------------------------------------------------------------------ UI --
    def _build_style(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(".", background=BG, foreground=INK, font=FNT,
                        bordercolor=BORDER, lightcolor=BG_PAN, darkcolor=BG_PAN)
        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=BG_PAN, relief="flat")
        style.configure("Card.TFrame", background=BG_PAN, relief="flat", borderwidth=1)
        style.configure("TB.TFrame", background=BG_HDR)

        style.configure("TLabel", background=BG, foreground=INK, font=FNT)
        style.configure("Panel.TLabel", background=BG_PAN, foreground=INK, font=FNT)
        style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=FNT_M)
        style.configure("PanelMuted.TLabel", background=BG_PAN, foreground=MUTED,
                        font=FNT_M)
        style.configure("Title.TLabel", background=BG, foreground=INK,
                        font=("Segoe UI", 16, "bold"))
        style.configure("Header.TLabel", background=BG, foreground=ACC,
                        font=("Segoe UI Semibold", 12))
        style.configure("Hash.TLabel", background=BG_PAN, foreground=INK,
                        font=MONO_S, padding=4)
        style.configure("Badge.TLabel", background="#12233b", foreground=ACC,
                        font=("Segoe UI Semibold", 9), padding=(8, 3))
        style.configure("Badge.Warn", background="#3a2312", foreground=WARN,
                        font=("Segoe UI Semibold", 9), padding=(8, 3))
        try:
            style.layout("Badge.Warn", style.layout("TLabel"))
            style.layout("Badge.TLabel", style.layout("TLabel"))
        except Exception:
            pass

        style.configure("TButton", background=BG_HDR, foreground=INK,
                        bordercolor=BORDER, padding=(10, 5), font=FNT)
        style.map("TButton",
                  background=[("active", "#263042"), ("pressed", "#10141b")],
                  foreground=[("disabled", MUTED)])
        style.configure("Accent.TButton", background=ACC, foreground="#0b0f14",
                        bordercolor=ACC, padding=(14, 6), font=("Segoe UI", 10, "bold"))
        style.map("Accent.TButton",
                  background=[("active", ACC_HI), ("pressed", "#2f7fd0")],
                  foreground=[("disabled", "#5a6b7c")])

        style.configure("TEntry", fieldbackground=BG_INS, foreground=INK,
                        insertcolor=ACC, bordercolor=BORDER, padding=4)
        style.map("TEntry", fieldbackground=[("disabled", BG_PAN)],
                  foreground=[("disabled", MUTED)])

        style.configure("TCheckbutton", background=BG, foreground=INK, font=FNT)
        style.map("TCheckbutton", background=[("active", BG)],
                  foreground=[("disabled", MUTED)])

        style.configure("TNotebook", background=BG_PAN, bordercolor=BORDER,
                        tabmargins=(4, 6, 4, 0))
        style.configure("TNotebook.Tab", background=BG_HDR, foreground=MUTED,
                        padding=(16, 7), font=FNT)
        style.map("TNotebook.Tab",
                  background=[("selected", BG_PAN), ("active", "#2a3340")],
                  foreground=[("selected", INK), ("active", INK)])

        style.configure("Treeview", background=BG_INS, fieldbackground=BG_INS,
                        foreground=INK, bordercolor=BORDER, font=FNT_M, rowheight=24)
        style.map("Treeview", background=[("selected", SEL)],
                  foreground=[("selected", INK)])
        style.configure("Treeview.Heading", background=BG_HDR, foreground=MUTED,
                        font=("Segoe UI Semibold", 9), relief="flat", padding=(4, 5))
        style.map("Treeview.Heading", background=[("active", "#263042")])

        style.configure("Horizontal.TProgressbar", background=ACC,
                        troughcolor=BG_INS, bordercolor=BORDER, thickness=14)

        style.configure("Vertical.TScrollbar", background=BG_HDR, troughcolor=BG_INS,
                        bordercolor=BORDER, arrowcolor=INK, arrowsize=12)
        style.configure("Horizontal.TScrollbar", background=BG_HDR,
                        troughcolor=BG_INS, bordercolor=BORDER, arrowcolor=INK,
                        arrowsize=12)
        style.map("Vertical.TScrollbar",
                  background=[("active", "#2a3340"), ("pressed", "#10141b")])
        style.map("Horizontal.TScrollbar",
                  background=[("active", "#2a3340"), ("pressed", "#10141b")])

        style.configure("TSeparator", background=BORDER)
        style.configure("TMenu", background=BG_PAN, foreground=INK)
    def _build_toolbar(self):
        tb = ttk.Frame(self.root, style="TB.TFrame", padding=(10, 8))
        tb.pack(side="top", fill="x")

        # --- File / target row -------------------------------------------------
        row1 = ttk.Frame(tb, style="TB.TFrame")
        row1.pack(fill="x")
        ttk.Button(row1, text="\u25A1 Open File...", command=self.browse_file,
                   width=15).pack(side="left", padx=(0, 6))
        self.file_entry = ttk.Entry(row1, textvariable=self.file_var, width=56)
        self.file_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self.btn_yara = ttk.Button(row1, text="\u2699 YARA Rules...",
                                   command=self.browse_yara, width=15)
        self.btn_yara.pack(side="left", padx=(0, 6))
        self.yara_entry = ttk.Entry(row1, textvariable=self.yara_var, width=34)
        self.yara_entry.pack(side="left", padx=(0, 8))

        # --- Analysis + export row ---------------------------------------------
        row2 = ttk.Frame(tb, style="TB.TFrame")
        row2.pack(fill="x", pady=(8, 0))
        self.btn_run = ttk.Button(row2, text="\u25B6 Analyze", width=16,
                                  style="Accent.TButton", command=self.run_analysis)
        self.btn_run.pack(side="left", padx=(0, 6))

        self.btn_save_report = ttk.Button(row2, text="\u2B07 Save Report (Ctrl+S)",
                                          command=self.save_report)
        self.btn_save_report.pack(side="left", padx=(0, 6))
        self.btn_save_html = ttk.Button(row2, text="\u2B07 Save HTML (Ctrl+H)",
                                        command=self.save_html_report)
        self.btn_save_html.pack(side="left", padx=(0, 6))

        self.btn_copy = ttk.Button(row2, text="\u2398 Copy (Ctrl+C)",
                                   command=self.copy_selected)
        self.btn_copy.pack(side="left", padx=(0, 6))

        ttk.Button(row2, text="\u2699 Clear", command=self.clear_all).pack(
            side="left", padx=(0, 6))

        self.btn_recent = ttk.Menubutton(row2, text="\u231A Recent \u25BE")
        self.btn_recent.pack(side="left", padx=(0, 6))
        self._rebuild_recent_menu()

        ttk.Button(row2, text="\u2715 Close", command=self.shutdown).pack(
            side="right", padx=(0, 2))

    def _rebuild_recent_menu(self):
        m = tk.Menu(self.btn_recent, tearoff=0, bg=BG_PAN, fg=INK,
                    activebackground=SEL, activeforeground=INK, font=FNT_M,
                    borderwidth=1, relief="solid")
        if self.recent:
            for p in self.recent:
                name = os.path.basename(p)
                m.add_command(label=name,
                              command=lambda path=p: self.open_recent(path))
            m.add_separator()
            m.add_command(label="Clear recent files", command=self.clear_recent)
        else:
            m.add_command(label="No recent files yet", state="disabled")
        self.btn_recent["menu"] = m
    def _build_main(self):
        outer = ttk.Frame(self.root, padding=(10, 8))
        outer.pack(fill="both", expand=True)

        self.nb = ttk.Notebook(outer)
        self.nb.pack(fill="both", expand=True)

        # --- Overview tab (Ideas 3 + 6: dashboard cards, meters) --------------
        self.tab_overview = ttk.Frame(self.nb, style="Panel.TFrame", padding=12)
        self.nb.add(self.tab_overview, text="\u25C9 Overview")
        self._build_overview_tab()

        # --- Strings tab (Idea 5: searchable/sortable table) ------------------
        self.tab_strings = ttk.Frame(self.nb, style="Panel.TFrame", padding=8)
        self.nb.add(self.tab_strings, text="Strings")

        self.str_kind = tk.StringVar(value="ASCII")
        frm = ttk.Frame(self.tab_strings, style="Panel.TFrame")
        frm.pack(fill="x", pady=(0, 6))
        ttk.Label(frm, text="Show:", style="Panel.TLabel").pack(side="left", padx=(0, 4))
        for txt, val in (("ASCII", "ASCII"), ("UTF-16", "UTF16"), ("All", "All")):
            ttk.Radiobutton(frm, text=txt, variable=self.str_kind, value=val,
                            command=self._populate_strings).pack(side="left", padx=4)
        ttk.Label(frm, text="Filter:", style="Panel.TLabel").pack(side="left", padx=(14, 4))
        self.str_filter = tk.StringVar()
        ttk.Entry(frm, textvariable=self.str_filter, width=30).pack(
            side="left", padx=(0, 6))
        ttk.Button(frm, text="Clear", command=lambda: self.str_filter.set("")).pack(
            side="left")
        self.str_filter.trace_add("write", lambda *a: self._populate_strings())
        ttk.Label(frm, text="(click a heading to sort \u00b7 right-click to copy)",
                  style="PanelMuted.TLabel").pack(side="right")

        self.str_tree = self._make_table(
            self.tab_strings, ("String", "Length", "Kind"),
            sortable=True, double_click=self._copy_sel_string)

        # --- Tables tab (Idea 5) ----------------------------------------------
        self.tab_tables = ttk.Frame(self.nb, style="Panel.TFrame", padding=8)
        self.nb.add(self.tab_tables, text="Tables")

        tt = ttk.Notebook(self.tab_tables)
        tt.pack(fill="both", expand=True)

        self.xor_frame = ttk.Frame(tt, style="Panel.TFrame", padding=4)
        tt.add(self.xor_frame, text="XOR Candidates")
        self.xor_tree = self._make_table(
            self.xor_frame, ("Key", "Score", "Offset", "Preview"),
            sortable=True, double_click=self._copy_sel_xor)

        self.pe_frame = ttk.Frame(tt, style="Panel.TFrame", padding=4)
        tt.add(self.pe_frame, text="PE Sections")
        self.pe_tree = self._make_table(
            self.pe_frame,
            ("Name", "Virt Addr", "Virt Size", "Raw Size", "Raw Ptr", "Flags"),
            sortable=True)

        self.elf_frame = ttk.Frame(tt, style="Panel.TFrame", padding=4)
        tt.add(self.elf_frame, text="ELF Sections")
        self.elf_tree = self._make_table(
            self.elf_frame, ("Name", "Size", "Offset"), sortable=True)

        self.imp_frame = ttk.Frame(tt, style="Panel.TFrame", padding=4)
        tt.add(self.imp_frame, text="PE Imports")
        self.imp_tree = self._make_table(
            self.imp_frame, ("DLL", "Functions"), sortable=True)

        self.exp_frame = ttk.Frame(tt, style="Panel.TFrame", padding=4)
        tt.add(self.exp_frame, text="PE Exports")
        self.exp_tree = self._make_table(
            self.exp_frame, ("Name", "Ordinal", "RVA"), sortable=True)

        # v2.2.0: ELF symbols + embedded file carving sub-tabs.
        self.sym_frame = ttk.Frame(tt, style="Panel.TFrame", padding=4)
        tt.add(self.sym_frame, text="ELF Symbols")
        self.sym_tree = self._make_table(
            self.sym_frame, ("Name", "Value", "Size", "Type/Binding"),
            sortable=True)

        self.emb_frame = ttk.Frame(tt, style="Panel.TFrame", padding=4)
        tt.add(self.emb_frame, text="Embedded Files")
        self.emb_tree = self._make_table(
            self.emb_frame, ("Type", "Offset", "Description"),
            sortable=True)

        # --- YARA tab (Idea 5) ------------------------------------------------
        self.tab_yara = ttk.Frame(self.nb, style="Panel.TFrame", padding=8)
        self.nb.add(self.tab_yara, text="YARA")
        self.yara_tree = self._make_table(
            self.tab_yara, ("Line", "Offset", "Detail"), sortable=False,
            double_click=self._copy_sel_yara)

        # --- Raw JSON tab ------------------------------------------------------
        self.tab_json = ttk.Frame(self.nb, style="Panel.TFrame", padding=8)
        self.nb.add(self.tab_json, text="Raw JSON")
        wrap = tk.Text(self.tab_json, wrap="none", font=MONO, bg=BG_INS,
                       fg=INK, insertbackground=ACC, relief="flat", padx=8, pady=8,
                       undo=True)
        vsb = ttk.Scrollbar(self.tab_json, orient="vertical", command=wrap.yview)
        hsb = ttk.Scrollbar(self.tab_json, orient="horizontal", command=wrap.xview)
        wrap.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        wrap.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        hsb.pack(side="bottom", fill="x")
        self.raw_text = wrap

        # --- Functions tab (v2.2.0) -------------------------------------------
        self.tab_funcs = ttk.Frame(self.nb, style="Panel.TFrame", padding=8)
        self.nb.add(self.tab_funcs, text="Functions")
        self.funcs_tree = self._make_table(
            self.tab_funcs,
            ("Offset", "Type", "Arch", "Confidence"),
            sortable=True, double_click=self._copy_sel_funcs)

    def _build_statusbar(self):
        sb = ttk.Frame(self.root, style="TB.TFrame", padding=(10, 6))
        sb.pack(side="bottom", fill="x")

        self.progress = ttk.Progressbar(sb, orient="horizontal",
                                        mode="indeterminate", length=180)
        self.progress.pack(side="left", padx=(0, 10))

        self.spin_label = ttk.Label(sb, style="PanelMuted.TLabel", text="")
        self.spin_label.pack(side="left", padx=(0, 10))

        self.status_lbl = ttk.Label(sb, textvariable=self.status_var,
                                    style="Panel.TLabel")
        self.status_lbl.pack(side="left", fill="x", expand=True)

        self.btn_close = ttk.Button(sb, text="Close", command=self.shutdown)
        self.btn_close.pack(side="right", padx=(0, 2))

    def _bind_shortcuts(self):
        self.root.bind("<Control-s>", lambda e: self.save_report())
        self.root.bind("<Control-h>", lambda e: self.save_html_report())
        self.root.bind("<Control-c>", lambda e: self.copy_selected())
        self.root.bind("<F3>", lambda e: self.file_entry.focus_set())
        self.root.bind("<F4>", lambda e: self.browse_file())
        self.root.bind("<F5>", lambda e: self.run_analysis())
        self.root.bind("<Control-r>", lambda e: self.run_analysis())
        self.root.bind("<Control-w>", lambda e: self.shutdown())
    def _build_overview_tab(self):
        # Card layout: file identity card + metrics card + obfuscation card.
        self.ov_file_card = ttk.Frame(self.tab_overview, style="Card.TFrame",
                                      padding=12)
        self.ov_file_card.pack(fill="x", pady=(0, 10))
        ttk.Label(self.ov_file_card, text="FILE", style="Header.TLabel").pack(
            anchor="w", pady=(0, 6))
        self.ov_file = ttk.Label(self.ov_file_card, text="\u2014 no file loaded \u2014",
                                 style="Panel.TLabel", font=("Segoe UI Semibold", 11))
        self.ov_file.pack(anchor="w")
        self.ov_type = ttk.Label(self.ov_file_card, text="",
                                 style="PanelMuted.TLabel")
        self.ov_type.pack(anchor="w", pady=(4, 10))
        self.ov_badge = ttk.Label(self.ov_file_card, text="UNKNOWN",
                                  style="Badge.TLabel")
        self.ov_badge.pack(anchor="w")
        self.ov_hash_row = ttk.Frame(self.ov_file_card, style="Card.TFrame")
        self.ov_hash_row.pack(fill="x", pady=(10, 0))
        ttk.Label(self.ov_hash_row, text="SHA256", style="PanelMuted.TLabel").pack(
            side="left", padx=(0, 8))
        self.ov_hash = ttk.Label(self.ov_hash_row, text="", style="Hash.TLabel")
        self.ov_hash.pack(side="left")
        self.btn_copy_hash = ttk.Button(self.ov_hash_row, text="Copy",
                                        command=self.copy_hash)
        self.btn_copy_hash.pack(side="left", padx=(8, 0))

        # Metrics card
        self.ov_metrics = ttk.Frame(self.tab_overview, style="Card.TFrame",
                                    padding=12)
        self.ov_metrics.pack(fill="x", pady=(0, 10))
        ttk.Label(self.ov_metrics, text="METRICS", style="Header.TLabel").pack(
            anchor="w", pady=(0, 6))
        grid = ttk.Frame(self.ov_metrics, style="Card.TFrame")
        grid.pack(fill="x")
        self.ov_size = self._metric_cell(grid, 0, 0, "SIZE")
        self.ov_entropy = self._metric_cell(grid, 2, 0, "ENTROPY")
        self.ov_obf_type = self._metric_cell(grid, 0, 1, "OBFUSCATION")
        self.ov_obf_conf = self._metric_cell(grid, 2, 1, "CONFIDENCE")
        self.ov_strings = self._metric_cell(grid, 0, 2, "STRINGS")
        self.ov_indicators = self._metric_cell(grid, 2, 2, "INDICATORS")

        # Entropy + confidence meter card (Idea 3)
        self.ov_meters = ttk.Frame(self.tab_overview, style="Card.TFrame",
                                   padding=12)
        self.ov_meters.pack(fill="x", pady=(0, 10))
        row = ttk.Frame(self.ov_meters, style="Card.TFrame")
        row.pack(fill="x")
        ent_col = ttk.Frame(row, style="Card.TFrame")
        ent_col.pack(side="left", fill="x", expand=True, padx=(0, 12))
        ttk.Label(ent_col, text="ENTROPY LEVEL", style="PanelMuted.TLabel").pack(
            anchor="w", pady=(0, 3))
        self.ent_bar = ttk.Progressbar(ent_col, orient="horizontal", mode="determinate",
                                       maximum=100)
        self.ent_bar.pack(fill="x")
        self.ent_lbl = ttk.Label(ent_col, text="\u2013 / \u2013", style="Panel.TLabel")
        self.ent_lbl.pack(anchor="w", pady=(3, 0))

        conf_col = ttk.Frame(row, style="Card.TFrame")
        conf_col.pack(side="left", fill="x", expand=True)
        ttk.Label(conf_col, text="OBFUSCATION CONFIDENCE", style="PanelMuted.TLabel").pack(
            anchor="w", pady=(0, 3))
        self.conf_bar = ttk.Progressbar(conf_col, orient="horizontal",
                                        mode="determinate", maximum=100)
        self.conf_bar.pack(fill="x")
        self.conf_lbl = ttk.Label(conf_col, text="\u2013 / \u2013", style="Panel.TLabel")
        self.conf_lbl.pack(anchor="w", pady=(3, 0))

    def _metric_cell(self, parent, col, row, label):
        cell = ttk.Frame(parent, style="Card.TFrame")
        cell.grid(row=row, column=col, sticky="nsew", padx=(0, 24), pady=(0, 6))
        ttk.Label(cell, text=label, style="PanelMuted.TLabel").pack(anchor="w")
        val = ttk.Label(cell, text="\u2013", style="Panel.TLabel",
                        font=("Segoe UI Semibold", 13))
        val.pack(anchor="w", pady=(3, 0))
        return val
    def _make_table(self, parent, columns, sortable=True, double_click=None):
        """Build a dark Treeview with scrollbars, optional column sorting and
        copy-on-right-click (Idea 5)."""
        tree = ttk.Treeview(parent, columns=columns, show="headings")
        for col in columns:
            if sortable:
                tree.heading(col, text=col,
                             command=(lambda c=col: self._sort_tree(tree, c, False)))
            else:
                tree.heading(col, text=col)
            tree.column(col, width=90, anchor="w")
        if sortable:
            tree.tag_configure("even", background=BG_INS)
            tree.tag_configure("odd", background=BG_PAN)
        if double_click:
            tree.bind("<Double-1>", double_click)
        tree.bind("<Button-3>", self._copy_tree_selection)
        vsb = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        hsb = ttk.Scrollbar(parent, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        hsb.pack(side="bottom", fill="x")
        try:
            self._trees.append(tree)
        except AttributeError:
            self._trees = [tree]
        return tree

    def _sort_tree(self, tree, col, reverse):
        items = [(tree.set(k, col), k) for k in tree.get_children("")]
        def _key(v):
            try:
                return (0, float(v))
            except Exception:
                return (1, str(v).lower())
        items.sort(key=lambda t: _key(t[0]), reverse=reverse)
        for idx, (_, k) in enumerate(items):
            tree.move(k, "", idx)
            tree.item(k, tags=("even" if idx % 2 == 0 else "odd",))
        tree.heading(col, command=lambda: self._sort_tree(tree, col, not reverse))

    def _copy_tree_selection(self, event=None):
        """Right-click copy: selected rows -> lines; if none selected, the row
        under the cursor is copied on its own."""

        # Check the widget under cursor is a Treeview.
        try:
            widg = self.root.winfo_containing(event.x_root, event.y_root)
        except Exception:
            widg = None
        if widg is None or not isinstance(widg, ttk.Treeview):
            return "break"
        tree = widg
        sel = tree.selection()
        if not sel:
            iid = tree.identify_row(event.y if event else 0)
            sel = (iid,) if iid else ()
        cols = tree["columns"]
        lines = []
        for iid in sel:
            lines.append("\t".join(str(tree.set(iid, c)) for c in cols))
        if lines:
            self._copy_text("\n".join(lines))
            self._flash_status("Copied selection to clipboard")
        return "break"

    def _copy_sel_string(self, event=None):
        self._copy_selection_text(getattr(event, "widget", None) or self.str_tree)
        return "break"

    def _copy_sel_xor(self, event=None):
        self._copy_selection_text(getattr(event, "widget", None) or self.xor_tree)
        return "break"

    def _copy_sel_yara(self, event=None):
        self._copy_selection_text(getattr(event, "widget", None) or self.yara_tree)
        return "break"

    def _copy_sel_funcs(self, event=None):
        self._copy_selection_text(getattr(event, "widget", None) or self.funcs_tree)
        return "break"

    def _copy_selection_text(self, tree=None):
        if tree is None:
            tree = self._current_tree()
        if tree is None:
            return
        sel = tree.selection()
        if not sel:
            return
        cols = tree["columns"]
        lines = ["\t".join(str(tree.set(i, c)) for c in cols) for i in sel]
        self._copy_text("\n".join(lines))
        self._flash_status("Copied selection to clipboard")

    def _current_tree(self):
        for t in getattr(self, "_trees", []):
            if t.winfo_exists() and t.winfo_ismapped() and t.selection():
                return t
        return None

    def _copy_text(self, text):
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
        except Exception:
            pass

    def copy_selected(self):
        tree = None
        for name in ("str_tree", "xor_tree", "pe_tree", "elf_tree", "imp_tree",
                     "exp_tree", "yara_tree"):
            t = getattr(self, name, None)
            if t is not None and t.winfo_exists() and t.selection():
                tree = t
                break
        if tree is not None:
            self._copy_selection_text()
        else:
            self._flash_status("Nothing selected to copy")

    def copy_hash(self):
        if self._result and self._result.get("SHA256"):
            self._copy_text(str(self._result["SHA256"]))
            self._flash_status("SHA256 copied")

    def _flash_status(self, msg):
        self.status_var.set(msg)
        self.root.after(2200, lambda: self.status_var.set(
            "Ready" if not self._busy else self.status_var.get()))

    # ------------------------------------------------------------------ files --
    def browse_file(self):
        p = filedialog.askopenfilename(title="Choose binary to analyze")
        if p:
            self.file_var.set(p)
            remember_recent(p)
            self.recent = load_recent()
            self._rebuild_recent_menu()

    def browse_yara(self):
        p = filedialog.askopenfilename(title="Choose YARA rules (optional)")
        if p:
            self.yara_var.set(p)

    def open_recent(self, path):
        if os.path.isfile(path):
            self.file_var.set(path)
            self._flash_status(f"Loaded recent: {os.path.basename(path)}")
        else:
            self.recent = [r for r in self.recent if os.path.normcase(r) != os.path.normcase(path)]
            self._rebuild_recent_menu()

    def clear_recent(self):
        self.recent = []
        clear_recent()
        self._rebuild_recent_menu()
        self._flash_status("Recent files cleared")

    def _set_busy(self, busy):
        self._busy = busy
        state = "disabled" if busy else "normal"
        for w in (self.btn_run, self.btn_save_report, self.btn_save_html,
                  self.btn_copy, self.btn_recent):
            w.configure(state=state)
        if busy:
            self.progress.start(10)
            self._spin()
        else:
            self.progress.stop()
            if self._spinner_after:
                try:
                    self.root.after_cancel(self._spinner_after)
                except Exception:
                    pass
                self._spinner_after = None
            self.spin_label.configure(text="")

    def _spin(self):
        if not self._busy:
            return
        chars = ["\u25D0", "\u25D3", "\u25D1", "\u25D2"]
        self.spin_label.configure(text=chars[self.spin_idx % len(chars)])
        self.spin_idx += 1
        self._spinner_after = self.root.after(120, self._spin)

    def run_analysis(self):
        path = self.file_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error", "Please select a valid file to analyze.")
            return

        self._set_busy(True)
        status_var = self.status_var
        status_var.set(f"Running rex_core on {os.path.basename(path)}...")
        self.root.update_idletasks()

        try:
            raw = rex.run_rex_core(path, json_out=True)
            core_json = json.loads(raw)
        except Exception as e:
            messagebox.showerror("rex_core error", str(e))
            status_var.set("Error running rex_core")
            self._set_busy(False)
            return

        yara_text = None
        if self.yara_var.get().strip():
            rules_path = self.yara_var.get().strip()
            status_var.set("Running YARA...")
            self.root.update_idletasks()
            if rex.YARA_PY_PRESENT:
                yara_text = rex.run_yara_python(rules_path, path)
            else:
                yara_text = rex.run_yara_cli(rules_path, path)
            if yara_text is None:
                yara_text = "(yara not available)"

        merged = rex.merge_json(core_json, yara_text)
        self._result = merged
        remember_recent(path)
        self.recent = load_recent()
        self._rebuild_recent_menu()

        try:
            self._populate_all(merged)
        except Exception as e:
            messagebox.showerror("Display error", f"Could not render report:\n{e}")
            status_var.set("Display error")
            self._set_busy(False)
            return

        self._set_busy(False)
        status_var.set(
            f"Done: {os.path.basename(path)} at "
            f"{datetime.now().strftime('%H:%M:%S')}")

    def _populate_overview(self, j):
        f = j.get("File") or "\u2014"
        self.ov_file.configure(text=os.path.basename(str(f)))
        type_txt = f"{j.get('Type') or 'Unknown'}   {j.get('TypeDetail') or ''}".strip()
        ph = j.get("PeHeader")
        if isinstance(ph, dict):
            type_txt += (
                f"  \u2022  {ph.get('Format', '')} ({ph.get('Machine', '')})"
                f"  \u2022  {ph.get('Subsystem', '')}"
                f"  \u2022  EP 0x{int(ph.get('EntryPoint', 0)):x}"
                f"  \u2022  Base 0x{int(ph.get('ImageBase', 0)):x}"
            )
        sm = j.get("SecurityMitigations")
        if isinstance(sm, dict):
            if sm.get("Format") == "PE":
                type_txt += (
                    f"  \u2022  ASLR={'ON' if sm.get('ASLR') else 'OFF'}"
                    f" NX={'ON' if sm.get('NX') else 'OFF'}"
                    f" CFG={'ON' if sm.get('CFG') else 'OFF'}"
                )
            else:
                type_txt += (
                    f"  \u2022  PIE={'ON' if sm.get('ASLR') else 'OFF'}"
                    f" NX={'ON' if sm.get('NX') else 'OFF'}"
                    f" RELRO={str(sm.get('RELRO', 'none')).upper()}"
                    f" Canary={'ON' if sm.get('Canary') else 'OFF'}"
                )
        self.ov_type.configure(text=type_txt)

        typ = str(j.get("Type") or "").upper()
        if "PE" in typ:
            self.ov_badge.configure(text="PE  \u2022  WINDOWS EXECUTABLE",
                                    style="Badge.Warn")
        elif "ELF" in typ:
            self.ov_badge.configure(text="ELF  \u2022  LINUX/BUILD EXECUTABLE",
                                    style="Badge.TLabel")
        else:
            self.ov_badge.configure(text="UNKNOWN  \u2022  DATA BLOB",
                                    style="Badge.TLabel")

        sha = j.get("SHA256") or ""
        self.ov_hash.configure(text=sha or "\u2014")
        self.btn_copy_hash.configure(state="normal" if sha else "disabled")

        self.ov_size.configure(text=_fmt_size(j.get("Size")))
        self.ov_strings.configure(text=str(
            len(j.get("AsciiStrings") or []) + len(j.get("Utf16Strings") or [])))
        self.ov_indicators.configure(text=str(len(j.get("Indicators") or [])))

        obf = j.get("ObfuscationType")
        self.ov_obf_type.configure(text=obf or "none detected")

        try:
            ent = float(j.get("Entropy", 0))
        except Exception:
            ent = 0.0
        grade, color = _entropy_grade(ent)
        self.ent_bar.configure(value=min(100.0, ent / 8.0 * 100.0))
        self.ent_lbl.configure(text=f"{ent:.2f}  \u2014  {grade}",
                               foreground=color)

        try:
            conf = float(j.get("ObfuscationConfidence", 0))
        except Exception:
            conf = 0.0
        cgrade, ccolor = _conf_grade(conf)
        self.conf_bar.configure(value=min(100.0, conf * 100.0))
        self.conf_lbl.configure(text=f"{conf:.0%}  \u2014  {cgrade}",
                                foreground=ccolor)

    def _populate_strings(self):
        j = self._result or {}
        kind = self.str_kind.get()
        rows = []
        for s in (j.get("AsciiStrings") or [])[:MAX_STRINGS]:
            rows.append((str(s), str(len(str(s))), "ASCII"))
        for s in (j.get("Utf16Strings") or [])[:MAX_UTF16]:
            rows.append((str(s), str(len(str(s))), "UTF-16"))
        if kind == "ASCII":
            rows = [r for r in rows if r[2] == "ASCII"]
        elif kind == "UTF16":
            rows = [r for r in rows if r[2] == "UTF-16"]
        query = self.str_filter.get().strip().lower()
        if query:
            rows = [r for r in rows if query in r[0].lower()]

        tree = self.str_tree
        tree.delete(*tree.get_children(""))
        for idx, (s, ln, kd) in enumerate(rows):
            tree.insert("", "end", values=(s, ln, kd),
                        tags=("even" if idx % 2 == 0 else "odd",))

    def _populate_all(self, j):
        j = j or {}
        self._populate_overview(j)
        self._populate_strings()
        self._populate_tables(j)
        self._populate_functions(j)
        self._populate_yara(j)
        self.raw_text.delete("1.0", tk.END)
        self.raw_text.insert(tk.END, json.dumps(j, indent=2, default=str))
    def _populate_tables(self, j):
        # XOR candidates
        x = self.xor_tree
        x.delete(*x.get_children(""))
        for idx, c in enumerate(j.get("XorCandidates") or []):
            key = c.get("key")
            x.insert("", "end", values=(
                f"0x{int(key):02x}" if isinstance(key, int) else str(key),
                str(c.get("score")),
                str(c.get("offset")),
                str(c.get("preview"))),
                tags=("even" if idx % 2 == 0 else "odd",))

        # PE sections
        p = self.pe_tree
        p.delete(*p.get_children(""))
        for idx, s in enumerate(j.get("PeSections") or []):
            va = s.get("virt_addr")
            rp = s.get("raw_ptr")
            p.insert("", "end", values=(
                s.get("name", ""),
                f"0x{va:x}" if isinstance(va, int) else str(va or ""),
                str(s.get("virt_size", "")),
                str(s.get("raw_size", "")),
                f"0x{rp:x}" if isinstance(rp, int) else str(rp or ""),
                s.get("flags", "")),
                tags=("even" if idx % 2 == 0 else "odd",))

        # ELF sections
        e = self.elf_tree
        e.delete(*e.get_children(""))
        for idx, s in enumerate(j.get("ElfSections") or []):
            e.insert("", "end", values=(
                s.get("name", ""), str(s.get("size", "")),
                str(s.get("offset", ""))),
                tags=("even" if idx % 2 == 0 else "odd",))

        # PE imports
        im = self.imp_tree
        im.delete(*im.get_children(""))
        for idx, d in enumerate(j.get("PeImports") or []):
            im.insert("", "end", values=(
                d.get("Dll", ""), ", ".join(d.get("Functions") or [])),
                tags=("even" if idx % 2 == 0 else "odd",))

        # PE exports
        ex = self.exp_tree
        ex.delete(*ex.get_children(""))
        exp_obj = j.get("PeExports") or {}
        for idx, s in enumerate(exp_obj.get("Entries") or []):
            ex.insert("", "end", values=(
                s.get("Name", ""), str(s.get("Ordinal", "")),
                str(s.get("Rva", ""))),
                tags=("even" if idx % 2 == 0 else "odd",))

        # ELF symbols (v2.2.0) — static (.symtab) + dynamic (.dynsym)
        sy = self.sym_tree
        sy.delete(*sy.get_children(""))
        idx = 0
        for s in (j.get("ElfSymbols") or []):
            sy.insert("", "end", values=(
                s.get("name", ""),
                f"0x{s.get('value'):x}" if isinstance(s.get("value"), int) else str(s.get("value", "")),
                str(s.get("size", "")),
                f"{s.get('type', '')}/{s.get('binding', '')}"),
                tags=("even" if idx % 2 == 0 else "odd",))
            idx += 1
        for s in (j.get("ElfDynamicSymbols") or []):
            sy.insert("", "end", values=(
                s.get("name", "") + " [dyn]",
                f"0x{s.get('value'):x}" if isinstance(s.get("value"), int) else str(s.get("value", "")),
                str(s.get("size", "")),
                f"{s.get('type', '')}/{s.get('binding', '')}"),
                tags=("even" if idx % 2 == 0 else "odd",))
            idx += 1

        # Embedded files (v2.2.0)
        em = self.emb_tree
        em.delete(*em.get_children(""))
        for idx, e in enumerate(j.get("EmbeddedFiles") or []):
            em.insert("", "end", values=(
                e.get("type", ""),
                str(e.get("offset", "")),
                e.get("description", "")),
                tags=("even" if idx % 2 == 0 else "odd",))

    def _populate_functions(self, j):
        f = self.funcs_tree
        f.delete(*f.get_children(""))
        for idx, h in enumerate(j.get("FunctionHints") or []):
            f.insert("", "end", values=(
                f"0x{h.get('offset'):08x}" if isinstance(h.get("offset"), int) else str(h.get("offset", "")),
                h.get("type", ""),
                h.get("arch", ""),
                str(h.get("confidence", ""))),
                tags=("even" if idx % 2 == 0 else "odd",))

    def _populate_yara(self, j):
        y = self.yara_tree
        y.delete(*y.get_children(""))
        data = j.get("yara")
        if not data:
            y.insert("", "end", values=("No YARA rules supplied or matched", "", ""))
            return
        text = data if isinstance(data, str) else json.dumps(data, indent=2)
        offset = ""
        for idx, ln in enumerate(text.splitlines()[:300]):
            detail = str(ln)
            if " @ " in detail or "0x" in detail:
                offset = detail[: detail.index(" @ ")] if " @ " in detail else ""
            y.insert("", "end", values=(str(idx + 1), offset, detail),
                     tags=("even" if idx % 2 == 0 else "odd",))
    def save_report(self):
        j = self._result
        if j is None:
            messagebox.showinfo("Save report", "No report available to save.")
            return
        out = filedialog.asksaveasfilename(defaultextension=".json",
                                           filetypes=[("JSON", "*.json")])
        if not out:
            return
        try:
            with open(out, "w", encoding="utf-8") as f:
                json.dump(j, f, indent=2)
        except Exception as exc:
            messagebox.showerror("Save error", str(exc))
            return
        self._flash_status(f"Report saved to {out}")

    def save_html_report(self):
        j = self._result
        if j is None:
            messagebox.showinfo("Save HTML report", "Run an analysis first.")
            return
        out = filedialog.asksaveasfilename(defaultextension=".html",
                                           filetypes=[("HTML", "*.html")])
        if not out:
            return
        try:
            page = rex.build_html_report(j)
            with open(out, "w", encoding="utf-8") as f:
                f.write(page)
        except Exception as exc:
            messagebox.showerror("HTML report error", str(exc))
            return
        self._flash_status(f"HTML report saved to {out}")

    def clear_all(self):
        self._result = None
        self.file_var.set("")
        self.yara_var.set("")
        self.str_filter.set("")
        self.str_kind.set("ASCII")
        for name in ("ov_file", "ov_type", "ov_hash", "ov_size", "ov_entropy",
                     "ov_obf_type", "ov_obf_conf", "ov_strings", "ov_indicators",
                     "ent_lbl", "conf_lbl"):
            getattr(self, name, None) and getattr(self, name).configure(text="\u2014")
        self.ov_hash.configure(text="")
        self.ent_bar.configure(value=0)
        self.conf_bar.configure(value=0)
        self.raw_text.delete("1.0", tk.END)
        for name in ("str_tree", "xor_tree", "pe_tree", "elf_tree", "imp_tree",
                     "exp_tree", "yara_tree"):
            t = getattr(self, name, None)
            if t is not None:
                t.delete(*t.get_children(""))
        self.status_var.set("Cleared")
        self._flash_status("Cleared all data")

    def shutdown(self):
        try:
            self._spinner_after and self.root.after_cancel(self._spinner_after)
        except Exception:
            pass
        self.root.destroy()


def start_gui(root=None):
    """Launch the redesigned REX dashboard. Used by rex.py --gui."""
    root = root or tk.Tk()
    app = RexDashboard(root)
    app.root.mainloop()
    return app


if __name__ == "__main__":
    start_gui()