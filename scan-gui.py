#!/usr/bin/env python3
"""Port Scanner GUI — Interactive tkinter frontend for the async scanner.

Requires Python 3.8+ with tkinter (included in standard Python distributions).
No external pip packages needed.
"""

import asyncio
import csv
import os
import queue
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, scrolledtext, ttk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner.engine import Scanner, SERVICES, format_service
from scanner.targets import parse_targets, parse_ports

# ── Colors ──────────────────────────────────────────────────
C = {
    "bg":          "#1a1a1c",
    "panel":       "#222226",
    "surface":     "#2a2a30",
    "input":       "#323238",
    "border":      "#3a3a42",
    "text":        "#dedede",
    "text_dim":    "#80808c",
    "accent":      "#4096f0",
    "accent_dim":  "#2c6ec8",
    "green":       "#50d250",
    "yellow":      "#f0c832",
    "red":         "#f05050",
    "white":       "#ffffff",
    "header_bg":   "#1e1e24",
    "output_bg":   "#141418",
}

# ── i18n ────────────────────────────────────────────────────
T = {
    "en": {
        "title":       "Port Scanner",
        "subtitle":    "Async TCP/UDP network port scanner",
        "target_grp":  "Target Settings",
        "target_lbl":  "Targets:",
        "target_hint": "CIDR (10.0.0.0/24), range (1.1.1.1-1.1.1.254), comma list, or hostname",
        "ports_lbl":   "Ports:",
        "ports_hint":  "e.g. 80, 1-1024, 22,443,8000-9000",
        "proto_lbl":   "Proto:",
        "tcp":         "TCP",
        "udp":         "UDP",
        "settings_grp":"Scan Settings",
        "workers_lbl": "Workers:",
        "rate_lbl":    "Rate:",
        "rate_hint":   "(0=unlimited)",
        "timeout_lbl": "Timeout:",
        "timeout_unit":"s",
        "output_lbl":  "Save to:",
        "preset_lbl":  "Presets:",
        "preset_custom":"Custom",
        "scan_btn":    "Start Scan",
        "stop_btn":    "Stop",
        "clear_btn":   "Clear",
        "save_log_btn":"Save Log",
        "output_title":"Output",
        "status_ready":"Ready — configure targets and ports, then click Start Scan",
        "status_scan": "Scanning...",
        "status_done": "Scan complete",
        "status_stop": "Scan stopped by user",
        "scanner_miss":"Scanner not found",
        "not_running": "not running",
        "of":          "of",
        "open_ports":  "open",
        "presets": [
            ("Custom", ""),
            ("Top 20 common", "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080"),
            ("Well-known (1-1023)", "1-1023"),
            ("All TCP (1-65535)", "1-65535"),
            ("Web services", "80,443,8000,8080,8443,8888,9000,9090"),
            ("Databases", "1433,1521,2375,27017,3306,5432,6379,9200,11211"),
            ("Windows / SMB", "135,137,138,139,445,3389,5985,5986"),
            ("Remote access", "22,23,3389,5900,5631"),
            ("Mail services", "25,110,143,465,587,993,995"),
        ],
    },
    "zh": {
        "title":       "端口扫描器",
        "subtitle":    "异步 TCP/UDP 网络端口扫描工具",
        "target_grp":  "目标设置",
        "target_lbl":  "目标地址:",
        "target_hint": "支持 CIDR、IP 范围、逗号分隔、域名",
        "ports_lbl":   "端口范围:",
        "ports_hint":  "例如: 80, 1-1024, 22,443,8000-9000",
        "proto_lbl":   "协议:",
        "tcp":         "TCP",
        "udp":         "UDP",
        "settings_grp":"扫描设置",
        "workers_lbl": "并发数:",
        "rate_lbl":    "速率:",
        "rate_hint":   "(0=不限)",
        "timeout_lbl": "超时:",
        "timeout_unit":"秒",
        "output_lbl":  "保存到:",
        "preset_lbl":  "预设方案:",
        "preset_custom":"自定义",
        "scan_btn":    "开始扫描",
        "stop_btn":    "停止",
        "clear_btn":   "清除",
        "save_log_btn":"保存日志",
        "output_title":"输出",
        "status_ready":"就绪 — 配置目标和端口，点击开始扫描",
        "status_scan": "扫描中...",
        "status_done": "扫描完成",
        "status_stop": "扫描已停止",
        "scanner_miss":"未找到扫描器",
        "not_running": "未运行",
        "of":          "/",
        "open_ports":  "开放",
        "presets": [
            ("自定义", ""),
            ("常用 20 端口", "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080"),
            ("知名端口 (1-1023)", "1-1023"),
            ("全 TCP (1-65535)", "1-65535"),
            ("Web 服务", "80,443,8000,8080,8443,8888,9000,9090"),
            ("数据库", "1433,1521,2375,27017,3306,5432,6379,9200,11211"),
            ("Windows / SMB", "135,137,138,139,445,3389,5985,5986"),
            ("远程访问", "22,23,3389,5900,5631"),
            ("邮件服务", "25,110,143,465,587,993,995"),
        ],
    },
}


class ScanGUI:
    """Main tkinter application window."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.lang = "en"
        self.scanner = None
        self.scan_thread = None
        self.running = False
        self.scanned = 0
        self.total = 0
        self.open_count = 0
        self._scan_start = 0.0
        self.result_queue = queue.Queue()

        self._build_ui()
        self._poll_queue()
        self._apply_language()

    # ── i18n helper ─────────────────────────────────────
    def t(self, key):
        return T[self.lang][key]

    def toggle_language(self):
        self.lang = "zh" if self.lang == "en" else "en"
        self._apply_language()

    def _apply_language(self):
        d = T[self.lang]
        self.root.title(d["title"])
        self._title_label.config(text=d["title"])
        self._subtitle_label.config(text=d["subtitle"])
        self._lang_btn.config(text="EN" if self.lang == "zh" else "中文")

        self._target_frame.config(text=d["target_grp"])
        self._target_label.config(text=d["target_lbl"])
        self._target_hint.config(text=d["target_hint"])
        self._ports_label.config(text=d["ports_lbl"])
        self._ports_hint.config(text=d["ports_hint"])
        self._proto_label.config(text=d["proto_lbl"])
        self._tcp_radio.config(text=d["tcp"])
        self._udp_radio.config(text=d["udp"])

        self._settings_frame.config(text=d["settings_grp"])
        self._workers_label.config(text=d["workers_lbl"])
        self._rate_label.config(text=d["rate_lbl"])
        self._rate_hint.config(text=d["rate_hint"])
        self._timeout_label.config(text=d["timeout_lbl"])
        self._timeout_unit.config(text=d["timeout_unit"])
        self._output_label.config(text=d["output_lbl"])

        self._preset_label.config(text=d["preset_lbl"])
        self._scan_btn.config(text=d["scan_btn"])
        self._stop_btn.config(text=d["stop_btn"])
        self._clear_btn.config(text=d["clear_btn"])
        self._save_log_btn.config(text=d["save_log_btn"])
        self._output_title.config(text=d["output_title"])

        # Repopulate presets dropdown
        self._rebuild_presets()
        self._preset_var.set(d["preset_custom"])

        if self.running:
            self._set_status(d["status_scan"], "active")
        else:
            self._set_status(d["status_ready"], "normal")

    # ── Build UI ────────────────────────────────────────
    def _build_ui(self):
        root = self.root
        root.geometry("740x670")
        root.resizable(False, False)
        root.configure(bg=C["bg"])
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        root.bind("<F5>", lambda _: self.start_scan())
        root.bind("<Escape>", lambda _: self.stop_scan())

        # -- Header --
        header = tk.Frame(root, bg=C["header_bg"], height=56)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        self._title_label = tk.Label(
            header, text="Port Scanner", font=("Microsoft YaHei UI", 13, "bold"),
            fg=C["accent"], bg=C["header_bg"],
        )
        self._title_label.place(x=18, y=10)

        self._subtitle_label = tk.Label(
            header, text="Async TCP/UDP network port scanner",
            font=("Microsoft YaHei UI", 8), fg=C["text_dim"], bg=C["header_bg"],
        )
        self._subtitle_label.place(x=20, y=36)

        self._lang_btn = tk.Button(
            header, text="中文", font=("Microsoft YaHei UI", 9),
            bg=C["surface"], fg=C["text"], activebackground=C["border"],
            activeforeground=C["text"], bd=0, padx=8,
            cursor="hand2", command=self.toggle_language,
        )
        self._lang_btn.place(x=680, y=14, width=46, height=28)

        # -- Target settings --
        self._target_frame = tk.LabelFrame(
            root, text="Target Settings",
            font=("Microsoft YaHei UI", 9, "bold"),
            fg=C["accent"], bg=C["bg"], bd=0,
        )
        self._target_frame.pack(fill="x", padx=14, pady=(10, 0))

        self._target_label = tk.Label(
            self._target_frame, text="Targets:", font=("Microsoft YaHei UI", 9),
            fg=C["text"], bg=C["bg"],
        )
        self._target_label.place(x=6, y=4)

        self._target_entry = tk.Entry(
            self._target_frame,
            font=("Consolas", 9),
            bg=C["input"], fg=C["text"], insertbackground=C["text"],
            relief="flat", bd=1,
        )
        self._target_entry.insert(0, "192.168.1.0/24")
        self._target_entry.place(x=70, y=4, width=268, height=26)

        self._ports_label = tk.Label(
            self._target_frame, text="Ports:", font=("Microsoft YaHei UI", 9),
            fg=C["text"], bg=C["bg"],
        )
        self._ports_label.place(x=348, y=4)

        self._ports_entry = tk.Entry(
            self._target_frame,
            font=("Consolas", 9),
            bg=C["input"], fg=C["text"], insertbackground=C["text"],
            relief="flat", bd=1,
        )
        self._ports_entry.insert(0, "1-1024")
        self._ports_entry.place(x=396, y=4, width=140, height=26)

        self._proto_label = tk.Label(
            self._target_frame, text="Proto:", font=("Microsoft YaHei UI", 9),
            fg=C["text"], bg=C["bg"],
        )
        self._proto_label.place(x=548, y=4)

        self._proto_var = tk.StringVar(value="tcp")
        self._tcp_radio = tk.Radiobutton(
            self._target_frame, text="TCP", variable=self._proto_var,
            value="tcp", font=("Microsoft YaHei UI", 9),
            fg=C["text"], bg=C["bg"], selectcolor=C["panel"],
            activebackground=C["bg"], activeforeground=C["text"],
        )
        self._tcp_radio.place(x=596, y=2)

        self._udp_radio = tk.Radiobutton(
            self._target_frame, text="UDP", variable=self._proto_var,
            value="udp", font=("Microsoft YaHei UI", 9),
            fg=C["text"], bg=C["bg"], selectcolor=C["panel"],
            activebackground=C["bg"], activeforeground=C["text"],
        )
        self._udp_radio.place(x=596, y=24)

        self._target_hint = tk.Label(
            self._target_frame,
            text="CIDR (10.0.0.0/24), range, comma list, or hostname",
            font=("Microsoft YaHei UI", 7),
            fg=C["text_dim"], bg=C["bg"],
        )
        self._target_hint.place(x=6, y=58)

        self._ports_hint = tk.Label(
            self._target_frame,
            text="e.g. 80, 1-1024, 22,443,8000-9000",
            font=("Microsoft YaHei UI", 7),
            fg=C["text_dim"], bg=C["bg"],
        )
        self._ports_hint.place(x=348, y=58)

        self._target_frame.config(height=96)
        self._target_frame.pack_propagate(False)

        # -- Scan settings --
        self._settings_frame = tk.LabelFrame(
            root, text="Scan Settings",
            font=("Microsoft YaHei UI", 9, "bold"),
            fg=C["accent"], bg=C["bg"], bd=0,
        )
        self._settings_frame.pack(fill="x", padx=14, pady=(8, 0))
        self._settings_frame.config(height=58)
        self._settings_frame.pack_propagate(False)

        self._workers_label = tk.Label(
            self._settings_frame, text="Workers:",
            font=("Microsoft YaHei UI", 9), fg=C["text"], bg=C["bg"],
        )
        self._workers_label.place(x=6, y=6)

        self._workers_var = tk.IntVar(value=500)
        self._workers_spin = tk.Spinbox(
            self._settings_frame, from_=1, to=10000, increment=50,
            textvariable=self._workers_var,
            font=("Consolas", 9),
            bg=C["input"], fg=C["text"], buttonbackground=C["surface"],
            relief="flat", bd=1, width=6,
        )
        self._workers_spin.place(x=72, y=6, width=68, height=26)

        self._rate_label = tk.Label(
            self._settings_frame, text="Rate:",
            font=("Microsoft YaHei UI", 9), fg=C["text"], bg=C["bg"],
        )
        self._rate_label.place(x=154, y=6)

        self._rate_var = tk.IntVar(value=0)
        self._rate_spin = tk.Spinbox(
            self._settings_frame, from_=0, to=100000, increment=100,
            textvariable=self._rate_var,
            font=("Consolas", 9),
            bg=C["input"], fg=C["text"], buttonbackground=C["surface"],
            relief="flat", bd=1, width=6,
        )
        self._rate_spin.place(x=196, y=6, width=72, height=26)

        self._rate_hint = tk.Label(
            self._settings_frame, text="(0=unlimited)",
            font=("Microsoft YaHei UI", 7), fg=C["text_dim"], bg=C["bg"],
        )
        self._rate_hint.place(x=274, y=10)

        self._timeout_label = tk.Label(
            self._settings_frame, text="Timeout:",
            font=("Microsoft YaHei UI", 9), fg=C["text"], bg=C["bg"],
        )
        self._timeout_label.place(x=370, y=6)

        self._timeout_var = tk.DoubleVar(value=2.0)
        self._timeout_spin = tk.Spinbox(
            self._settings_frame, from_=0.1, to=60.0, increment=0.5,
            textvariable=self._timeout_var, format="%.1f",
            font=("Consolas", 9),
            bg=C["input"], fg=C["text"], buttonbackground=C["surface"],
            relief="flat", bd=1, width=5,
        )
        self._timeout_spin.place(x=432, y=6, width=60, height=26)

        self._timeout_unit = tk.Label(
            self._settings_frame, text="s",
            font=("Microsoft YaHei UI", 9), fg=C["text_dim"], bg=C["bg"],
        )
        self._timeout_unit.place(x=496, y=8)

        self._output_label = tk.Label(
            self._settings_frame, text="Save to:",
            font=("Microsoft YaHei UI", 9), fg=C["text"], bg=C["bg"],
        )
        self._output_label.place(x=518, y=6)

        self._output_var = tk.StringVar()
        self._output_entry = tk.Entry(
            self._settings_frame, textvariable=self._output_var,
            font=("Consolas", 9),
            bg=C["input"], fg=C["text"], insertbackground=C["text"],
            relief="flat", bd=1,
        )
        self._output_entry.place(x=574, y=6, width=100, height=26)

        self._browse_btn = tk.Button(
            self._settings_frame, text="...",
            font=("Microsoft YaHei UI", 9),
            bg=C["surface"], fg=C["text"],
            activebackground=C["border"], activeforeground=C["text"],
            bd=0, padx=4, cursor="hand2",
            command=self._browse_output,
        )
        self._browse_btn.place(x=678, y=6, width=24, height=26)

        # -- Presets + Buttons --
        self._preset_label = tk.Label(
            root, text="Presets:", font=("Microsoft YaHei UI", 9),
            fg=C["text"], bg=C["bg"],
        )
        self._preset_label.place(x=18, y=236)

        self._preset_var = tk.StringVar(value="Custom")
        self._preset_options = tk.Menu(
            root, tearoff=0,
            font=("Microsoft YaHei UI", 9),
            bg=C["input"], fg=C["text"],
            activebackground=C["border"], activeforeground=C["text"],
        )
        self._preset_menu = tk.OptionMenu(
            root, self._preset_var, "",
        )
        self._preset_menu.config(
            font=("Microsoft YaHei UI", 9),
            bg=C["input"], fg=C["text"],
            activebackground=C["border"], activeforeground=C["text"],
            relief="flat", bd=1, anchor="w", width=20,
            highlightthickness=0,
        )
        self._preset_menu["menu"].config(
            font=("Microsoft YaHei UI", 9),
            bg=C["input"], fg=C["text"],
            activebackground=C["border"], activeforeground=C["text"],
        )
        self._preset_menu.place(x=72, y=234, width=170, height=26)

        # Populate initial preset options
        self._rebuild_presets()

        self._scan_btn = tk.Button(
            root, text="Start Scan",
            font=("Microsoft YaHei UI", 9, "bold"),
            bg=C["accent"], fg=C["white"],
            activebackground="#5096f0", activeforeground=C["white"],
            bd=0, padx=12, cursor="hand2",
            command=self.start_scan,
        )
        self._scan_btn.place(x=286, y=232, width=120, height=32)

        self._stop_btn = tk.Button(
            root, text="Stop",
            font=("Microsoft YaHei UI", 9, "bold"),
            bg="#be3232", fg=C["white"], state="disabled",
            activebackground="#ce4242", activeforeground=C["white"],
            bd=0, padx=12, cursor="hand2",
            command=self.stop_scan,
        )
        self._stop_btn.place(x=414, y=232, width=80, height=32)

        self._clear_btn = tk.Button(
            root, text="Clear",
            font=("Microsoft YaHei UI", 9),
            bg=C["surface"], fg=C["text"],
            activebackground=C["border"], activeforeground=C["text"],
            bd=0, padx=12, cursor="hand2",
            command=self.clear_output,
        )
        self._clear_btn.place(x=500, y=232, width=68, height=32)

        self._save_log_btn = tk.Button(
            root, text="Save Log",
            font=("Microsoft YaHei UI", 9),
            bg=C["surface"], fg=C["text"],
            activebackground=C["border"], activeforeground=C["text"],
            bd=0, padx=12, cursor="hand2",
            command=self.save_log,
        )
        self._save_log_btn.place(x=574, y=232, width=72, height=32)

        # -- Separator --
        sep = tk.Frame(root, bg=C["border"], height=1)
        sep.place(x=18, y=274, width=704)

        # -- Output area --
        self._output_title = tk.Label(
            root, text="Output",
            font=("Microsoft YaHei UI", 9, "bold"),
            fg=C["accent"], bg=C["bg"],
        )
        self._output_title.place(x=18, y=282)

        self._output_text = scrolledtext.ScrolledText(
            root,
            font=("Consolas", 10),
            bg=C["output_bg"], fg=C["text"], insertbackground=C["text"],
            relief="flat", bd=0, wrap="word",
        )
        self._output_text.place(x=16, y=306, width=704, height=260)
        self._output_text.config(state="disabled")

        # Configure tags for colored output
        self._output_text.tag_config("open", foreground=C["green"])
        self._output_text.tag_config("warn", foreground=C["yellow"])
        self._output_text.tag_config("error", foreground=C["red"])
        self._output_text.tag_config("accent", foreground=C["accent"])
        self._output_text.tag_config("dim", foreground=C["text_dim"])

        # -- Progress bar --
        self._progress_var = tk.IntVar(value=0)
        self._progress_bar = ttk.Progressbar(
            root, variable=self._progress_var,
            style="custom.Horizontal.TProgressbar",
            length=590,
        )
        self._progress_bar.place(x=16, y=580, width=590, height=8)

        self._progress_pct = tk.Label(
            root, text="",
            font=("Microsoft YaHei UI", 8),
            fg=C["text_dim"], bg=C["bg"], anchor="e",
        )
        self._progress_pct.place(x=614, y=576, width=90)

        # -- Status bar --
        self._status_label = tk.Label(
            root, text="Ready — configure targets and ports, then click Start Scan",
            font=("Microsoft YaHei UI", 8),
            fg=C["text_dim"], bg=C["bg"], anchor="w",
        )
        self._status_label.place(x=18, y=600, width=540)

        self._status_timer = tk.Label(
            root, text="", font=("Microsoft YaHei UI", 8),
            fg=C["text_dim"], bg=C["bg"], anchor="e",
        )
        self._status_timer.place(x=560, y=600, width=140)

        # -- Style progress bar --
        s = ttk.Style()
        s.theme_use("default")
        s.configure(
            "custom.Horizontal.TProgressbar",
            background=C["accent"],
            troughcolor=C["input"],
            borderwidth=0,
        )

    # ── Presets ─────────────────────────────────────────
    def _rebuild_presets(self):
        menu = self._preset_menu["menu"]
        menu.delete(0, "end")
        d = T[self.lang]
        for name, ports in d["presets"]:
            menu.add_radiobutton(
                label=name,
                variable=self._preset_var,
                value=name,
                command=lambda p=ports, n=name: self._on_preset(p, n),
            )

    def _on_preset(self, ports, name):
        if ports:
            self._ports_entry.delete(0, "end")
            self._ports_entry.insert(0, ports)

    # ── Output helpers ──────────────────────────────────
    def _append(self, line, tag=""):
        self._output_text.config(state="normal")
        self._output_text.insert("end", line + "\n", tag)
        self._output_text.see("end")
        self._output_text.config(state="disabled")

    def _write_banner(self, targets, ports, protocol, workers, rate, timeout):
        d = T[self.lang]
        self._append("=" * 52, "accent")
        self._append(f"  {d['title']} v1.0", "accent")
        self._append("=" * 52, "accent")
        self._append(f"  {d['target_lbl']} {', '.join(targets[:3])}"
                     f"{' ...' if len(targets) > 3 else ''}", "dim")
        self._append(f"  {d['ports_lbl']}  {len(ports)} port(s)", "dim")
        self._append(f"  {d['proto_lbl']}   {protocol.upper()}", "dim")
        self._append(f"  {d['workers_lbl']}  {workers}", "dim")
        self._append(f"  {d['rate_lbl']}     "
                     f"{f'{rate} conn/s' if rate > 0 else d['rate_hint']}", "dim")
        self._append(f"  {d['timeout_lbl']}  {timeout}{d['timeout_unit']}", "dim")
        if self._output_var.get().strip():
            self._append(f"  {d['output_lbl']} {self._output_var.get().strip()}",
                         "dim")
        self._append("=" * 52, "accent")
        self._append("")

    def _write_summary(self, stats):
        d = T[self.lang]
        self._append("")
        self._append("=" * 52, "accent")
        self._append(f"  {d['status_done']}", "accent")
        self._append("=" * 52, "accent")
        self._append(f"  Duration:    {stats.duration:.1f}s", "dim")
        self._append(f"  Scanned:     {stats.scanned:,} ports", "dim")
        self._append(f"  Open:        {stats.open}", "dim")
        if stats.closed:
            self._append(f"  Closed:      {stats.closed:,}", "dim")
        if stats.filtered:
            self._append(f"  Filtered:    {stats.filtered:,}", "dim")
        self._append("=" * 52, "accent")

        if stats.results:
            self._append("")
            self._append(f"  {d['open_ports']}:", "accent")
            self._append("-" * 48, "dim")
            for r in stats.results:
                self._append(
                    f"  {r.ip}:{r.port}/{r.protocol}{format_service(r.port)}",
                    "open",
                )

    def _set_status(self, text, kind="normal"):
        color = {"normal": C["text_dim"], "active": C["accent"],
                 "open": C["green"], "error": C["red"]}.get(kind, C["text_dim"])
        self._status_label.config(text=text, fg=color)

    def _set_controls_state(self, enabled):
        state = "normal" if enabled else "disabled"
        self._target_entry.config(state=state)
        self._ports_entry.config(state=state)
        self._tcp_radio.config(state=state)
        self._udp_radio.config(state=state)
        self._workers_spin.config(state=state)
        self._rate_spin.config(state=state)
        self._timeout_spin.config(state=state)
        self._output_entry.config(state=state)
        self._browse_btn.config(state="normal" if enabled else "disabled")
        self._preset_menu.config(state=state)

    # ── Scan lifecycle ──────────────────────────────────
    def start_scan(self):
        if self.running:
            return

        target_str = self._target_entry.get().strip()
        ports_str = self._ports_entry.get().strip()
        d = T[self.lang]

        if not target_str:
            messagebox.showwarning(
                d["title"],
                "请输入目标地址。" if self.lang == "zh"
                else "Please enter target IP(s).",
            )
            return
        if not ports_str:
            messagebox.showwarning(
                d["title"],
                "请输入端口范围。" if self.lang == "zh"
                else "Please enter port(s) to scan.",
            )
            return

        # Parse inputs (may raise — let errors bubble to messagebox)
        try:
            targets = parse_targets(target_str)
            ports = parse_ports(ports_str)
        except ValueError as e:
            messagebox.showerror(d["title"], str(e))
            return

        protocol = self._proto_var.get()
        workers = self._workers_var.get()
        rate = self._rate_var.get()
        timeout = self._timeout_var.get()

        # Clear previous output
        self._output_text.config(state="normal")
        self._output_text.delete("1.0", "end")
        self._output_text.config(state="disabled")
        self._progress_var.set(0)
        self._progress_pct.config(text="")
        self._status_timer.config(text="")
        self.scanned = 0
        self.total = len(targets) * len(ports)
        self.open_count = 0

        # Write banner
        self._write_banner(targets, ports, protocol, workers, rate, timeout)

        # Configure scanner
        self.scanner = Scanner(
            targets=targets,
            ports=ports,
            protocol=protocol,
            workers=workers,
            rate=rate,
            timeout=timeout,
            on_open=self._on_open,
            on_progress=self._on_progress,
            on_done=self._on_done,
        )

        # Update UI state
        self.running = True
        self._set_controls_state(False)
        self._scan_btn.config(state="disabled")
        self._stop_btn.config(state="normal")
        self._set_status(d["status_scan"], "active")
        self._scan_start = time.time()

        # Start scan in background thread
        self.scan_thread = threading.Thread(
            target=self._run_scan, daemon=True,
        )
        self.scan_thread.start()

    def _run_scan(self):
        """Run scanner in background thread with its own asyncio loop."""
        if sys.platform == "win32":
            try:
                asyncio.set_event_loop_policy(
                    asyncio.WindowsSelectorEventLoopPolicy()
                )
            except AttributeError:
                pass

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            stats = loop.run_until_complete(self.scanner.run())
            self.result_queue.put(("done", stats))
        except (asyncio.CancelledError, KeyboardInterrupt):
            self.result_queue.put(("stopped", None))
        except Exception as e:
            self.result_queue.put(("error", str(e)))
        finally:
            loop.close()

    def stop_scan(self):
        if not self.running:
            return
        if self.scanner:
            self.scanner.cancel()
        d = T[self.lang]
        self._append("")
        self._append(f"[STOPPED] {d['status_stop']}", "warn")
        self._set_status(d["status_stop"], "normal")
        self._on_scan_finished()

    # ── Scanner callbacks (from background thread) ──────
    def _on_open(self, result):
        msg = f"{result.ip}:{result.port}/{result.protocol}{format_service(result.port)}"
        self.result_queue.put(("open", msg))

    def _on_progress(self, scanned, total, open_count):
        self.result_queue.put(("progress", scanned, total, open_count))

    def _on_done(self, stats):
        pass  # handled via result queue 'done' message

    # ── Queue polling (main thread) ─────────────────────
    def _poll_queue(self):
        """Poll result queue and update UI from main thread."""
        try:
            while True:
                msg = self.result_queue.get_nowait()
                self._handle_msg(msg)
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    def _handle_msg(self, msg):
        kind = msg[0]
        d = T[self.lang]

        if kind == "open":
            self._append(f"[OPEN] {msg[1]}", "open")
            self.open_count += 1
            self._set_status(f"[{d['open_ports']}] {msg[1]}", "open")

        elif kind == "progress":
            scanned, total, open_count = msg[1], msg[2], msg[3]
            self.scanned = scanned
            self.total = total
            if total > 0:
                self._progress_var.set(scanned)
                self._progress_bar.config(maximum=total)
                pct = 100 * scanned / total
                self._progress_pct.config(text=f"{pct:.1f}%")
                self._status_timer.config(text=f"{scanned} {d['of']} {total}")
                self._set_status(
                    f"{d['status_scan']} {pct:.1f}% | "
                    f"{d['open_ports']}: {open_count}",
                    "active",
                )

        elif kind == "done":
            stats = msg[1]
            self._write_summary(stats)
            self._set_status(
                f"{d['status_done']} — "
                f"{stats.scanned} ports, {stats.open} open",
                "accent",
            )
            self._on_scan_finished()
            # Auto-save log
            self._auto_save_log()
            # Auto-save CSV if output path was set
            output_path = self._output_var.get().strip()
            if output_path and stats.results:
                try:
                    self._save_csv(stats.results, output_path)
                except OSError:
                    pass

        elif kind == "stopped":
            self._on_scan_finished()

        elif kind == "error":
            self._append(f"[ERROR] {msg[1]}", "error")
            self._on_scan_finished()

    def _on_scan_finished(self):
        self.running = False
        self._set_controls_state(True)
        self._scan_btn.config(state="normal")
        self._stop_btn.config(state="disabled")
        if self.total > 0:
            self._progress_bar.config(maximum=self.total)
            self._progress_var.set(min(self.scanned, self.total))
            self._progress_pct.config(text="100%")

    # ── Save output ─────────────────────────────────────
    def _auto_save_log(self):
        """Save the output text to a timestamped log file."""
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        log_path = f"scan-{ts}.log"
        try:
            text = self._output_text.get("1.0", "end-1c")
            with open(log_path, "w", encoding="utf-8") as f:
                f.write(text)
            self._append(f"\n[LOG] Saved: {log_path}", "accent")
            self._set_status(f"Log saved: {log_path}", "active")
        except OSError as e:
            self._append(f"[ERROR] Failed to save log: {e}", "error")

    def _save_csv(self, results, path):
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["ip", "port", "protocol", "state", "service"])
            for r in results:
                writer.writerow(
                    [r.ip, r.port, r.protocol, r.state,
                     SERVICES.get(r.port, "")]
                )

    def save_log(self):
        """Manual Save Log button handler."""
        d = T[self.lang]
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = filedialog.asksaveasfilename(
            title=d["save_log_btn"],
            defaultextension=".log",
            filetypes=[("Log files", "*.log"), ("All files", "*.*")],
            initialfile=f"scan-{ts}.log",
        )
        if not path:
            return
        try:
            text = self._output_text.get("1.0", "end-1c")
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            self._append(f"\n[LOG] Saved: {path}", "accent")
            self._set_status(f"Log saved: {path}", "active")
        except OSError as e:
            self._append(f"[ERROR] Failed to save log: {e}", "error")

    def _browse_output(self):
        d = T[self.lang]
        path = filedialog.asksaveasfilename(
            title=d["save_log_btn"],
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if path:
            self._output_var.set(path)

    def clear_output(self):
        self._output_text.config(state="normal")
        self._output_text.delete("1.0", "end")
        self._output_text.config(state="disabled")
        self._progress_var.set(0)
        self._progress_pct.config(text="")
        self._status_timer.config(text="")
        self.scanned = 0
        self.total = 0
        self.open_count = 0
        self._set_status(T[self.lang]["status_ready"], "normal")

    def _on_close(self):
        if self.running:
            self.stop_scan()
        self.root.destroy()


def main():
    if sys.platform == "win32":
        try:
            asyncio.set_event_loop_policy(
                asyncio.WindowsSelectorEventLoopPolicy()
            )
        except AttributeError:
            pass

    root = tk.Tk()
    app = ScanGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
