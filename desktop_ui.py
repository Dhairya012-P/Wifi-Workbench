#!/usr/bin/env python3
"""
Tkinter Desktop GUI for Universal Network Scanner (pure Python stdlib).

Usage:
    python desktop_ui.py
    python wifi_scanner.py --gui
"""

import ipaddress
import json
import math
from pathlib import Path
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import wifi_scanner
import wire_tap

COLORS = {
    "sage": "#212842",
    "sage_deep": "#171C30",
    "sage_line": "#384366",
    "sage_muted": "#B6BFCF",
    "sand": "#F0E7D5",
    "sand_sheet": "#E6DAC1",
    "sand_card": "#F6EFE0",
    "sand_line": "#C4B69C",
    "ink": "#212842",
    "ink_muted": "#535A73",
    "crimson": "#B83A2D",
    "crimson_hover": "#9B2D22",
    "on_crimson": "#F0E7D5",
}


def ip_sort_key(ip_str):
    """Return numeric IPv4 sort key for sorting device rows."""
    try:
        return int(ipaddress.ip_address(ip_str))
    except ValueError:
        return 0


def filter_devices(devices, status_filter="all", query="", missing_devices=None):
    """Filter device dicts by status/baseline filter and search query."""
    q = (query or "").strip().lower()
    missing = list(missing_devices or [])
    if status_filter == "missing":
        pool = missing
    elif status_filter == "alerts":
        pool = [d for d in devices if d.get("baseline_status") in ("NEW", "MAC_CHANGED")]
    elif status_filter == "all":
        pool = list(devices) + missing
    else:
        pool = [d for d in devices if d.get("status") == status_filter]

    out = []
    for d in pool:
        if q:
            haystack = (
                f"{d.get('ip', '')} {d.get('mac', '')} "
                f"{d.get('vendor', '')} {d.get('baseline_status', '')} {d.get('hostname', '')}"
            ).lower()
            if q not in haystack:
                continue
        out.append(d)
    return out


def compute_radial_positions(devices, gateway_ip, cx=135, cy=135, max_nodes=28):
    """Compute (device, x, y) tuples for radial constellation rendering."""
    visible = [d for d in devices[:max_nodes] if d.get("ip") != gateway_ip]
    total = max(1, len(visible))
    positions = []
    for idx, dev in enumerate(visible):
        angle = (idx / total) * math.pi * 2 - math.pi / 2
        radius = (68 + (idx % 2) * 28) if dev.get("status") == "active" else 102
        x = cx + math.cos(angle) * radius
        y = cy + math.sin(angle) * radius
        positions.append((dev, x, y))
    return positions


def resolve_role(ip, gateway_ip, local_ip):
    """Return display role tag ('GW', 'YOU', or '')."""
    if gateway_ip and ip == gateway_ip:
        return "GW"
    if local_ip and ip == local_ip:
        return "YOU"
    return ""


class NetworkScannerApp:
    """Asymmetric split-instrument Tkinter desktop application."""

    def __init__(self, root, baseline_path=None):
        self.root = root
        self.root.title("Wi-Fi Workbench")
        self.root.geometry("1220x720")
        self.root.minsize(1020, 620)
        self.root.configure(bg=COLORS["sand"])

        self.default_network = wifi_scanner.get_default_network()
        self.local_ip = wifi_scanner.get_local_ip()
        self.gateway_ip = wifi_scanner.infer_gateway_ip(self.default_network)
        self.current_target = self.default_network
        self.baseline_path = (
            Path(baseline_path)
            if baseline_path
            else Path(__file__).resolve().parent / wifi_scanner.DEFAULT_BASELINE_FILE
        )

        self.devices = []
        self.baseline_report = None
        self.last_elapsed = None
        self.selected_ip = None
        self.sort_col = "ip"
        self.sort_asc = True
        self.scanning = False
        self.scan_started_at = 0.0
        self.params_open = False
        self.inspector_open = False
        self.node_ip_map = {}
        self.port_reports = {}
        self.port_probing = False
        self.wire_counter = wire_tap.WireTapCounter()
        self.wire_ifaces = []
        self.wire_iface_var = tk.StringVar(value="")
        self.wire_status_var = tk.StringVar(value="STATUS: STOPPED  |  0 PACKETS  |  0 B")

        self.msg_queue = queue.Queue()

        self.target_var = tk.StringVar(value=self.default_network)
        self.workers_var = tk.StringVar(value="64")
        self.timeout_var = tk.StringVar(value="0.5")
        self.ping_only_var = tk.BooleanVar(value=False)
        self.force_var = tk.BooleanVar(value=False)
        self.search_var = tk.StringVar(value="")
        self.filter_var = tk.StringVar(value="all")
        self.telemetry_var = tk.StringVar(value="0 HOSTS  ·  0 ACTIVE  ·  0 CACHED  ·  —")
        self.scope_info_var = tk.StringVar(value=self.default_network)

        self._configure_styles()
        self._build_layout()
        self._bind_events()
        self._draw_radar()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._poll_queue)

    def _on_close(self):
        self.wire_counter.stop()
        self.root.destroy()

    def _configure_styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(
            "Ledger.Treeview",
            background=COLORS["sand_card"],
            fieldbackground=COLORS["sand_card"],
            foreground=COLORS["ink"],
            rowheight=28,
            borderwidth=0,
            font=("Cascadia Code", 9),
        )
        style.configure(
            "Ledger.Treeview.Heading",
            background=COLORS["sage"],
            foreground=COLORS["sand"],
            relief="flat",
            font=("Cascadia Code", 8, "bold"),
        )
        style.map(
            "Ledger.Treeview",
            background=[("selected", COLORS["sand_sheet"])],
            foreground=[("selected", COLORS["crimson"])],
        )
        style.configure(
            "Scan.Horizontal.TProgressbar",
            troughcolor=COLORS["sand_sheet"],
            background=COLORS["crimson"],
            thickness=4,
            borderwidth=0,
        )

    def _build_layout(self):
        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(5, weight=1)

        # ================= TOP COMMAND BAR (#212842) =================
        topbar = tk.Frame(self.root, bg=COLORS["sage"], padx=20, pady=12)
        topbar.grid(row=0, column=0, sticky="ew")

        brand = tk.Frame(topbar, bg=COLORS["sage"])
        brand.pack(side="left")
        tk.Label(
            brand,
            text="WW",
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            font=("Cascadia Code", 10, "bold"),
            padx=9,
            pady=6,
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
        ).pack(side="left", padx=(0, 10))
        brand_txt = tk.Frame(brand, bg=COLORS["sage"])
        brand_txt.pack(side="left")
        tk.Label(
            brand_txt,
            text="WIFI // WORKBENCH",
            bg=COLORS["sage"],
            fg=COLORS["sage_muted"],
            font=("Cascadia Code", 7),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            brand_txt,
            text="Wi-Fi Workbench",
            bg=COLORS["sage"],
            fg=COLORS["sand"],
            font=("Segoe UI", 13, "bold"),
            anchor="w",
        ).pack(fill="x")

        self.state_badge = tk.Label(
            brand,
            text="READY",
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            font=("Cascadia Code", 8, "bold"),
            padx=10,
            pady=3,
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
        )
        self.state_badge.pack(side="left", padx=(12, 0))

        deck = tk.Frame(topbar, bg=COLORS["sage"])
        deck.pack(side="right")

        self.cidr_entry = tk.Entry(
            deck,
            textvariable=self.target_var,
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            insertbackground=COLORS["sand"],
            relief="flat",
            width=20,
            font=("Cascadia Code", 10),
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
        )
        self.cidr_entry.pack(side="left", ipady=5, padx=(0, 6))

        self.scan_btn = tk.Button(
            deck,
            text="SCAN",
            command=self.start_scan,
            bg=COLORS["crimson"],
            fg=COLORS["on_crimson"],
            activebackground=COLORS["crimson_hover"],
            activeforeground=COLORS["on_crimson"],
            relief="flat",
            font=("Cascadia Code", 9, "bold"),
            padx=14,
            pady=5,
            cursor="hand2",
        )
        self.scan_btn.pack(side="left", padx=(0, 6))

        self.trust_btn = tk.Button(
            deck,
            text="TRUST LAN",
            command=self.trust_current_lan,
            state="disabled",
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            activebackground=COLORS["sage_line"],
            activeforeground=COLORS["sand"],
            relief="flat",
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
            font=("Cascadia Code", 8, "bold"),
            padx=10,
            pady=5,
            cursor="hand2",
        )
        self.trust_btn.pack(side="left", padx=(0, 6))

        self.clear_baseline_btn = tk.Button(
            deck,
            text="CLEAR",
            command=self.clear_baseline,
            state="normal" if self.baseline_path.exists() else "disabled",
            bg=COLORS["sage"],
            fg=COLORS["sage_muted"],
            activebackground=COLORS["sage_deep"],
            activeforeground=COLORS["sand"],
            relief="flat",
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
            font=("Cascadia Code", 8),
            padx=8,
            pady=5,
            cursor="hand2",
        )
        self.clear_baseline_btn.pack(side="left", padx=(0, 6))

        self.params_btn = tk.Button(
            deck,
            text="Options ▾",
            command=self._toggle_params,
            bg=COLORS["sage"],
            fg=COLORS["sand"],
            activebackground=COLORS["sage_deep"],
            activeforeground=COLORS["sand"],
            relief="flat",
            highlightbackground=COLORS["sage_line"],
            highlightthickness=1,
            font=("Cascadia Code", 8),
            padx=10,
            pady=5,
            cursor="hand2",
        )
        self.params_btn.pack(side="left")

        # Accent divider under top command bar
        tk.Frame(self.root, bg=COLORS["crimson"], height=3).grid(row=1, column=0, sticky="ew")

        # Collapsible Horizontal Options Strip
        self.params_tray = tk.Frame(
            self.root,
            bg=COLORS["sage_deep"],
            padx=20,
            pady=8,
        )
        tk.Label(self.params_tray, text="WORKERS", bg=COLORS["sage_deep"], fg=COLORS["sage_muted"], font=("Cascadia Code", 7)).pack(side="left", padx=(0, 4))
        tk.Entry(self.params_tray, textvariable=self.workers_var, width=6, bg=COLORS["sage"], fg=COLORS["sand"], relief="flat", font=("Cascadia Code", 9)).pack(side="left", padx=(0, 12))
        tk.Label(self.params_tray, text="TIMEOUT (S)", bg=COLORS["sage_deep"], fg=COLORS["sage_muted"], font=("Cascadia Code", 7)).pack(side="left", padx=(0, 4))
        tk.Entry(self.params_tray, textvariable=self.timeout_var, width=6, bg=COLORS["sage"], fg=COLORS["sand"], relief="flat", font=("Cascadia Code", 9)).pack(side="left", padx=(0, 12))

        tk.Checkbutton(
            self.params_tray,
            text="ICMP ping only",
            variable=self.ping_only_var,
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            selectcolor=COLORS["sage"],
            activebackground=COLORS["sage_deep"],
            activeforeground=COLORS["sand"],
            font=("Segoe UI", 8),
        ).pack(side="left", padx=(0, 10))

        tk.Checkbutton(
            self.params_tray,
            text="Allow >4096 hosts",
            variable=self.force_var,
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            selectcolor=COLORS["sage"],
            activebackground=COLORS["sage_deep"],
            activeforeground=COLORS["sand"],
            font=("Segoe UI", 8),
        ).pack(side="left")

        self.export_csv_btn = tk.Button(
            self.params_tray,
            text="EXPORT CSV",
            command=lambda: self._export("csv"),
            state="disabled",
            bg=COLORS["sage"],
            fg=COLORS["sand"],
            relief="flat",
            font=("Cascadia Code", 8, "bold"),
            padx=10,
            pady=3,
        )
        self.export_csv_btn.pack(side="right", padx=(6, 0))
        self.export_json_btn = tk.Button(
            self.params_tray,
            text="EXPORT JSON",
            command=lambda: self._export("json"),
            state="disabled",
            bg=COLORS["sage"],
            fg=COLORS["sand"],
            relief="flat",
            font=("Cascadia Code", 8, "bold"),
            padx=10,
            pady=3,
        )
        self.export_json_btn.pack(side="right")

        # ================= KPI & FILTER RIBBON =================
        strip = tk.Frame(
            self.root,
            bg=COLORS["sand_sheet"],
            padx=20,
            pady=8,
        )
        strip.grid(row=3, column=0, sticky="ew")

        tk.Label(
            strip,
            textvariable=self.telemetry_var,
            bg=COLORS["sand_sheet"],
            fg=COLORS["ink"],
            font=("Cascadia Code", 8, "bold"),
        ).pack(side="left")

        filt_box = tk.Frame(strip, bg=COLORS["sand_sheet"])
        filt_box.pack(side="right")

        self.search_entry = tk.Entry(
            filt_box,
            textvariable=self.search_var,
            bg=COLORS["sand_card"],
            fg=COLORS["ink"],
            insertbackground=COLORS["ink"],
            relief="flat",
            font=("Cascadia Code", 9),
            width=18,
            highlightbackground=COLORS["sand_line"],
            highlightthickness=1,
        )
        self.search_entry.pack(side="left", ipady=3, padx=(0, 8))

        for label, val in (
            ("ALL", "all"),
            ("ACTIVE", "active"),
            ("CACHED", "arp-cached"),
            ("ALERTS", "alerts"),
            ("MISSING", "missing"),
            ("WIRE TAP", "wire"),
        ):
            tk.Radiobutton(
                filt_box,
                text=label,
                variable=self.filter_var,
                value=val,
                command=self._on_mode_change,
                bg=COLORS["sand_sheet"],
                fg=COLORS["ink"],
                selectcolor=COLORS["sage"],
                activebackground=COLORS["sand_sheet"],
                indicatoron=False,
                relief="flat",
                font=("Cascadia Code", 8, "bold"),
                padx=8,
                pady=3,
                cursor="hand2",
            ).pack(side="left", padx=2)

        self.progress = ttk.Progressbar(
            self.root,
            style="Scan.Horizontal.TProgressbar",
            mode="determinate",
            maximum=100,
            value=0,
        )
        self.progress.grid(row=4, column=0, sticky="ew")

        # ================= SPLIT COCKPIT WORKSPACE =================
        cockpit = tk.Frame(self.root, bg=COLORS["sand"], padx=18, pady=14)
        cockpit.grid(row=5, column=0, sticky="nsew")
        cockpit.grid_columnconfigure(0, weight=3)
        cockpit.grid_columnconfigure(1, weight=2, minsize=380)
        cockpit.grid_rowconfigure(0, weight=1)

        # LEFT PANE: Host Ledger / Wire Tap (frameless)
        table_frame = tk.Frame(
            cockpit,
            bg=COLORS["sand_card"],
            bd=0,
            highlightthickness=0,
        )
        table_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 14))
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        self.wire_card = tk.Frame(
            table_frame,
            bg=COLORS["sand_card"],
            padx=14,
            pady=14,
        )
        wire_top = tk.Frame(self.wire_card, bg=COLORS["sand_card"])
        wire_top.pack(fill="x", pady=(0, 8))
        self.wire_iface_combo = ttk.Combobox(
            wire_top, textvariable=self.wire_iface_var, state="readonly", width=34
        )
        self.wire_iface_combo.pack(side="left", padx=(0, 6))
        self.wire_start_btn = tk.Button(
            wire_top, text="Start", command=self._wire_start,
            bg=COLORS["sage"], fg=COLORS["sand"], relief="flat", font=("Cascadia Code", 8, "bold"), padx=10, pady=4, cursor="hand2"
        )
        self.wire_start_btn.pack(side="left", padx=(0, 4))
        self.wire_stop_btn = tk.Button(
            wire_top, text="Stop", command=self._wire_stop, state="disabled",
            bg=COLORS["sand_sheet"], fg=COLORS["ink"], relief="flat", font=("Cascadia Code", 8, "bold"), padx=10, pady=4, cursor="hand2"
        )
        self.wire_stop_btn.pack(side="left", padx=(0, 6))
        tk.Button(
            wire_top, text="Open .pcap", command=self._wire_import_pcap,
            bg=COLORS["sand_sheet"], fg=COLORS["ink"], relief="flat", font=("Cascadia Code", 8), padx=8, pady=4, cursor="hand2"
        ).pack(side="left", padx=(0, 4))
        tk.Button(
            wire_top, text="Export .pcap", command=self._wire_export_pcap,
            bg=COLORS["sand_sheet"], fg=COLORS["ink"], relief="flat", font=("Cascadia Code", 8), padx=8, pady=4, cursor="hand2"
        ).pack(side="left", padx=(0, 4))
        tk.Button(
            wire_top, text="Clear", command=self._wire_clear,
            bg=COLORS["sand_sheet"], fg=COLORS["ink"], relief="flat", font=("Cascadia Code", 8), padx=8, pady=4, cursor="hand2"
        ).pack(side="left")

        tk.Label(
            self.wire_card,
            textvariable=self.wire_status_var,
            bg=COLORS["sage"],
            fg=COLORS["sand"],
            font=("Cascadia Code", 9, "bold"),
            anchor="w",
            padx=12,
            pady=8,
        ).pack(fill="x", pady=(0, 8))

        wire_cols = ("seq", "time", "proto", "src", "dst", "len", "info")
        self.wire_tree = ttk.Treeview(
            self.wire_card,
            columns=wire_cols,
            show="headings",
            style="Ledger.Treeview",
            height=9,
            selectmode="browse",
        )
        for col, title, width in (
            ("seq", "#", 42),
            ("time", "TIME", 72),
            ("proto", "PROTO", 62),
            ("src", "SOURCE", 118),
            ("dst", "DESTINATION", 118),
            ("len", "LEN", 48),
            ("info", "INFO", 240),
        ):
            self.wire_tree.heading(col, text=title)
            self.wire_tree.column(col, width=width, anchor="w")
        self.wire_tree.tag_configure("alert", foreground=COLORS["crimson"])
        self.wire_tree.pack(fill="both", expand=True, pady=(0, 8))
        self.wire_tree.bind("<<TreeviewSelect>>", self._on_wire_select)

        wire_det_top = tk.Frame(self.wire_card, bg=COLORS["sand_card"])
        wire_det_top.pack(fill="x", pady=(0, 4))
        self.wire_stream_btn = tk.Button(
            wire_det_top, text="Follow TCP Stream", command=self._wire_follow_stream, state="disabled",
            bg=COLORS["sage"], fg=COLORS["sand"], relief="flat", font=("Cascadia Code", 8, "bold"), padx=10, pady=3, cursor="hand2"
        )
        self.wire_stream_btn.pack(side="right")
        tk.Label(
            wire_det_top, text="PAYLOAD / STREAM", bg=COLORS["sand_card"], fg=COLORS["ink_muted"], font=("Cascadia Code", 7, "bold")
        ).pack(side="left")

        self.wire_detail_text = tk.Text(
            self.wire_card,
            height=7,
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            relief="flat",
            font=("Cascadia Code", 8),
            padx=10,
            pady=8,
            wrap="word",
        )
        self.wire_detail_text.pack(fill="x")
        self.wire_detail_text.configure(state="disabled")
        self.wire_packets_map = {}
        self.wire_selected_stream = None

        cols = ("role", "ip", "mac", "status", "trust", "vendor", "hostname")
        self.tree = ttk.Treeview(
            table_frame,
            columns=cols,
            show="headings",
            style="Ledger.Treeview",
            selectmode="browse",
        )
        headings = {
            "role": "ROLE",
            "ip": "IP ADDRESS",
            "mac": "MAC ADDRESS",
            "status": "STATUS",
            "trust": "BASELINE",
            "vendor": "VENDOR",
            "hostname": "HOSTNAME",
        }
        widths = {
            "role": 48,
            "ip": 115,
            "mac": 136,
            "status": 72,
            "trust": 92,
            "vendor": 112,
            "hostname": 150,
        }
        for col in cols:
            self.tree.heading(col, text=headings[col], command=lambda c=col: self._sort_by(c))
            self.tree.column(col, width=widths[col], anchor="w")

        self.tree.tag_configure("active", foreground=COLORS["sage"])
        self.tree.tag_configure("arp-cached", foreground=COLORS["crimson"])
        self.tree.tag_configure("trust_trusted", foreground=COLORS["sage"])
        self.tree.tag_configure("trust_alert", foreground=COLORS["crimson"])
        self.tree.tag_configure("trust_missing", foreground=COLORS["ink_muted"])

        self.vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=self.vsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.vsb.grid(row=0, column=1, sticky="ns")

        # Right-click context menu
        self.ctx_menu = tk.Menu(self.root, tearoff=0)
        self.ctx_menu.add_command(label="Copy IP", command=lambda: self._copy_selected("ip"))
        self.ctx_menu.add_command(label="Copy MAC", command=lambda: self._copy_selected("mac"))
        self.ctx_menu.add_command(label="Copy JSON", command=lambda: self._copy_selected("json"))
        self.ctx_menu.add_command(label="Inspect Host", command=self._inspect_selected)

        # RIGHT PANE: Radar Card + Docked Host Inspector Card
        right_stack = tk.Frame(cockpit, bg=COLORS["sand"])
        right_stack.grid(row=0, column=1, sticky="nsew")
        right_stack.grid_columnconfigure(0, weight=1)
        right_stack.grid_rowconfigure(1, weight=1)

        scope_box = tk.Frame(
            right_stack,
            bg="#111524",
            bd=0,
            highlightthickness=0,
            padx=14,
            pady=12,
        )
        scope_box.grid(row=0, column=0, sticky="ew", pady=(0, 14))

        scope_top = tk.Frame(scope_box, bg="#111524")
        scope_top.pack(fill="x", pady=(0, 4))
        tk.Label(
            scope_top,
            text="CELESTIAL TOPOLOGY",
            bg="#111524",
            fg="#DFC28D",
            font=("Cascadia Code", 7, "bold"),
        ).pack(side="left")
        tk.Label(
            scope_top,
            textvariable=self.scope_info_var,
            bg="#111524",
            fg=COLORS["sand"],
            font=("Cascadia Code", 8),
        ).pack(side="right")

        self.radar_canvas = tk.Canvas(
            scope_box,
            width=350,
            height=250,
            bg="#111524",
            bd=0,
            highlightthickness=0,
        )
        self.radar_canvas.pack(anchor="center")

        # Docked Host Inspector Card (hidden until a host is selected)
        self.inspector_frame = tk.Frame(
            right_stack,
            bg=COLORS["sand_card"],
            bd=0,
            highlightthickness=0,
        )

        insp_top = tk.Frame(self.inspector_frame, bg=COLORS["sand_sheet"], padx=10, pady=8)
        insp_top.pack(fill="x")
        self.insp_title_lbl = tk.Label(
            insp_top,
            text="Host Inspector",
            bg=COLORS["sand_sheet"],
            fg=COLORS["ink"],
            font=("Cascadia Code", 8, "bold"),
        )
        self.insp_title_lbl.pack(side="left")

        tk.Button(
            insp_top,
            text="×",
            command=self._close_inspector,
            bg=COLORS["sand_card"],
            fg=COLORS["ink"],
            relief="flat",
            font=("Cascadia Code", 8, "bold"),
            padx=6,
        ).pack(side="right")
        tk.Button(
            insp_top,
            text="JSON",
            command=lambda: self._copy_selected("json"),
            bg=COLORS["sand_card"],
            fg=COLORS["ink"],
            relief="flat",
            font=("Cascadia Code", 7, "bold"),
            padx=6,
        ).pack(side="right", padx=(0, 4))
        self.insp_ports_btn = tk.Button(
            insp_top,
            text="Check Ports",
            command=self._run_check_ports,
            bg=COLORS["sage"],
            fg=COLORS["sand"],
            activebackground=COLORS["crimson"],
            activeforeground=COLORS["on_crimson"],
            relief="flat",
            font=("Cascadia Code", 7, "bold"),
            padx=8,
            cursor="hand2",
        )
        self.insp_ports_btn.pack(side="right", padx=(0, 4))

        insp_body = tk.Frame(self.inspector_frame, bg=COLORS["sand_card"], padx=10, pady=10)
        insp_body.pack(fill="both", expand=True)
        self.insp_text = tk.Text(
            insp_body,
            height=12,
            bg=COLORS["sage_deep"],
            fg=COLORS["sand"],
            relief="flat",
            font=("Cascadia Code", 8),
            padx=10,
            pady=8,
            wrap="word",
        )
        self.insp_text.pack(fill="both", expand=True)
        self.insp_text.insert("1.0", "Select any host row or radar node to inspect Layer-2 telemetry, check ports, and read live service banners.")
        self.insp_text.configure(state="disabled")

    def _bind_events(self):
        self.search_var.trace_add("write", lambda *_: self._refresh_table())
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self.tree.bind("<Button-3>", self._on_right_click)
        self.root.bind("<Escape>", lambda *_: self._close_inspector())
        self.root.bind("<Return>", lambda e: self.start_scan() if e.widget == self.cidr_entry else None)

    def _toggle_params(self):
        self.params_open = not self.params_open
        if self.params_open:
            self.params_tray.grid(row=2, column=0, sticky="ew")
            self.params_btn.configure(text="Options ▴")
        else:
            self.params_tray.grid_forget()
            self.params_btn.configure(text="Options ▾")

    def start_scan(self):
        if self.scanning:
            return
        target = self.target_var.get().strip() or self.default_network
        try:
            workers = int(self.workers_var.get())
            timeout = float(self.timeout_var.get())
            if workers < 1 or timeout <= 0:
                raise ValueError("Workers must be >= 1 and timeout > 0.")
            ipaddress.ip_network(target, strict=False)
        except ValueError as exc:
            messagebox.showerror("Invalid Input", str(exc))
            return

        self.scanning = True
        self.current_target = target
        self.scan_started_at = time.perf_counter()
        self.gateway_ip = wifi_scanner.infer_gateway_ip(target)
        self.scan_btn.configure(state="disabled", text="...")
        self.state_badge.configure(text="SWEEPING", bg=COLORS["crimson"], fg=COLORS["on_crimson"])
        self.progress.configure(value=5)
        self._close_inspector()

        force = self.force_var.get()
        use_tcp = not self.ping_only_var.get()

        def worker():
            try:
                devices = wifi_scanner.scan(
                    target,
                    workers=workers,
                    timeout=timeout,
                    use_tcp=use_tcp,
                    force=force,
                    quiet=True,
                    progress_callback=lambda info: self.msg_queue.put(("progress", info)),
                )
                self.msg_queue.put(("done", devices))
            except Exception as exc:
                self.msg_queue.put(("error", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.msg_queue.get_nowait()
                if kind == "progress":
                    phase = payload.get("phase", "probing")
                    comp = payload.get("completed", 0)
                    tot = max(1, payload.get("total", 1))
                    elapsed = time.perf_counter() - self.scan_started_at
                    pct = min(100, int((comp / tot) * 100))
                    self.progress.configure(value=pct)
                    self.telemetry_var.set(
                        f"{phase.upper()} ({comp}/{tot})  ·  {elapsed:.1f}s"
                    )
                elif kind == "done":
                    elapsed = time.perf_counter() - self.scan_started_at
                    self.last_elapsed = elapsed
                    self.devices = payload
                    self.scanning = False
                    self.scan_btn.configure(state="normal", text="SCAN")
                    self.state_badge.configure(text="READY", bg=COLORS["sage_deep"], fg=COLORS["sand"])
                    self.progress.configure(value=0)
                    self.scope_info_var.set(self.current_target)
                    self._apply_baseline()
                    self._update_telemetry()
                    state_str = "normal" if self.devices else "disabled"
                    self.export_json_btn.configure(state=state_str)
                    self.export_csv_btn.configure(state=state_str)
                    self.trust_btn.configure(state=state_str)
                    self.clear_baseline_btn.configure(
                        state="normal" if self.baseline_path.exists() else "disabled"
                    )
                    self._refresh_table()
                    self._draw_radar()
                elif kind == "error":
                    self.scanning = False
                    self.scan_btn.configure(state="normal", text="SCAN")
                    self.state_badge.configure(text="READY", bg=COLORS["sage_deep"], fg=COLORS["sand"])
                    self.progress.configure(value=0)
                    self.telemetry_var.set("Scan error")
                    messagebox.showerror("Scan Error", payload)
                elif kind == "ports_done":
                    self.port_probing = False
                    self.insp_ports_btn.configure(state="normal", text="Check Ports")
                    self.port_reports[payload["ip"]] = payload
                    if self.selected_ip == payload["ip"]:
                        self._open_inspector(payload["ip"])
                elif kind == "ports_error":
                    self.port_probing = False
                    self.insp_ports_btn.configure(state="normal", text="Check Ports")
                    messagebox.showerror("Port Check Error", payload)
        except queue.Empty:
            pass
        if self.filter_var.get() == "wire" and self.wire_counter.running:
            self._refresh_wire_status()
        self.root.after(150, self._poll_queue)

    def _all_display_devices(self):
        missing = self.baseline_report.get("missing_devices", []) if self.baseline_report else []
        return list(self.devices) + list(missing)

    def _apply_baseline(self):
        if not self.baseline_path.exists():
            self.baseline_report = None
            for d in self.devices:
                d.pop("baseline_status", None)
                d.pop("expected_mac", None)
            return
        try:
            baseline = wifi_scanner.load_baseline(self.baseline_path)
            report = wifi_scanner.compare_baseline(self.devices, baseline)
            self.devices = report["devices"]
            self.baseline_report = report
        except ValueError as exc:
            self.baseline_report = None
            messagebox.showwarning("Baseline Error", str(exc))

    def _update_telemetry(self):
        active = sum(1 for d in self.devices if d["status"] == "active")
        cached = len(self.devices) - active
        integrity = wifi_scanner.analyze_arp_integrity(self.devices)
        arp_tag = "ARP: CLEAN" if integrity["status"] == "clean" else "ARP: SPOOF WARNING"
        elapsed_str = f"{self.last_elapsed:.2f}s" if self.last_elapsed is not None else "—"
        base_tag = "NO BASELINE"
        if self.baseline_report:
            c = self.baseline_report["counts"]
            if self.baseline_report["status"] == "clean":
                base_tag = "BASELINE: CLEAN"
            else:
                base_tag = f"BASELINE: {c['NEW']} NEW · {c['MAC_CHANGED']} CHG · {c['MISSING']} MISS"
        self.telemetry_var.set(
            f"{len(self.devices)} HOSTS  ·  {active} ACTIVE  ·  {cached} CACHED  ·  {elapsed_str}  ·  {arp_tag}  ·  {base_tag}"
        )

    def trust_current_lan(self):
        if not self.devices:
            return
        try:
            wifi_scanner.save_baseline(self.baseline_path, self.devices, network=self.current_target)
        except OSError as exc:
            messagebox.showerror("Baseline Error", f"Could not save baseline: {exc}")
            return
        self._apply_baseline()
        self.clear_baseline_btn.configure(state="normal")
        self._update_telemetry()
        self._refresh_table()
        self._draw_radar()
        if self.selected_ip:
            self._open_inspector(self.selected_ip)

    def clear_baseline(self):
        if self.baseline_path.exists():
            try:
                self.baseline_path.unlink()
            except OSError as exc:
                messagebox.showerror("Baseline Error", f"Could not remove baseline: {exc}")
                return
        self._apply_baseline()
        self.clear_baseline_btn.configure(state="disabled")
        self._update_telemetry()
        self._refresh_table()
        self._draw_radar()
        if self.selected_ip:
            self._open_inspector(self.selected_ip)

    def _on_mode_change(self):
        if self.filter_var.get() == "wire":
            self.tree.grid_forget()
            self.vsb.grid_forget()
            self.wire_card.grid(row=0, column=0, sticky="nsew")
            self._close_inspector()
            self.wire_ifaces = wire_tap.list_capture_interfaces()
            labels = [i["label"] for i in self.wire_ifaces]
            self.wire_iface_combo["values"] = labels
            if labels and not self.wire_iface_var.get():
                self.wire_iface_var.set(labels[0])
            self._refresh_wire_status()
        else:
            self.wire_card.grid_forget()
            self.tree.grid(row=0, column=0, sticky="nsew")
            self.vsb.grid(row=0, column=1, sticky="ns")
            self._refresh_table()

    def _wire_start(self):
        label = self.wire_iface_var.get()
        match = next((i for i in self.wire_ifaces if i["label"] == label), None)
        if not match:
            messagebox.showerror("Wire Tap", "Select a network interface first.")
            return
        try:
            self.wire_counter.start(match["id"])
            self._refresh_wire_status()
        except Exception as exc:
            messagebox.showerror("Wire Tap", str(exc))

    def _wire_stop(self):
        self.wire_counter.stop()
        self._refresh_wire_status()

    def _wire_clear(self):
        self.wire_counter.clear()
        self.wire_selected_stream = None
        self.wire_stream_btn.configure(state="disabled")
        self._set_wire_detail("")
        self._refresh_wire_status()

    def _wire_import_pcap(self):
        path = filedialog.askopenfilename(
            filetypes=[("Packet Capture", "*.pcap *.cap"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            raw = Path(path).read_bytes()
            self.wire_counter.load_pcap_bytes(raw, source_name=Path(path).name)
            self._refresh_wire_status()
        except (OSError, ValueError) as exc:
            messagebox.showerror("Open .pcap", str(exc))

    def _wire_export_pcap(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".pcap",
            filetypes=[("PCAP", "*.pcap")],
            initialfile="capture.pcap",
        )
        if not path:
            return
        try:
            Path(path).write_bytes(self.wire_counter.export_pcap_bytes())
        except OSError as exc:
            messagebox.showerror("Export .pcap", str(exc))

    def _set_wire_detail(self, text):
        self.wire_detail_text.configure(state="normal")
        self.wire_detail_text.delete("1.0", "end")
        if text:
            self.wire_detail_text.insert("1.0", text)
        self.wire_detail_text.configure(state="disabled")

    def _on_wire_select(self, _event=None):
        sel = self.wire_tree.selection()
        if not sel:
            return
        pkt = self.wire_packets_map.get(sel[0])
        if not pkt:
            return
        self.wire_selected_stream = pkt.get("stream_key")
        self.wire_stream_btn.configure(state="normal" if self.wire_selected_stream else "disabled")
        header = f"#{pkt['seq']} {pkt['protocol']}  {pkt.get('src_ip') or pkt.get('src_mac')} -> {pkt.get('dst_ip') or pkt.get('dst_mac')} ({pkt['length']} B)"
        if pkt.get("alert"):
            header += f"\n[ALERT] {pkt.get('alert_reason')}"
        body = pkt.get("payload_text") or "(No printable payload bytes)"
        self._set_wire_detail(header + "\n\n" + body)

    def _wire_follow_stream(self):
        if not self.wire_selected_stream:
            return
        stream = self.wire_counter.get_stream(self.wire_selected_stream)
        if not stream:
            return
        lines = [f"TCP Stream: {stream['stream_key']} ({stream['packet_count']} segments, {stream['total_bytes']} B)"]
        if stream["has_alert"]:
            lines.append("[ALERT] " + " | ".join(stream["alerts"]))
        lines.append("")
        for seg in stream["segments"]:
            arrow = "->" if seg["direction"] == "client" else "<-"
            lines.append(f"{arrow} {seg['src']} -> {seg['dst']} ({seg['time']})")
            lines.append(seg["text"])
            lines.append("")
        self._set_wire_detail("\n".join(lines))

    def _refresh_wire_status(self):
        snap = self.wire_counter.snapshot()
        state_str = "CAPTURING" if snap["running"] else ("PCAP" if snap.get("source") and snap["source"] != "live" else "STOPPED")
        last_str = f"  |  LAST: {snap['last_packet_len']} B" if snap["last_packet_len"] else ""
        alert_str = f"  |  ALERTS: {snap.get('alert_count', 0)}"
        self.wire_status_var.set(
            f"STATUS: {state_str}  |  {snap['packet_count']} PACKETS  |  {snap['byte_count']} B{last_str}{alert_str}"
        )
        self.wire_start_btn.configure(state="disabled" if snap["running"] else "normal")
        self.wire_stop_btn.configure(state="normal" if snap["running"] else "disabled")
        for iid in self.wire_tree.get_children():
            self.wire_tree.delete(iid)
        self.wire_packets_map.clear()
        pkt_data = self.wire_counter.get_packets(limit=200)
        for p in pkt_data["packets"]:
            iid = str(p["seq"])
            self.wire_packets_map[iid] = p
            info = (p.get("info") or "") + (" [ALERT]" if p.get("alert") else "")
            self.wire_tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    p["seq"],
                    p.get("time", ""),
                    p.get("protocol", ""),
                    p.get("src_ip") or p.get("src_mac") or "—",
                    p.get("dst_ip") or p.get("dst_mac") or "—",
                    p.get("length", 0),
                    info,
                ),
                tags=("alert",) if p.get("alert") else (),
            )

    def _refresh_table(self):
        if self.filter_var.get() == "wire":
            return
        for iid in self.tree.get_children():
            self.tree.delete(iid)

        missing = self.baseline_report.get("missing_devices", []) if self.baseline_report else []
        rows = filter_devices(
            self.devices,
            self.filter_var.get(),
            self.search_var.get(),
            missing_devices=missing,
        )
        sort_key_map = {"trust": "baseline_status"}
        actual_key = sort_key_map.get(self.sort_col, self.sort_col)
        rows.sort(
            key=lambda d: ip_sort_key(d["ip"]) if actual_key == "ip" else str(d.get(actual_key, "")),
            reverse=not self.sort_asc,
        )

        for d in rows:
            role = resolve_role(d["ip"], self.gateway_ip, self.local_ip)
            status_label = "OFFLINE" if d["status"] == "missing" else ("ACTIVE" if d["status"] == "active" else "CACHED")
            trust = d.get("baseline_status", "—")
            vendor = d.get("vendor", wifi_scanner.lookup_mac_vendor(d["mac"]))
            if trust in ("NEW", "MAC_CHANGED"):
                row_tag = "trust_alert"
            elif trust == "MISSING":
                row_tag = "trust_missing"
            elif trust == "TRUSTED":
                row_tag = "trust_trusted"
            else:
                row_tag = d["status"]
            self.tree.insert(
                "",
                "end",
                iid=d["ip"],
                values=(role, d["ip"], d["mac"], status_label, trust, vendor, d["hostname"]),
                tags=(row_tag,),
            )

    def _sort_by(self, col):
        if self.sort_col == col:
            self.sort_asc = not self.sort_asc
        else:
            self.sort_col = col
            self.sort_asc = True
        self._refresh_table()

    def _draw_radar(self):
        c = self.radar_canvas
        c.delete("all")
        self.node_ip_map.clear()
        w, h = 350, 250
        cx, cy = w / 2, h / 2
        gold = "#DFC28D"

        # Deterministic starfield dust
        seed = 1337
        for _ in range(44):
            seed = (seed * 16807) % 2147483647
            sx = ((seed - 1) / 2147483646.0) * w
            seed = (seed * 16807) % 2147483647
            sy = ((seed - 1) / 2147483646.0) * h
            c.create_oval(sx, sy, sx + 1.2, sy + 1.2, fill="#8F94A8", outline="")

        # Meridian axis & ticks
        c.create_line(cx, 8, cx, h - 8, fill=gold, width=0.8)
        c.create_line(18, cy, w - 18, cy, fill="#384366", width=0.6)
        for ty in range(20, h - 20, 14):
            c.create_line(cx - 3, ty, cx + 3, ty, fill="#6F654E", width=0.6)

        # Concentric astrolabe rings
        for r, col, dash in ((28, gold, ()), (48, "#6F654E", (2, 3)), (72, "#9B8A68", ()), (98, "#7D6F55", ()), (118, "#4E556B", (3, 4))):
            c.create_oval(cx - r, cy - r, cx + r, cy + r, outline=col, width=0.8, dash=dash)

        shells = [
            (132, 48, -26, gold, ()),
            (126, 62, 38, "#B8B2A5", ()),
            (114, 42, 88, "#7D6F55", (2, 4)),
        ]

        def ellipse_pt(rx, ry, rot_deg, theta):
            rad = math.radians(rot_deg)
            ex = rx * math.cos(theta)
            ey = ry * math.sin(theta)
            return (
                cx + ex * math.cos(rad) - ey * math.sin(rad),
                cy + ex * math.sin(rad) + ey * math.cos(rad),
            )

        for rx, ry, rot, color, dash in shells:
            pts = []
            for step in range(56):
                px, py = ellipse_pt(rx, ry, rot, (step / 56.0) * math.tau)
                pts.extend((px, py))
            c.create_polygon(pts, outline=color, fill="", width=0.9, dash=dash, smooth=True)

        peers = [d for d in self.devices[:24] if d.get("ip") != self.gateway_ip]
        buckets = [[], [], []]
        for idx, dev in enumerate(peers):
            is_alert = dev.get("baseline_status") in ("NEW", "MAC_CHANGED")
            if is_alert:
                buckets[0].append(dev)
            elif dev.get("status") != "active":
                buckets[2].append(dev)
            else:
                buckets[idx % 2].append(dev)

        for s_idx, group in enumerate(buckets):
            rx, ry, rot, _, _ = shells[s_idx]
            count = len(group)
            for i, dev in enumerate(group):
                theta = (i / max(1, count)) * math.tau + s_idx * 0.9 - 0.55
                x, y = ellipse_pt(rx, ry, rot, theta)
                ip = dev["ip"]
                is_sel = ip == self.selected_ip
                is_active = dev.get("status") == "active"
                is_alert = dev.get("baseline_status") in ("NEW", "MAC_CHANGED")
                role = resolve_role(ip, self.gateway_ip, self.local_ip)
                short_ip = "." + ip.split(".")[-1]
                accent = COLORS["crimson"] if (is_sel or is_alert) else (gold if is_active else "#8FA0BF")
                rr = 13 if is_sel else (11 if (is_alert or role == "YOU") else 9)
                if is_sel or is_alert:
                    c.create_line(cx, cy, x, y, fill=COLORS["crimson"], width=1.1, dash=(3, 3))
                c.create_oval(x - rr, y - rr, x + rr, y + rr, outline=accent, width=1.0, dash=() if (is_active or is_sel or is_alert) else (2, 2))
                c.create_oval(x - rr + 3, y - rr + 3, x + rr - 3, y + rr - 3, outline=accent, width=0.6)
                node = c.create_oval(x - 3.5, y - 3.5, x + 3.5, y + 3.5, fill=COLORS["sand"] if (is_active or is_sel or is_alert) else "#8FA0BF", outline="")
                lbl = f"{short_ip} · YOU" if role == "YOU" else (f"{short_ip} !" if is_alert else short_ip)
                anchor = "w" if x >= cx else "e"
                lx = x + (rr + 5 if x >= cx else -(rr + 5))
                c.create_text(
                    lx, y, text=lbl, anchor=anchor,
                    fill="#FFF4D9" if (is_sel or is_alert or role == "YOU") else gold,
                    font=("Cascadia Code", 7, "bold" if (role == "YOU" or is_alert) else "normal"),
                )
                self.node_ip_map[node] = ip
                c.tag_bind(node, "<Button-1>", lambda e, target_ip=ip: self._select_ip(target_ip))

        # Central radiant Gateway nucleus
        c.create_oval(cx - 22, cy - 22, cx + 22, cy + 22, outline=gold, width=0.9)
        c.create_oval(cx - 15, cy - 15, cx + 15, cy + 15, outline=gold, width=0.7, dash=(2, 2))
        gw_node = c.create_oval(cx - 7, cy - 7, cx + 7, cy + 7, fill="#FFF4D9", outline=gold, width=1.2)
        gw_sub = f"GW · .{self.gateway_ip.split('.')[-1]}" if self.gateway_ip else "GW"
        gw_txt = c.create_text(cx, cy + 30, text=gw_sub, fill=COLORS["sand"], font=("Cascadia Code", 7, "bold"))
        if self.gateway_ip:
            for item in (gw_node, gw_txt):
                c.tag_bind(item, "<Button-1>", lambda e: self._select_ip(self.gateway_ip))
        if not peers:
            c.create_text(cx, h - 10, text="SCAN TO ILLUMINATE ORBITS", fill=gold, font=("Cascadia Code", 7))

    def _select_ip(self, ip):
        if not any(d["ip"] == ip for d in self._all_display_devices()):
            return
        self.selected_ip = ip
        if self.tree.exists(ip):
            self.tree.selection_set(ip)
            self.tree.see(ip)
        self._open_inspector(ip)
        self._draw_radar()

    def _on_tree_select(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        ip = sel[0]
        self.selected_ip = ip
        self._open_inspector(ip)
        self._draw_radar()

    def _on_right_click(self, event):
        row_id = self.tree.identify_row(event.y)
        if row_id:
            self.tree.selection_set(row_id)
            self.selected_ip = row_id
            self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _inspect_selected(self):
        if self.selected_ip:
            self._open_inspector(self.selected_ip)

    def _run_check_ports(self):
        if not self.selected_ip or self.port_probing:
            return
        ip = self.selected_ip
        self.port_probing = True
        self.insp_ports_btn.configure(state="disabled", text="Checking...")

        def worker():
            try:
                report = wifi_scanner.inspect_host_ports(ip)
                self.msg_queue.put(("ports_done", report))
            except Exception as exc:
                self.msg_queue.put(("ports_error", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _open_inspector(self, ip):
        dev = next((d for d in self._all_display_devices() if d["ip"] == ip), None)
        if not dev:
            return
        role = resolve_role(ip, self.gateway_ip, self.local_ip) or "LAN Host"
        trust = dev.get("baseline_status")
        title_suffix = f"{role} · {trust}" if trust else role
        self.insp_title_lbl.configure(text=f"Host Inspector — {ip}  ({title_suffix})")
        body_text = json.dumps(dev, indent=2)
        if ip in self.port_reports:
            body_text += "\n\n" + wifi_scanner.format_port_report(self.port_reports[ip])
        self.insp_text.configure(state="normal")
        self.insp_text.delete("1.0", "end")
        self.insp_text.insert("1.0", body_text)
        self.insp_text.configure(state="disabled")
        if not self.inspector_open:
            self.inspector_frame.grid(row=1, column=0, sticky="nsew")
            self.inspector_open = True

    def _close_inspector(self):
        self.selected_ip = None
        if self.inspector_open:
            self.inspector_frame.grid_forget()
            self.inspector_open = False
        self.insp_title_lbl.configure(text="Host Inspector")
        self.insp_text.configure(state="normal")
        self.insp_text.delete("1.0", "end")
        self.insp_text.configure(state="disabled")
        self._draw_radar()

    def _copy_selected(self, mode):
        if not self.selected_ip:
            return
        dev = next((d for d in self._all_display_devices() if d["ip"] == self.selected_ip), None)
        if not dev:
            return
        text = dev["ip"] if mode == "ip" else (dev["mac"] if mode == "mac" else json.dumps(dev, indent=2))
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

    def _export(self, fmt):
        all_devices = self._all_display_devices()
        if not all_devices:
            return
        ext = ".json" if fmt == "json" else ".csv"
        path = filedialog.asksaveasfilename(
            defaultextension=ext,
            filetypes=[(fmt.upper(), f"*{ext}")],
            initialfile=f"network_scan{ext}",
        )
        if not path:
            return
        content = json.dumps(all_devices, indent=2) if fmt == "json" else wifi_scanner.format_csv(all_devices)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content + "\n")


def run_desktop_ui():
    """Launch the Tkinter desktop GUI."""
    root = tk.Tk()
    NetworkScannerApp(root)
    root.mainloop()
    return 0


def main(argv=None):
    return run_desktop_ui()


if __name__ == "__main__":
    sys.exit(main())
