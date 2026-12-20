<p align="center">
  <img src="assets/banner.png" alt="Wi-Fi Workbench — Zero-Dependency LAN Discovery + Zenmap & Wireshark Internals" width="100%" />
</p>

---

<p align="center">
  <img src="https://img.shields.io/badge/PYTHON-3.8%2B-000000?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.8+" />
  <img src="https://img.shields.io/badge/DEPENDENCIES-ZERO-000000?style=for-the-badge" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/RELEASE-V0.3.0--WORKBENCH-000000?style=for-the-badge&logo=wireshark&logoColor=white" alt="v0.3.0-workbench" />
  <img src="https://img.shields.io/badge/TESTS-48%20PASSING-000000?style=for-the-badge" alt="48 Tests Passing" />
  <img src="https://img.shields.io/badge/LICENSE-MIT-000000?style=for-the-badge" alt="MIT License" />
  <a href="https://github.com/Dhairya012-P/Wifi-Workbench/actions/workflows/ci.yml">
    <img src="https://img.shields.io/badge/CI-GITHUB%20ACTIONS-000000?style=for-the-badge&logo=githubactions&logoColor=white" alt="CI" />
  </a>
</p>

<p align="center">
  <a href="#the-vibe--why-this-exists">Overview</a> ·
  <a href="#visual-showcase">Showcase</a> ·
  <a href="#under-the-hood-architecture">Architecture</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#build-tracker">Tracker</a> ·
  <a href="#cli--api-reference">CLI &amp; API</a> ·
  <a href="docs/Universal_Network_Scanner_Technical_Note.pdf">Technical Note (PDF)</a>
</p>

---

> **No `scapy`. No `flask`. No `npm`. No `tshark`.**  
> *Most network tools glue 40 libraries together and call it magic. This repo strips the stack down to **raw Python stdlib + OS sockets + `struct` + `ctypes` → Npcap** — fusing LAN baseline defense, **Zenmap Steps 1–3** (ports, banners, exposure rating), and **Wireshark Steps 1–4** (live capture, header decoding, TCP stream stitching + cleartext alerts, `.pcap` I/O) inside one sleek celestial workbench UI.*

<p align="center">
  <sub>Core Stable Track: <a href="https://github.com/Dhairya012-P/Universal_Network_Scanner">Universal_Network_Scanner</a> · Security Policy: <a href="SECURITY.md">SECURITY.md</a> · Contributing: <a href="CONTRIBUTING.md">CONTRIBUTING.md</a></sub>
</p>

---

<h2 align="center" id="the-vibe--why-this-exists">
  <em><strong>The Vibe &amp; Why This Exists</strong></em>
</h2>

Normally, auditing a local Wi-Fi network means alt-tabbing between **three separate apps**:
1. A LAN sweeper to ask *"who's on my Wi-Fi, and did a stranger join?"*
2. **Zenmap** to ask *"which doors (ports) are open, what's behind them, and are they risky?"*
3. **Wireshark** to ask *"what packets and cleartext credentials are flying across my Wi-Fi card?"*

**`Wifi-Workbench`** merges the high-signal essentials of all three into **one zero-dependency cockpit** with a distinct **Midnight Navy (`#212842`) · Warm Ivory (`#F0E7D5`) · Antique Gold (`#DFC28D`) · Crimson (`#B83A2D`)** Celestial Astrolabe UI — completely separate from the sage/sand layout of `Universal_Network_Scanner`.

---

<h2 align="center" id="visual-showcase">
  <em><strong>Visual Showcase</strong></em>
</h2>

<p align="center">
  <em>OPSEC first: all screenshots below use synthetic RFC 5737 lab demo data (<code>192.0.2.0/24</code>) and dummy credentials — never real LAN hosts.</em>
</p>

### 1. Celestial Astrolabe Dashboard (`python wifi_scanner.py --web`)
*Glass command bar, procedural SVG orbital astrolabe with glowing `GW` core, crimson baseline alert tether, floating slim pill table, `ARP: CLEAN` integrity check, and live `TRUSTED` / `NEW` / `MISSING` drift tracking.*

<p align="center">
  <img src="assets/web-dashboard.png" alt="Wi-Fi Workbench Celestial Web Dashboard" width="96%" />
</p>

### 2. Host Inspector — Zenmap Steps 1–3 (`Check Ports`)
*Hidden until click. Shows Layer-2 telemetry, JSON payload, TCP port states (`OPEN` / `CLOSED` / `FILTERED` + RTT latency), live service banners (`FTP`, `SSH`, `Telnet`, `HTTP`), and automatic exposure rating (`FLAGGED` / `REVIEW` / `CLEAN`).*

<p align="center">
  <img src="assets/web-inspector.png" alt="Host Inspector with Banners and Exposure Rating" width="96%" />
</p>

### 3. Wire Tap — Wireshark Steps 1–4 (`WIRE TAP`)
*Pure-Python `ctypes` → Npcap/libpcap capture + pure-`struct` decoder (`ARP`, `DNS`, `ICMP`, `HTTP`, `FTP`, `TCP`, `UDP`, `IPv6`), cleartext credential alerts (masked reasons), stitched bidirectional `Follow TCP Stream`, and Wireshark-compatible `.pcap` open/export.*

<p align="center">
  <img src="assets/wire-tap.png" alt="Wire Tap Decoded Packets, Alerts and TCP Stream" width="96%" />
</p>

### 4. Terminal CLI (`python wifi_scanner.py --ports <IP>`)
*Scriptable terminal mode with clean tables, `--ports`, `--baseline`, `--json`, and `--csv` exports.*

<p align="center">
  <img src="assets/cli-terminal.png" alt="CLI Output" width="90%" />
</p>

---

<h2 align="center" id="under-the-hood-architecture">
  <em><strong>Under the Hood (Architecture)</strong></em>
</h2>

```text
+-------------------------------------------------------------------------+
|                    UNIFIED INTERFACES (Same Backend)                    |
|   CLI (argparse)   |   Web UI (ThreadingHTTPServer)   |   Tkinter GUI   |
+-------------------------------------------------------------------------+
           |                            |                         |
           v                            v                         v
+-------------------------------------------------------------------------+
|  CORE DISCOVERY & LAYER-2 ENGINE (wifi_scanner.py — Pure Stdlib)        |
|  1. OS Subnet Mask (ipconfig / ip addr / ifconfig) + Gateway + Local IP |
|  2. Concurrent Probe (ICMP Ping + TCP 80/443/445/22 Fallback)           |
|  3. OS ARP Table (/proc/net/arp or arp -a) + Reverse DNS                |
|  4. Layer-2 Checks: Duplicate-MAC ARP Check, 0x02 Randomized MAC, OUI   |
|  5. Trusted Baseline Diff (baseline.json -> TRUSTED/NEW/MAC_CHANGED/MISS)|
+-------------------------------------------------------------------------+
           |                                             |
           v                                             v
+----------------------------------+   +----------------------------------+
| ZENMAP STEPS 1–3 (Shipped)       |   | WIRESHARK STEPS 1–4 (Shipped)    |
| 1. TCP Connect (socket.connect_ex|   | 1. ctypes -> Npcap / libpcap NIC |
|    on 8 ports + RTT latency ms)  |   |    enumeration & live capture    |
| 2. Service Banners (-sV light):  |   | 2. Pure-struct L2–L4 + DNS/ARP/  |
|    FTP/SSH/Telnet recv + HTTP    |   |    ICMP/IPv6 header decoder      |
|    HEAD / HTTP/1.0 + Server hdr  |   | 3. Payload preview, Follow TCP   |
| 3. Exposure Rating:              |   |    Stream & cleartext pwd alerts |
|    CLEAN / REVIEW / FLAGGED      |   | 4. Standard .pcap open & export  |
+----------------------------------+   +----------------------------------+
```

---

<h2 align="center" id="quick-start">
  <em><strong>Quick Start</strong></em>
</h2>

```bash
# 1. Verify Python 3.8+ (zero pip install needed)
python --version

# 2. Clone the workbench
git clone https://github.com/Dhairya012-P/Wifi-Workbench.git
cd Wifi-Workbench

# 3. Launch any mode
python wifi_scanner.py --web               # Web Dashboard (http://127.0.0.1:8765/)
python wifi_scanner.py --gui               # Native Tkinter Desktop GUI
python wifi_scanner.py                     # Auto-detect subnet & sweep in CLI
python wifi_scanner.py --ports 192.168.1.1 # Ports + Banners + Exposure Rating
```

*(Note: Live `WIRE TAP` packet capture uses Npcap on Windows — included if Wireshark/Npcap is installed — or `libpcap` on Linux/macOS/Raspberry Pi. Opening saved `.pcap` files works everywhere without Npcap.)*

---

<h2 align="center" id="build-tracker">
  <em><strong>Build Tracker</strong></em>
</h2>

| Track | Step | What It Unlocks | Status |
|---|---|---|---|
| **Base** | `draft3` Heritage | Subnet detection, ICMP+TCP sweep, ARP spoof check, OUI & randomized MACs, `baseline.json` diff | **Shipped** |
| **Zenmap** | **Step 1** | Single-host `socket.connect_ex()` (`OPEN` / `CLOSED` / `FILTERED`) + RTT latency (`--ports`, Web & GUI) | **Shipped** |
| **Zenmap** | **Step 2** | Lightweight service banner grabbing (`FTP`, `SSH`, `Telnet` passive recv; `HTTP` `HEAD` + `Server`) | **Shipped** |
| **Zenmap** | **Step 3** | Automatic exposure rating (`CLEAN` / `REVIEW` / `FLAGGED`) across CLI table/JSON/CSV, Web & GUI | **Shipped** |
| **Wireshark** | **Step 1** | Pure-Python `ctypes` → Npcap/libpcap adapter picker + live frame & byte counter (`WIRE TAP`) | **Shipped** |
| **Wireshark** | **Step 2** | Pure-`struct` header decoder (`Ethernet/802.1Q → IPv4/IPv6 → TCP/UDP/DNS/ICMP/ARP`) + filters | **Shipped** |
| **Wireshark** | **Step 3** | Payload text preview, bidirectional `Follow TCP Stream`, and masked cleartext credential alerts | **Shipped** |
| **Wireshark** | **Step 4** | Wireshark-compatible `.pcap` open (LE/BE + nsec magic) and export (`capture.pcap`) | **Shipped** |
| **Next** | `v0.3` / `v1.0` | Standalone HTML/Markdown audit report export + mDNS/SSDP device naming | Planned |

---

<h2 align="center" id="cli--api-reference">
  <em><strong>CLI &amp; API Reference</strong></em>
</h2>

<details>
<summary><strong>Click to expand all CLI flags &amp; local Web API endpoints</strong></summary>

### CLI Flags
| Flag | Description | Example |
|---|---|---|
| `--web` | Launch the local Web Dashboard | `python wifi_scanner.py --web` |
| `--gui` | Launch the Tkinter Desktop GUI | `python wifi_scanner.py --gui` |
| `--ports IP` | Run Zenmap Steps 1–3 (8-port check, banners & risk rating) on `IP` | `python wifi_scanner.py --ports 192.168.1.1` |
| `--save-baseline [FILE]` | Snapshot trusted devices to JSON | `python wifi_scanner.py --save-baseline` |
| `--baseline [FILE]` | Diff scan against saved baseline | `python wifi_scanner.py --baseline baseline.json` |
| `--json` / `--csv` | Machine-readable output (`-o FILE` to save) | `python wifi_scanner.py --ports 192.168.1.1 --csv` |
| `-w N` / `-t SEC` | Parallel worker count (`64`) / timeout (`0.5s`) | `python wifi_scanner.py -w 64 -t 0.5` |
| `--ping-only` / `--force` | Skip TCP fallback / override `4096` host limit | `python wifi_scanner.py --ping-only` |

### Web Dashboard Endpoints (`web_ui.py`)
- `GET /api/defaults` · `GET /api/health`
- `POST /api/scan` (async job) · `POST /api/scan?sync=1` · `GET /api/scan/<job_id>`
- `GET /api/baseline` · `POST /api/baseline` · `DELETE /api/baseline`
- `POST /api/ports` *(Zenmap Steps 1–3)*
- `GET /api/wire/interfaces` · `GET /api/wire/status` · `POST /api/wire/start` · `POST /api/wire/stop` · `POST /api/wire/clear` *(Wireshark Step 1)*
- `GET /api/wire/packets?limit=250&protocol=&q=&alerts=0` · `GET /api/wire/streams` · `GET /api/wire/stream?key=...` *(Wireshark Steps 2–3)*
- `POST /api/wire/pcap/import` · `GET /api/wire/pcap/export` *(Wireshark Step 4)*
- `GET /api/logs?limit=100&level=&q=` · `POST /api/logs/clear` *(Rotating Audit Logs)*

</details>

---

<h2 align="center">
  <em><strong>Honest Scope &amp; Real-World Limits</strong></em>
</h2>

- **Switched Wi-Fi Visibility:** Unprivileged adapters see broadcast/multicast (`ARP`, `mDNS`) and traffic involving *your* machine — not private peer-to-peer traffic between two other hosts without port mirroring (SPAN) or monitor mode.
- **AP / Client Isolation:** Campus/public Wi-Fi routers often drop peer-to-peer probes at Layer 2.
- **TCP Connect (`-sT`) Footprint:** `socket.connect_ex()` needs zero admin rights but completes full 3-way handshakes on open ports (unlike half-open `-sS` SYN scans).
- **Guardrails & Hardening:** Hard `4096`-host cap unless `--force` is passed; `2000`-packet ring buffer & `12 MB` `.pcap` import cap; Origin/Host CSRF guard on `POST`/`DELETE`, strict `Content-Security-Policy` & security headers, `.pcap` filename traversal sanitization, DNS timeout lock, rotating JSONL audit logs (`logs/workbench.jsonl`, gitignored, never records raw passwords); zero brute-forcing or exploit payloads; strictly for owned/authorized networks and learning.

---

<h2 align="center">
  <em><strong>Stack &amp; Project Layout</strong></em>
</h2>

<p align="center">
  <img src="https://img.shields.io/badge/PYTHON%20STDLIB-000000?style=for-the-badge&logo=python&logoColor=white" alt="Python Stdlib" />
  <img src="https://img.shields.io/badge/HTML5-000000?style=for-the-badge&logo=html5&logoColor=white" alt="HTML5" />
  <img src="https://img.shields.io/badge/CSS3-000000?style=for-the-badge&logo=css3&logoColor=white" alt="CSS3" />
  <img src="https://img.shields.io/badge/JAVASCRIPT-000000?style=for-the-badge&logo=javascript&logoColor=white" alt="JavaScript" />
  <img src="https://img.shields.io/badge/NPCAP%20%2F%20LIBPCAP-000000?style=for-the-badge&logo=wireshark&logoColor=white" alt="Npcap" />
  <img src="https://img.shields.io/badge/GITHUB%20ACTIONS-000000?style=for-the-badge&logo=githubactions&logoColor=white" alt="GitHub Actions" />
</p>

```text
Wifi-Workbench/
├── .github/
│   ├── ISSUE_TEMPLATE/                    # Bug & baby-step feature templates
│   └── workflows/ci.yml                   # Cross-platform CI (Ubuntu / Windows / macOS)
├── wifi_scanner.py                        # Core LAN engine + Zenmap Steps 1–3 (--ports)
├── wire_tap.py                            # Wireshark Steps 1–4 (ctypes + decoder + streams + pcap)
├── audit_log.py                           # Rotating JSONL audit logger (logs/workbench.jsonl)
├── web_ui.py                              # Built-in HTTP server + CSRF/CSP + /api/*
├── desktop_ui.py                          # Native Tkinter GUI
├── static/index.html                      # Zero-CDN Celestial Web Dashboard frontend
├── docs/
│   ├── TECHNICAL_NOTE.md                  # Full CISO/industry architecture & limitations note
│   ├── Universal_Network_Scanner_Technical_Note.pdf
│   └── wire-tap-step1.png                 # Historical Step 1 capture preview
├── assets/                                # Banner & fresh RFC 5737 demo UI screenshots
├── tests/                                 # 48 automated unit tests (unittest)
├── WORKBENCH_DIARY.txt                    # Engineering log
├── CHANGELOG.md                           # Version & step history
├── CONTRIBUTING.md                        # Ground rules for incremental steps
├── SECURITY.md                            # Authorized-use & disclosure policy
└── LICENSE                                # MIT License
```

```bash
# Run all 48 automated unit tests
python -m unittest discover -s tests -v
```

---

<p align="center">
  <strong>Built in stealth at 1 AM by <a href="https://github.com/Dhairya012-P">Dhairya Poojara (KAI)</a></strong> · <em>B.Tech CSE (Cyber Security) @ Karnavati University</em><br/>
  <sub>Zero-dependency cyber tooling — <a href="https://github.com/Dhairya012-P/Universal_Network_Scanner">Universal_Network_Scanner</a> · <a href="https://github.com/Dhairya012-P/Breathwise-AI">Breathwise-AI</a> · <a href="https://github.com/Dhairya012-P/HackBaroda">HackBaroda</a></sub>
</p>
