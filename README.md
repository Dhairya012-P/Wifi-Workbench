<p align="center">
  <img src="assets/banner.png" alt="Wi-Fi Workbench — Zero-Dependency LAN Discovery + Zenmap & Wireshark Internals" width="100%" />
</p>

---

<p align="center">
  <img src="https://img.shields.io/badge/PYTHON-3.8%2B-000000?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.8+" />
  <img src="https://img.shields.io/badge/DEPENDENCIES-ZERO-000000?style=for-the-badge" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/ZENMAP%20%2B%20WIRESHARK-BABY%20STEPS-000000?style=for-the-badge&logo=wireshark&logoColor=white" alt="Zenmap + Wireshark Baby Steps" />
  <img src="https://img.shields.io/badge/TESTS-32%20PASSING-000000?style=for-the-badge" alt="32 Tests Passing" />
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
  <a href="#baby-step-build-tracker">Roadmap</a> ·
  <a href="#cli--api-reference">CLI &amp; API</a> ·
  <a href="docs/Universal_Network_Scanner_Technical_Note.pdf">Technical Note (PDF)</a>
</p>

---

> **No `scapy`. No `flask`. No `npm`. No `tshark`.**  
> *Most network tools glue 40 libraries together and call it magic. This repo strips the stack down to **raw Python stdlib + OS sockets + `ctypes` → Npcap** — fusing LAN baseline defense with step-by-step **Zenmap** & **Wireshark** internals inside one crisp split-instrument UI.*

<p align="center">
  <sub>Core Stable Track: <a href="https://github.com/Dhairya012-P/Universal_Network_Scanner">Universal_Network_Scanner</a> · Security Policy: <a href="SECURITY.md">SECURITY.md</a> · Contributing: <a href="CONTRIBUTING.md">CONTRIBUTING.md</a></sub>
</p>

---

<h2 align="center" id="the-vibe--why-this-exists">
  <em><strong>The Vibe &amp; Why This Exists</strong></em>
</h2>

Normally, checking a sketchy Wi-Fi network means alt-tabbing between **three separate apps**:
1. A LAN sweeper to ask *"who's even on my Wi-Fi?"*
2. **Zenmap** to ask *"which doors (ports) are open on this box?"*
3. **Wireshark** to ask *"what packets are actually flying across my Wi-Fi card?"*

**`Wifi-Workbench`** merges the high-signal essentials of all three into **one host-centric cockpit**—built **one small baby step at a time** so every single packet, socket return code, and UI pixel is understood from first principles.

---

<h2 align="center" id="visual-showcase">
  <em><strong>Visual Showcase</strong></em>
</h2>

<p align="center">
  <em>OPSEC first: all LAN inventory IPs, MACs, and hostnames in preview screenshots are blurred.</em>
</p>

### 1. Web Dashboard & Trusted Baseline (`python wifi_scanner.py --web`)
*Interactive SVG topology radar, `TRUST CURRENT LAN` baseline snapshot, `TRUSTED` / `NEW` / `MAC_CHANGED` / `MISSING` drift alerts, and `ARP: CLEAN` integrity monitor.*

<p align="center">
  <img src="assets/web-dashboard.png" alt="Wi-Fi Workbench Web Dashboard" width="96%" />
</p>

### 2. Host Inspector + Zenmap Step 1 (`Check Ports`)
*Click any device row or radar dot to inspect full Layer-2 telemetry, spoof mismatches, and run on-demand TCP port checks (`OPEN` / `CLOSED` / `FILTERED` + RTT latency).*

<p align="center">
  <img src="assets/web-inspector.png" alt="Host Inspector View" width="96%" />
</p>

### 3. Wireshark Step 1 — Live Npcap `WIRE TAP`
*Pure-Python `ctypes` binding to Npcap (`wpcap.dll` / `libpcap`) enumerating your physical Wi-Fi 6 / Ethernet NICs and counting live wire frames & bytes in real time.*

<p align="center">
  <img src="docs/wire-tap-step1.png" alt="Wireshark Step 1 Live Wire Tap" width="96%" />
</p>

### 4. Native Desktop App (`python wifi_scanner.py --gui`)
*Matching Tkinter instrument with zero external GUI frameworks, live `Check Ports`, `WIRE TAP` counter, and one-click JSON/CSV export.*

<p align="center">
  <img src="assets/desktop-gui.png" alt="Wi-Fi Workbench Desktop GUI" width="96%" />
</p>

### 5. Terminal CLI (`python wifi_scanner.py --ports <IP>`)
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
| ZENMAP STEP 1 (Shipped)          |   | WIRESHARK STEP 1 (Shipped)       |
| Single-Host TCP Connect (--ports)|   | Pure-Stdlib ctypes -> Npcap /    |
| socket.connect_ex on 8 ports:    |   | libpcap (wpcap.dll / libpcap.so) |
| 21, 22, 23, 80, 443, 445, 3389,  |   | - pcap_findalldevs()             |
| 8080 -> OPEN / CLOSED / FILTERED |   | - pcap_open_live()               |
| + RTT Latency (ms)               |   | - pcap_next_ex() frame/byte count|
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
python wifi_scanner.py --ports 192.168.1.1 # Zenmap Step 1: 8-port TCP Connect check
```

*(Note: Live `WIRE TAP` packet capture uses Npcap on Windows — included if Wireshark/Npcap is installed — or `libpcap` on Linux/macOS/Raspberry Pi.)*

---

<h2 align="center" id="baby-step-build-tracker">
  <em><strong>Baby-Step Build Tracker</strong></em>
</h2>

| Track | Step | What It Unlocks | Status |
|---|---|---|---|
| **Base** | `draft3` Heritage | Subnet detection, ICMP+TCP sweep, ARP spoof check, OUI & randomized MACs, `baseline.json` diff | **Shipped** |
| **Zenmap** | **Step 1** | Single-host `socket.connect_ex()` (`OPEN` / `CLOSED` / `FILTERED`) + RTT latency (`--ports`, Web & GUI) | **Shipped** |
| **Wireshark** | **Step 1** | Pure-Python `ctypes` → Npcap/libpcap adapter picker + live frame & byte counter (`WIRE TAP`) | **Shipped** |
| **Zenmap** | **Step 2 & 3** | Safe service banner grabs (`SSH`, `HTTP`) + exposure risk rating (`CLEAN` / `REVIEW` / `FLAGGED`) | Planned |
| **Wireshark** | **Step 2–4** | L2–L4 header decoding (`Src/Dst IP`, `TCP/UDP/DNS/ARP`), stream preview, `.pcap` read/write | Planned |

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
| `--ports IP` | Run Zenmap Step 1 (8-port TCP Connect check) on `IP` | `python wifi_scanner.py --ports 192.168.1.1` |
| `--save-baseline [FILE]` | Snapshot trusted devices to JSON | `python wifi_scanner.py --save-baseline` |
| `--baseline [FILE]` | Diff scan against saved baseline | `python wifi_scanner.py --baseline baseline.json` |
| `--json` / `--csv` | Machine-readable output (`-o FILE` to save) | `python wifi_scanner.py --ports 192.168.1.1 --json` |
| `-w N` / `-t SEC` | Parallel worker count (`64`) / timeout (`0.5s`) | `python wifi_scanner.py -w 64 -t 0.5` |
| `--ping-only` / `--force` | Skip TCP fallback / override `4096` host limit | `python wifi_scanner.py --ping-only` |

### Web Dashboard Endpoints (`web_ui.py`)
- `GET /api/defaults` · `GET /api/health`
- `POST /api/scan` (async job) · `POST /api/scan?sync=1` · `GET /api/scan/<job_id>`
- `GET /api/baseline` · `POST /api/baseline` · `DELETE /api/baseline`
- `POST /api/ports` *(Zenmap Step 1)*
- `GET /api/wire/interfaces` · `GET /api/wire/status` · `POST /api/wire/start` · `POST /api/wire/stop` *(Wireshark Step 1)*

</details>

---

<h2 align="center">
  <em><strong>Honest Scope &amp; Real-World Limits</strong></em>
</h2>

- **Switched Wi-Fi Visibility:** Unprivileged adapters see broadcast/multicast (`ARP`, `mDNS`) and traffic involving *your* machine — not private peer-to-peer traffic between two other hosts without port mirroring (SPAN) or monitor mode.
- **AP / Client Isolation:** Campus/public Wi-Fi routers often drop peer-to-peer probes at Layer 2.
- **TCP Connect (`-sT`) Footprint:** `socket.connect_ex()` needs zero admin rights but completes full 3-way handshakes on open ports (unlike half-open `-sS` SYN scans).
- **Guardrails:** Hard `4096`-host cap unless `--force` is passed; zero brute-forcing or exploit payloads; strictly for owned/authorized networks and learning.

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
├── wifi_scanner.py                        # Core LAN engine + Zenmap Step 1 (--ports)
├── wire_tap.py                            # Wireshark Step 1 (pure-stdlib ctypes -> Npcap/libpcap)
├── web_ui.py                              # Built-in HTTP server + /api/ports & /api/wire/*
├── desktop_ui.py                          # Native Tkinter GUI
├── static/index.html                      # Zero-CDN Web Dashboard frontend
├── docs/
│   ├── TECHNICAL_NOTE.md                  # Full CISO/industry architecture & limitations note
│   ├── Universal_Network_Scanner_Technical_Note.pdf
│   └── wire-tap-step1.png                 # Wireshark Step 1 live capture preview
├── assets/                                # Custom banner & blurred UI previews
├── tests/                                 # 32 automated unit tests (unittest)
├── WORKBENCH_DIARY.txt                    # Baby-step engineering log
├── CHANGELOG.md                           # Version & step history
├── CONTRIBUTING.md                        # Ground rules for incremental baby steps
├── SECURITY.md                            # Authorized-use & disclosure policy
└── LICENSE                                # MIT License
```

```bash
# Run all 32 automated unit tests
python -m unittest discover -s tests -v
```

---

<p align="center">
  <strong>Built in stealth at 1 AM by <a href="https://github.com/Dhairya012-P">Dhairya Poojara (KAI)</a></strong> · <em>B.Tech CSE (Cyber Security) @ Karnavati University</em><br/>
  <sub>Zero-dependency cyber tooling — <a href="https://github.com/Dhairya012-P/Universal_Network_Scanner">Universal_Network_Scanner</a> · <a href="https://github.com/Dhairya012-P/Breathwise-AI">Breathwise-AI</a> · <a href="https://github.com/Dhairya012-P/HackBaroda">HackBaroda</a></sub>
</p>
