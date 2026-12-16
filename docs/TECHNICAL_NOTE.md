# Technical Architecture & Engineering Note: Universal Network Scanner & Wi-Fi Workbench

**Prepared by:** Dhairya Poojara (`@Dhairya012-P`) — B.Tech CSE (Cyber Security), Karnavati University  
**Prepared for:** Wg Cdr (Dr) AK Agrawal (Retd), CISO, DigiTruce Pvt Ltd (`ak@digitruce.com`)  
**Date:** December 17, 2026  
**Repository:** `https://github.com/Dhairya012-P/Universal_Network_Scanner`  

---

## 1. Executive Summary & Motivation

In small-to-medium offices, home labs, and academic networks without dedicated Network Access Control (NAC) or SIEM tooling, routine LAN visibility typically forces an analyst to switch between three disconnected tools:
1. **LAN Discovery / ARP Sweeping** — identifying who is currently on the subnet and whether new or spoofed devices have appeared.
2. **Active Port Exposure Checks (Zenmap / Nmap)** — verifying which TCP services a host exposes.
3. **Passive Wire Telemetry (Wireshark)** — observing live network frames crossing an interface.

**Project Goal:** Build a lightweight, host-centric workbench that integrates the **essential 20%** of these workflows into one clean tool—starting from first principles with **zero external `pip` or `npm` dependencies**—while keeping full engineering transparency over every layer.

### Two-Track Engineering Discipline
To avoid destabilizing a working baseline while studying Nmap and Wireshark internals step-by-step:
- **Track 1 (`Universal_Network_Scanner`, `v0.3-draft3` — Stable Core):** Pure Python 3.8+ standard library LAN discovery, Layer-2 MAC intelligence, ARP spoof checks, and Trusted Baseline diffing across CLI, Web Dashboard, and Tkinter Desktop GUI.
- **Track 2 (`wifi workbench` — Incremental Integration):** A separate clone of `v0.3-draft3` where **Zenmap** and **Wireshark** capabilities are being integrated strictly one small, verifiable step at a time.

---

## 2. System Architecture & Data Flow

```text
+-------------------------------------------------------------------------+
|                    UNIFIED INTERFACES (Same Backend)                    |
|   CLI (argparse)   |   Web UI (ThreadingHTTPServer)   |   Tkinter GUI   |
+-------------------------------------------------------------------------+
           |                            |                         |
           v                            v                         v
+-------------------------------------------------------------------------+
|  TRACK 1: DISCOVERY & LAYER-2 ENGINE (wifi_scanner.py - Pure Stdlib)    |
|  1. Auto Subnet Mask (ipconfig / ip addr / ifconfig) + Gateway + Local  |
|  2. Concurrent Host Probe (ICMP Ping + TCP 80/443/445/22 Fallback)      |
|  3. OS ARP Table Inspection (/proc/net/arp or arp -a) + Reverse DNS     |
|  4. Layer-2 Checks: Duplicate-MAC ARP Check, 0x02 Randomized MAC, OUI   |
|  5. Trusted Baseline Diff (baseline.json -> TRUSTED/NEW/MAC_CHANGED/MISS)|
+-------------------------------------------------------------------------+
           |                                             |
           v                                             v
+----------------------------------+   +----------------------------------+
| ZENMAP STEP 1 (Built & Tested)   |   | WIRESHARK STEP 1 (Built & Tested)|
| Single-Host TCP Connect (--ports)|   | Pure-Stdlib ctypes -> Npcap /    |
| socket.connect_ex on 8 ports:    |   | libpcap (wpcap.dll / libpcap.so) |
| 21, 22, 23, 80, 443, 445, 3389,  |   | - pcap_findalldevs()             |
| 8080 -> OPEN / CLOSED / FILTERED |   | - pcap_open_live()               |
| + RTT Latency (ms)               |   | - pcap_next_ex() frame/byte count|
+----------------------------------+   +----------------------------------+
```

---

## 3. What Is Implemented & Verified Today

### A. Stable Core (`v0.3-draft3` — 28 Automated Tests + Cross-Platform CI)
1. **OS-Accurate Subnet & Local Host Discovery:**
   - Reads the real subnet prefix length from `ipconfig` (Windows), `ip -o -f inet addr` (Linux), or `ifconfig` (macOS) instead of assuming `/24`.
   - Resolves the scanning host's own interface MAC (`get_local_mac()`) so the scanner machine (`YOU`) appears alongside peers even though OS ARP caches omit the local IP.
2. **Quiet-Host Discovery (`ACTIVE` vs. `CACHED`):**
   - Sends concurrent ICMP pings (`ThreadPoolExecutor`, 64 workers default) plus quick TCP fallback probes (`80, 443, 445, 22`), then reads the OS ARP table.
   - Devices that drop ICMP/TCP probes but still respond at Layer-2 ARP are surfaced as `arp-cached`.
3. **Layer-2 Security & MAC Intelligence:**
   - `analyze_arp_integrity()`: flags multiple IPs claiming the same MAC (`ARP: SPOOF WARNING` vs. `ARP: CLEAN`).
   - `is_randomized_mac()`: checks IEEE 802 locally-administered bit `0x02` on the first octet to tag privacy-randomized Wi-Fi MACs (`RANDOMIZED`).
   - `lookup_mac_vendor()`: built-in offline OUI prefix table covering common routers, laptops, IoT chipsets, and hypervisors.
4. **Trusted Baseline & Drift Detection (`baseline.json`):**
   - Snapshots trusted devices (`--save-baseline` or **TRUST CURRENT LAN**) and labels subsequent scans as `TRUSTED`, `NEW` (stranger on Wi-Fi), `MAC_CHANGED` (records `expected_mac`), or `MISSING` (offline trusted device).

### B. Workbench Incremental Integrations (`wifi workbench` — 32/32 Tests Passing)
1. **Zenmap Step 1 — Basic TCP Connect Port Check (`Check Ports` / `--ports IP`):**
   - Uses `socket.connect_ex((ip, port))` with a `0.6s` timeout across 8 high-signal ports (`21, 22, 23, 80, 443, 445, 3389, 8080`), mirroring Nmap's `-sT` connect scan without requiring raw-socket privileges.
   - Classifies `err == 0` as **`OPEN`** (3-way handshake completed), `ECONNREFUSED` as **`CLOSED`** (TCP `RST` received), and timeouts as **`FILTERED`** (silently dropped), alongside measured RTT latency in `ms`.
2. **Wireshark Step 1 — Live Npcap/libpcap Interface Enumeration & Frame Counter (`wire_tap.py`):**
   - Uses pure-Python `ctypes` bindings to load `C:\Windows\System32\Npcap\wpcap.dll` on Windows (or `libpcap.so` on Linux/macOS) with zero external Python packages.
   - Calls `pcap_findalldevs()` to list adapters, `pcap_open_live()` to attach to the chosen interface, and `pcap_next_ex()` in a background thread to record live **packet count**, **total bytes**, and **last frame size/timestamp** (`pcap_close()` on stop).

---

## 4. Observed LAN & Lab Case Study (Real Output)

During live testing on a local `192.168.1.0/24` Wi-Fi network:
- **Discovery & ARP Integrity:** Detected 3 active hosts in `6.59s` with `ARP: CLEAN`.
- **Port Exposure Audit (`--ports 192.168.1.1` on local router):** Identified `21/FTP` (`9.6 ms`), `23/Telnet` (`8.3 ms`), `80/HTTP` (`32.6 ms`), `443/HTTPS` (`31.9 ms`), and `445/SMB` (`31.6 ms`) as **`OPEN`**, demonstrating how quick per-host checks immediately highlight cleartext management risks (`FTP` / `Telnet`) next to inventory.
- **Live Wire Tap Step 1:** Attached directly to `Realtek 8852BE Wireless LAN WiFi 6 PCI-E NIC` and captured **54 frames / 6,602 bytes** (~122 B average frame size, last frame `86 B`) in real time with zero external Wireshark/tshark process running.

*(All UI documentation screenshots in the repository blur real LAN IPs, MACs, and hostnames as an OPSEC practice.)*

---

## 5. Known Limitations, Edge Cases & Safety Guardrails

1. **Switched Wi-Fi Visibility Boundary:** On standard switched Wi-Fi, an unprivileged capture interface sees broadcast/multicast traffic (`ARP`, `mDNS`) and packets sent to/from the local machine—not unicast traffic between two *other* peers unless port mirroring (SPAN) or monitor mode is used.
2. **AP / Client Isolation:** University and public Wi-Fi access points commonly enable client isolation, blocking peer-to-peer ICMP/TCP probes at Layer 2.
3. **MAC Randomization Churn:** Modern iOS/Android clients rotate locally-administered MACs (`0x02` bit) across networks/sessions, which can trigger `NEW`/`MISSING` alerts in strict IP+MAC baselines.
4. **TCP Connect Logging Footprint (`-sT` vs. `-sS`):** Because `connect_ex()` avoids raw-socket admin requirements, it completes full TCP 3-way handshakes on open ports (visible in target service logs), unlike half-open SYN stealth scans.
5. **ARP Duplicate False Positives:** Shared MACs across IPs can occasionally represent legitimate VRRP/HSRP virtual routers, proxy ARP, or multi-homed hosts rather than ARP spoofing.
6. **Built-in Guardrails:** Enforces a `MAX_HOSTS_DEFAULT = 4096` subnet cap unless `--force` is explicitly provided, performs strictly non-destructive read/connect checks (no brute-forcing or exploit payloads), and relies on an explicit user-authorized scope.

---

## 6. Planned Incremental Roadmap (Next Steps)

1. **Zenmap Step 2 & 3:** Safe service banner grabbing (SSH greeting, HTTP status/`<title>`) and automated exposure rating (`CLEAN` / `REVIEW` / `FLAGGED`).
2. **Wireshark Step 2–4:** Progressive L2–L4 header decoding (`Ethernet → IPv4 → TCP/UDP/DNS/ARP`), TCP stream reconstruction + cleartext credential flagging (for controlled lab verification), and standard `.pcap` read/write so deep captures open directly in full Wireshark.
3. **Reporting (`v1.0`):** Standalone HTML/Markdown security audit report combining inventory, baseline drift, and port exposure.

---

## 7. Questions for Industry Feedback

1. In SME or branch-office environments lacking full NAC/SIEM coverage, where do lightweight zero-dependency baseline-drift and exposure checks fit best operationally?
2. Among baseline drift (`NEW` / `MAC_CHANGED`), exposed cleartext ports (`FTP`/`Telnet`/`HTTP`), and passive wire signals (`ARP`/`DNS`/cleartext auth), how should risk alerts be prioritized to minimize noise?
3. What logging, false-positive suppression, or authorization guardrails would you expect before recommending a student-built tool like this for authorized lab or internal IT hygiene checks?
