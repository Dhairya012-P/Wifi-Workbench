# Changelog

All incremental baby steps of **Wi-Fi Workbench** are tracked here.

## [v0.1.0-workbench] — Zenmap Step 1 & Wireshark Step 1
- Forked cleanly from `Universal_Network_Scanner` (`v0.3-draft3`) so core LAN scanning stays stable while protocol internals are built step-by-step.
- **Zenmap Baby Step 1 (`Check Ports` / `--ports IP`):**
  - Added `inspect_host_ports()` and `_probe_single_port()` in `wifi_scanner.py` using pure-stdlib `socket.connect_ex()` across 8 high-signal ports (`21, 22, 23, 80, 443, 445, 3389, 8080`).
  - Classifies each port as `OPEN` (3-way handshake), `CLOSED` (TCP `RST`), or `FILTERED` (timeout) with RTT latency (`ms`).
  - Wired `POST /api/ports` and the `Check Ports` button into both the Web Dashboard and Tkinter Desktop GUI Host Inspectors.
- **Wireshark Baby Step 1 (`WIRE TAP`):**
  - Added `wire_tap.py` using pure-Python `ctypes` bindings to Npcap (`wpcap.dll` on Windows) / `libpcap` (Linux/macOS).
  - Implements `list_capture_interfaces()` (`pcap_findalldevs`) and `WireTapCounter` (`pcap_open_live` + `pcap_next_ex` + `pcap_close`) for real-time packet and byte telemetry.
  - Added `GET /api/wire/interfaces`, `GET /api/wire/status`, `POST /api/wire/start`, `POST /api/wire/stop`, and matching `WIRE TAP` tabs in Web & Desktop UIs.
- **Docs & Verification:** Added `docs/TECHNICAL_NOTE.md`, `docs/Universal_Network_Scanner_Technical_Note.pdf`, `WORKBENCH_DIARY.txt`, and expanded automated unit tests to **32 passing tests**.

## Base Heritage (`v0.3-draft3` from Universal Network Scanner)
- Real OS subnet mask detection, gateway inference, local interface MAC discovery (`YOU`), concurrent ICMP + TCP fallback sweep, ARP spoof check (`analyze_arp_integrity`), IEEE `0x02` randomized MAC detection, offline OUI lookup, and `baseline.json` Trusted Baseline diffing (`TRUSTED` / `NEW` / `MAC_CHANGED` / `MISSING`).
