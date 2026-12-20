# Changelog

All releases and incremental milestones of **Wi-Fi Workbench** are tracked here.

## [v0.3.0-workbench] — Audit Logging, Security Hardening & OPSEC Scrub
- Added pure-stdlib rotating JSONL audit logger (`audit_log.py` → `logs/workbench.jsonl`, `2 MB × 3` backups, gitignored) recording server lifecycle, scans, baseline changes/drift, ARP spoof alerts, port audits, Wire Tap actions, and blocked CSRF requests (never raw passwords).
- Added compact **`LOGS`** tab (`GET /api/logs`, `POST /api/logs/clear`) in the Web Dashboard.
- Added Origin/Host CSRF guard (`403`) on `POST`/`DELETE`, strict HTTP security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), `.pcap` filename sanitization, non-loopback bind warning, and `_DNS_TIMEOUT_LOCK` in `wifi_scanner.py`.
- Scrubbed pre-existing test MACs/LAN fixture IPs across `tests/` to synthetic RFC 5737 (`192.0.2.x`) data.
- Added `tests/test_security_and_logs.py` and isolated UI test logs to temp directories (**48 passing tests**).

## [v0.2.0-workbench] — Zenmap Steps 1–3, Wireshark Steps 1–4 & Celestial UI
- **Zenmap Baby Step 2 — Lightweight Service Banners (`-sV` light):**
  - Reuses the already-open TCP socket right after `connect_ex()` succeeds (latency measured first).
  - Passive `recv(512)` on greeting-first ports (`21` FTP, `22` SSH, `23` Telnet) with printable cleanup; sends minimal `HEAD / HTTP/1.0` on HTTP ports (`80`, `8080`) for status + `Server:` header; skips TLS/binary ports (`443`, `445`, `3389`).
- **Zenmap Baby Step 3 — Exposure Rating (`CLEAN` / `REVIEW` / `FLAGGED`):**
  - Added `rate_port_exposure()` and `summarize_exposure()` labeling cleartext `FTP`/`Telnet` as `FLAGGED`, `HTTP`/`SMB`/`RDP`/`HTTP-Alt` as `REVIEW`, and encrypted/standard open ports as `CLEAN`, with overall `RISK: ...` summaries across CLI table/`--json`/`--csv`, Web UI, and Tkinter GUI.
- **Wireshark Baby Steps 2–4 (`wire_tap.py` + `web_ui.py` + UIs):**
  - Pure-`struct` header decoder for `Ethernet / 802.1Q -> IPv4 / IPv6 -> TCP / UDP / DNS / ICMP / ARP` (with DNS compression loop guard & live filters).
  - Payload text preview, canonical bidirectional `Follow TCP Stream` stitching, and masked cleartext credential alerts (`FTP USER/PASS`, `password=`, HTTP Basic Auth).
  - Standard libpcap `.pcap` reader (LE/BE + nsec magic, bounds-checked, 12 MB cap) & Wireshark-compatible writer (`Open .pcap`, `Export .pcap`, `Clear`).
- **Distinct Visual Identity (`#212842` · `#F0E7D5` · `#DFC28D` · `#B83A2D`):**
  - Redesigned the Web Dashboard with a frosted glass pill top command bar, fullscreen procedural SVG Celestial Astrolabe topology, floating slim pill host table, and click-to-reveal Host Inspector.
  - Updated README screenshots with crisp synthetic RFC 5737 (`192.0.2.0/24`) lab demo data.
- **Testing & Reliability:**
  - Added `tests/test_wire_tap.py`, `TestZenmapBabyStep2`, `TestZenmapBabyStep3`, and `/api/wire/*` endpoint tests (**44 passing tests**).
  - Fixed shadowed duplicate test methods and stranded assertions in `tests/test_ui.py`; mocked `wire_tap` in `test_tk_smoke` and added `timeout-minutes: 8` to `.github/workflows/ci.yml`.
  - Added `Content-Length` pre-check on `/api/wire/pcap/import` and clean `wire_counter.stop()` shutdown hooks.

## [v0.1.0-workbench] — Zenmap Step 1 & Wireshark Step 1
- Forked cleanly from `Universal_Network_Scanner` (`v0.3-draft3`) so core LAN scanning stays stable while protocol internals are built step-by-step.
- Added `inspect_host_ports()` / `--ports IP` (`OPEN` / `CLOSED` / `FILTERED` + RTT latency) and pure-Python `ctypes` → Npcap/libpcap interface picker & live packet counter.
- Added `docs/TECHNICAL_NOTE.md`, `docs/Universal_Network_Scanner_Technical_Note.pdf`, `WORKBENCH_DIARY.txt`, and **32 passing tests**.

## Base Heritage (`v0.3-draft3` from Universal Network Scanner)
- Real OS subnet mask detection, gateway inference, local interface MAC discovery (`YOU`), concurrent ICMP + TCP fallback sweep, ARP spoof check (`analyze_arp_integrity`), IEEE `0x02` randomized MAC detection, offline OUI lookup, and `baseline.json` Trusted Baseline diffing (`TRUSTED` / `NEW` / `MAC_CHANGED` / `MISSING`).
