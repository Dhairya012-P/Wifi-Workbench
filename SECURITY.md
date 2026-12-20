# Security Policy

## Authorized Use Only
`Wifi-Workbench` is built strictly for **learning cybersecurity, troubleshooting owned Wi-Fi/lab networks, and authorized local visibility**.

- Do **not** run active sweeps or packet capture against networks you do not own or lack explicit permission to assess.
- Always keep real LAN IP addresses, MAC addresses, hostnames, `.pcap` captures, and `logs/` out of public commits and screenshots (`.gitignore` excludes `baseline.json`, `*.pcap`, `*.cap`, and `logs/` by default).

## Built-In Local Hardening
- Loopback-only default bind (`127.0.0.1`) with warning log on non-loopback binds.
- Origin/Host CSRF guard blocking cross-origin `POST`/`DELETE` requests (`403`).
- Strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer` headers.
- `Content-Length` bounds checks, `.pcap` filename traversal sanitization, list-only `subprocess.run` (no `shell=True`), and rotating JSONL audit logging (`logs/workbench.jsonl`, never logs raw passwords).

## Reporting a Vulnerability
If you discover a security issue in the local Web Dashboard (`web_ui.py`), parser, or Npcap `ctypes` wrapper (`wire_tap.py`), please open a private report or contact the maintainer (`@Dhairya012-P`) before public disclosure.
