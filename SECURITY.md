# Security Policy

## Authorized Use Only
`Wifi-Workbench` is built strictly for **learning cybersecurity, troubleshooting owned Wi-Fi/lab networks, and authorized local visibility**.

- Do **not** run active sweeps or packet capture against networks you do not own or lack explicit permission to assess.
- Always keep real LAN IP addresses, MAC addresses, hostnames, and `.pcap` captures out of public commits and screenshots (`.gitignore` excludes `baseline.json` and `*.pcap` by default).

## Reporting a Vulnerability
If you discover a security issue in the local Web Dashboard (`web_ui.py`), parser, or Npcap `ctypes` wrapper (`wire_tap.py`), please open a private report or contact the maintainer (`@Dhairya012-P`) before public disclosure.
