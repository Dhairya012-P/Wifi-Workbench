# Wi-Fi Workbench — Engineering Notes

`Wifi-Workbench` is the active R&D track forked from [Universal_Network_Scanner](https://github.com/Dhairya012-P/Universal_Network_Scanner) (`v0.3-draft3`).

## Design Principles
1. **Zero Bloat, Pure First Principles:** Core discovery, TCP port/banner/exposure checks, packet header decoding, TCP stream stitching, `.pcap` I/O, and live Npcap bindings (`ctypes` → `wpcap.dll` / `libpcap.so`) use **zero third-party `pip` or `npm` packages**.
2. **Step-by-Step Mastery:** Shipped **Zenmap Steps 1–3** (`OPEN`/`CLOSED`/`FILTERED` → banners → `CLEAN`/`REVIEW`/`FLAGGED`) and **Wireshark Steps 1–4** (live counter → L2–L4/DNS/ARP decoding → payload/TCP stream/cleartext alerts → `.pcap` open/export).
3. **Distinct Visual Identity:** Uses a **Midnight Navy (`#212842`) · Warm Ivory (`#F0E7D5`) · Antique Gold (`#DFC28D`) · Crimson (`#B83A2D`)** Celestial Astrolabe Web UI (plus matching Tkinter palette) so presentations alongside `Universal_Network_Scanner` stand out immediately.
4. **Honest Scope & OPSEC:** Documents switched Wi-Fi visibility limits, AP client isolation, MAC randomization churn, and `-sT` handshake footprints openly in [docs/TECHNICAL_NOTE.md](docs/TECHNICAL_NOTE.md). Public preview screenshots use synthetic RFC 5737 (`192.0.2.0/24`) lab data.
