# Wi-Fi Workbench — Engineering Notes

`Wifi-Workbench` is the active R&D track forked from [Universal_Network_Scanner](https://github.com/Dhairya012-P/Universal_Network_Scanner) (`v0.3-draft3`).

## Design Principles
1. **Zero Bloat, Pure First Principles:** Core discovery, TCP port probing, and even live Npcap bindings (`ctypes` → `wpcap.dll` / `libpcap.so`) use **zero third-party `pip` or `npm` packages**.
2. **Baby-Step Mastery:** Every Zenmap and Wireshark capability is added one small, verifiable layer at a time (`Check Ports` → banners → exposure ratings; `WIRE TAP` interface counter → L2–L4 header decoder → stream view → `.pcap` I/O).
3. **Consistent Split-Instrument UI:** Both Web (`--web`) and Desktop (`--gui`) preserve the exact `#4E6851` sage, `#DCC9A9` sand, and `#B83A2D` crimson visual system.
4. **Honest Scope Boundaries:** Documents switched Wi-Fi visibility limits, AP client isolation, MAC randomization churn, and `-sT` handshake footprints openly in [docs/TECHNICAL_NOTE.md](docs/TECHNICAL_NOTE.md).
