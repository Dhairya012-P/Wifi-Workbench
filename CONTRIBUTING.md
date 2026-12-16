# Contributing to Wi-Fi Workbench

`Wifi-Workbench` grows via **small, verifiable baby steps** while keeping the core Python 3.8+ standard-library promise intact.

## Ground Rules
1. **Zero `pip` / `npm` dependencies:** Keep all core scanning, UI, and `ctypes` capture code pure Python stdlib.
2. **One baby step per PR:** Keep changes small, well-tested, and easy to explain from first principles.
3. **Preserve UI visual consistency:** Match the `#4E6851` sage / `#DCC9A9` sand / `#B83A2D` crimson split-instrument style.
4. **Never commit real network data:** Keep `baseline.json`, `.pcap` captures, and unblurred LAN screenshots out of Git.

## Running Tests
```bash
python -m unittest discover -s tests -v
```
