#!/usr/bin/env python3
"""
Wireshark Baby Step 1 — Interface Listing & Live Packet Counter.

Pure Python standard library using `ctypes` to talk to Npcap (`wpcap.dll` on Windows)
or `libpcap` on Linux/macOS. No packet decoding yet — just opens a network card
and counts live frames passing through it.
"""

import ctypes
import ctypes.util
from datetime import datetime
import os
import platform
import threading

IS_WINDOWS = platform.system().lower() == "windows"


class _Timeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _PcapPkthdr(ctypes.Structure):
    _fields_ = [("ts", _Timeval), ("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]


class _PcapIf(ctypes.Structure):
    pass


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint),
]

_PCAP_LIB_CACHE = None


def _load_pcap_library():
    """Load Npcap (`wpcap.dll`) on Windows or `libpcap` on Linux/macOS."""
    global _PCAP_LIB_CACHE
    if _PCAP_LIB_CACHE is not None:
        return _PCAP_LIB_CACHE

    lib = None
    if IS_WINDOWS:
        npcap_dir = r"C:\Windows\System32\Npcap"
        dll_path = os.path.join(npcap_dir, "wpcap.dll")
        if os.path.isdir(npcap_dir) and hasattr(os, "add_dll_directory"):
            try:
                os.add_dll_directory(npcap_dir)
            except OSError:
                pass
        for candidate in (dll_path, "wpcap.dll"):
            try:
                lib = ctypes.CDLL(candidate)
                break
            except OSError:
                continue
    else:
        found = ctypes.util.find_library("pcap")
        for candidate in (found, "libpcap.so.0.8", "libpcap.so", "libpcap.dylib"):
            if not candidate:
                continue
            try:
                lib = ctypes.CDLL(candidate)
                break
            except OSError:
                continue

    if lib is None:
        return None

    lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(_PcapIf)), ctypes.c_char_p]
    lib.pcap_findalldevs.restype = ctypes.c_int
    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(_PcapIf)]
    lib.pcap_freealldevs.restype = None

    lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_open_live.restype = ctypes.c_void_p
    lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_close.restype = None
    lib.pcap_next_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(_PcapPkthdr)),
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ]
    lib.pcap_next_ex.restype = ctypes.c_int

    _PCAP_LIB_CACHE = lib
    return lib


def list_capture_interfaces():
    """Return available network interfaces from Npcap/libpcap."""
    lib = _load_pcap_library()
    if lib is None:
        return []

    alldevs = ctypes.POINTER(_PcapIf)()
    errbuf = ctypes.create_string_buffer(256)
    if lib.pcap_findalldevs(ctypes.byref(alldevs), errbuf) != 0:
        return []

    interfaces = []
    try:
        cur = alldevs
        while cur:
            dev_id = (cur.contents.name or b"").decode("utf-8", errors="replace")
            desc = (cur.contents.description or b"").decode("utf-8", errors="replace").strip()
            label = desc or dev_id
            low = label.lower()
            recommended = (
                ("wi-fi" in low or "wireless" in low or "wlan" in low or "ethernet" in low or "eth0" in low)
                and "virtual" not in low
                and "wan miniport" not in low
            )
            if dev_id:
                interfaces.append({"id": dev_id, "label": label, "recommended": recommended})
            cur = cur.contents.next
    finally:
        lib.pcap_freealldevs(alldevs)

    interfaces.sort(key=lambda item: (not item["recommended"], item["label"].lower()))
    return interfaces


class WireTapCounter:
    """Minimal live packet counter using Npcap/libpcap (Wireshark Baby Step 1)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self.interface = None
        self.packet_count = 0
        self.byte_count = 0
        self.last_packet_len = 0
        self.last_packet_time = None
        self.error = None
        self._stop_event = threading.Event()
        self._thread = None

    def start(self, interface_id):
        """Open the selected network interface and count live packets in a background thread."""
        lib = _load_pcap_library()
        if lib is None:
            raise RuntimeError("Npcap / libpcap is not installed on this machine.")
        if not interface_id:
            raise ValueError("Please select a capture interface.")

        self.stop()
        errbuf = ctypes.create_string_buffer(256)
        handle = lib.pcap_open_live(interface_id.encode("utf-8"), 65535, 1, 200, errbuf)
        if not handle:
            msg = errbuf.value.decode("utf-8", errors="replace") or "Could not open interface."
            raise RuntimeError(msg)

        self._stop_event.clear()
        with self.lock:
            self.running = True
            self.interface = interface_id
            self.packet_count = 0
            self.byte_count = 0
            self.last_packet_len = 0
            self.last_packet_time = None
            self.error = None

        def capture_loop():
            hdr_ptr = ctypes.POINTER(_PcapPkthdr)()
            data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
            try:
                while not self._stop_event.is_set():
                    res = lib.pcap_next_ex(handle, ctypes.byref(hdr_ptr), ctypes.byref(data_ptr))
                    if res == 0:
                        continue  # read timeout (200ms) — loop again and check stop_event
                    if res < 0:
                        with self.lock:
                            self.error = "Capture stopped by network driver."
                        break
                    hdr = hdr_ptr.contents
                    ts_str = datetime.fromtimestamp(float(hdr.ts.tv_sec)).strftime("%H:%M:%S")
                    with self.lock:
                        self.packet_count += 1
                        self.byte_count += int(hdr.len)
                        self.last_packet_len = int(hdr.len)
                        self.last_packet_time = ts_str
            finally:
                lib.pcap_close(handle)
                with self.lock:
                    self.running = False

        self._thread = threading.Thread(target=capture_loop, daemon=True)
        self._thread.start()
        return self.snapshot()

    def stop(self):
        """Signal the capture thread to stop and wait briefly for cleanup."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.2)
        with self.lock:
            self.running = False
        return self.snapshot()

    def snapshot(self):
        """Return a thread-safe JSON-serializable counter summary."""
        with self.lock:
            return {
                "running": self.running,
                "interface": self.interface,
                "packet_count": self.packet_count,
                "byte_count": self.byte_count,
                "last_packet_len": self.last_packet_len,
                "last_packet_time": self.last_packet_time,
                "error": self.error,
            }
