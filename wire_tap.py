#!/usr/bin/env python3
"""
Wireshark Baby Steps 1-4 — Pure Python Stdlib Packet Workbench.

Step 1: Interface listing & live packet counter (`ctypes` -> Npcap / libpcap).
Step 2: Pure-`struct` header decoder (Ethernet -> IPv4/IPv6 -> TCP/UDP/DNS/ICMP/ARP).
Step 3: Payload text preview, Follow TCP Stream stitching & cleartext password alert.
Step 4: Standard `.pcap` file open (import) and export (Wireshark-compatible).
"""

from collections import deque
import ctypes
import ctypes.util
from datetime import datetime
import os
import platform
import re
import socket
import struct
import threading
import time

IS_WINDOWS = platform.system().lower() == "windows"
MAX_STORED_PACKETS = 2000
MAX_PCAP_BYTES = 12 * 1024 * 1024  # 12 MiB upload safety cap

# Standard libpcap magic numbers
PCAP_MAGIC_USEC_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_USEC_BE = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_NSEC_LE = b"\x4d\x3c\xb2\xa1"
PCAP_MAGIC_NSEC_BE = b"\xa1\xb2\x3c\x4d"

_CLEARTEXT_PATTERNS = (
    (re.compile(r"(?im)^\s*PASS\s+\S+"), "Cleartext FTP PASS command detected"),
    (re.compile(r"(?im)^\s*USER\s+\S+"), "Cleartext FTP USER command detected"),
    (re.compile(r"(?i)\b(?:password|passwd|pwd|pass)\s*=\s*[^\s&;\"']+"), "Cleartext password= field detected"),
    (re.compile(r"(?im)^authorization:\s*basic\s+[A-Za-z0-9+/=]+"), "HTTP Basic Authorization header detected"),
)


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


def _fmt_mac(raw6):
    return ":".join(f"{b:02X}" for b in raw6)


def _fmt_ipv4(raw4):
    return socket.inet_ntop(socket.AF_INET, raw4)


def _fmt_ipv6(raw16):
    return socket.inet_ntop(socket.AF_INET6, raw16)


def _bytes_to_preview(payload, max_len=240):
    """Convert raw payload bytes into readable ASCII text (non-printables as '.')."""
    if not payload:
        return ""
    chunk = payload[:max_len]
    out = []
    for b in chunk:
        if 32 <= b < 127 or b in (9, 10, 13):
            out.append(chr(b))
        else:
            out.append(".")
    return "".join(out).replace("\r\n", "\n").replace("\r", "\n")


def _detect_cleartext_credential(protocol, payload_text):
    """Flag cleartext credentials without echoing the raw secret in the alert reason."""
    if not payload_text:
        return False, ""
    for pattern, reason in _CLEARTEXT_PATTERNS:
        if pattern.search(payload_text):
            return True, reason
    return False, ""


def _canonical_stream_key(src_ip, src_port, dst_ip, dst_port):
    """Return a stable bidirectional key for a TCP 4-tuple."""
    a = (src_ip, int(src_port))
    b = (dst_ip, int(dst_port))
    lo, hi = (a, b) if a <= b else (b, a)
    return f"{lo[0]}:{lo[1]}<->{hi[0]}:{hi[1]}"


def _decode_dns_name(dns_payload, offset):
    """Safely decode a DNS QNAME with pointer-compression loop protection."""
    labels = []
    seen_offsets = set()
    cur = offset
    length = len(dns_payload)
    while 0 <= cur < length:
        if cur in seen_offsets:
            break
        seen_offsets.add(cur)
        size = dns_payload[cur]
        if size == 0:
            break
        if (size & 0xC0) == 0xC0:
            if cur + 1 >= length:
                break
            cur = ((size & 0x3F) << 8) | dns_payload[cur + 1]
            continue
        end = cur + 1 + size
        if end > length:
            break
        labels.append(dns_payload[cur + 1:end].decode("ascii", errors="replace"))
        cur = end
    return ".".join(labels) if labels else "?"


def _decode_dns_info(udp_payload):
    """Return concise DNS query/response summary from a UDP payload."""
    if len(udp_payload) < 12:
        return "DNS (truncated)"
    _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", udp_payload[:12])
    is_response = bool(flags & 0x8000)
    qname = _decode_dns_name(udp_payload, 12) if qdcount > 0 else "?"
    if is_response:
        return f"Response {qname} ({ancount} ans)"
    return f"Query {qname}"


def _format_tcp_flags(flag_byte):
    names = []
    if flag_byte & 0x02:
        names.append("SYN")
    if flag_byte & 0x10:
        names.append("ACK")
    if flag_byte & 0x08:
        names.append("PSH")
    if flag_byte & 0x01:
        names.append("FIN")
    if flag_byte & 0x04:
        names.append("RST")
    return ",".join(names)


def _guess_tcp_protocol(src_port, dst_port, payload_text):
    ports = {src_port, dst_port}
    if 21 in ports:
        return "FTP"
    if 22 in ports:
        return "SSH"
    if 23 in ports:
        return "Telnet"
    if 443 in ports:
        return "TLS"
    if 80 in ports or 8080 in ports:
        if payload_text and (
            payload_text.startswith(("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "HTTP/"))
        ):
            return "HTTP"
        return "HTTP" if (80 in ports or 8080 in ports) else "TCP"
    return "TCP"


def decode_packet(raw_bytes, ts_sec=None, ts_usec=0, wire_len=None, seq=0):
    """Decode an Ethernet frame (Step 2) + payload preview & alerts (Step 3)."""
    data = bytes(raw_bytes or b"")
    cap_len = len(data)
    total_len = int(wire_len) if wire_len is not None else cap_len
    ts_val = float(ts_sec) if ts_sec is not None else time.time()
    try:
        time_str = datetime.fromtimestamp(ts_val).strftime("%H:%M:%S")
    except (OSError, OverflowError, ValueError):
        time_str = "00:00:00"

    pkt = {
        "seq": seq,
        "time": time_str,
        "ts_sec": int(ts_val),
        "ts_usec": int(ts_usec),
        "length": cap_len,
        "wire_len": total_len,
        "src_mac": "",
        "dst_mac": "",
        "src_ip": "",
        "dst_ip": "",
        "src_port": None,
        "dst_port": None,
        "protocol": "RAW",
        "flags": "",
        "info": f"Frame ({total_len} B)",
        "payload_text": "",
        "payload_len": 0,
        "alert": False,
        "alert_reason": "",
        "stream_key": None,
    }

    if cap_len < 14:
        return pkt

    dst_mac, src_mac, ethertype = struct.unpack("!6s6sH", data[:14])
    pkt["src_mac"] = _fmt_mac(src_mac)
    pkt["dst_mac"] = _fmt_mac(dst_mac)
    offset = 14

    # Handle optional 802.1Q VLAN tag
    if ethertype == 0x8100 and cap_len >= 18:
        _tci, ethertype = struct.unpack("!HH", data[14:18])
        offset = 18

    # ARP
    if ethertype == 0x0806:
        pkt["protocol"] = "ARP"
        if cap_len >= offset + 28:
            _htype, _ptype, _hlen, _plen, oper = struct.unpack("!HHBBH", data[offset:offset + 8])
            sha = data[offset + 8:offset + 14]
            spa = _fmt_ipv4(data[offset + 14:offset + 18])
            tpa = _fmt_ipv4(data[offset + 24:offset + 28])
            pkt["src_ip"] = spa
            pkt["dst_ip"] = tpa
            if oper == 1:
                pkt["info"] = f"Who has {tpa}? Tell {spa}"
            elif oper == 2:
                pkt["info"] = f"{spa} is at {_fmt_mac(sha)}"
            else:
                pkt["info"] = f"ARP op={oper} {spa} -> {tpa}"
        else:
            pkt["info"] = "ARP (truncated)"
        return pkt

    # IPv4
    if ethertype == 0x0800 and cap_len >= offset + 20:
        ver_ihl = data[offset]
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or cap_len < offset + ihl:
            pkt["protocol"] = "IPv4"
            pkt["info"] = "IPv4 (truncated)"
            return pkt
        proto = data[offset + 9]
        src_ip = _fmt_ipv4(data[offset + 12:offset + 16])
        dst_ip = _fmt_ipv4(data[offset + 16:offset + 20])
        pkt["src_ip"] = src_ip
        pkt["dst_ip"] = dst_ip
        l4_off = offset + ihl

        if proto == 1:  # ICMP
            pkt["protocol"] = "ICMP"
            if cap_len >= l4_off + 2:
                icmp_type, icmp_code = struct.unpack("!BB", data[l4_off:l4_off + 2])
                if icmp_type == 8:
                    pkt["info"] = "Echo (ping) request"
                elif icmp_type == 0:
                    pkt["info"] = "Echo (ping) reply"
                else:
                    pkt["info"] = f"Type {icmp_type} Code {icmp_code}"
            else:
                pkt["info"] = "ICMP"
            return pkt

        if proto == 6 and cap_len >= l4_off + 20:  # TCP
            src_port, dst_port, _tcp_seq, _tcp_ack, offset_res, flags_byte = struct.unpack(
                "!HHIIBB", data[l4_off:l4_off + 14]
            )
            tcp_hdr_len = ((offset_res >> 4) & 0x0F) * 4
            if tcp_hdr_len < 20:
                tcp_hdr_len = 20
            payload = data[l4_off + tcp_hdr_len:] if cap_len >= l4_off + tcp_hdr_len else b""
            preview = _bytes_to_preview(payload)
            flags_str = _format_tcp_flags(flags_byte)
            app_proto = _guess_tcp_protocol(src_port, dst_port, preview)
            is_alert, reason = _detect_cleartext_credential(app_proto, preview)

            pkt["src_port"] = src_port
            pkt["dst_port"] = dst_port
            pkt["flags"] = flags_str
            pkt["protocol"] = app_proto
            pkt["payload_len"] = len(payload)
            pkt["payload_text"] = preview
            pkt["alert"] = is_alert
            pkt["alert_reason"] = reason
            pkt["stream_key"] = _canonical_stream_key(src_ip, src_port, dst_ip, dst_port)

            first_line = preview.splitlines()[0].strip()[:60] if preview.strip() else ""
            flag_tag = f" [{flags_str}]" if flags_str else ""
            pkt["info"] = f"{src_port} -> {dst_port}{flag_tag}" + (f" {first_line}" if first_line else f" Len={len(payload)}")
            return pkt

        if proto == 17 and cap_len >= l4_off + 8:  # UDP
            src_port, dst_port, _udp_len, _cksum = struct.unpack("!HHHH", data[l4_off:l4_off + 8])
            payload = data[l4_off + 8:]
            pkt["src_port"] = src_port
            pkt["dst_port"] = dst_port
            pkt["payload_len"] = len(payload)
            if 53 in (src_port, dst_port):
                pkt["protocol"] = "DNS"
                pkt["info"] = _decode_dns_info(payload)
                pkt["payload_text"] = _bytes_to_preview(payload)
            else:
                pkt["protocol"] = "UDP"
                pkt["payload_text"] = _bytes_to_preview(payload)
                pkt["info"] = f"{src_port} -> {dst_port} Len={len(payload)}"
            return pkt

        pkt["protocol"] = f"IP({proto})"
        pkt["info"] = f"{src_ip} -> {dst_ip} proto={proto}"
        return pkt

    # IPv6
    if ethertype == 0x86DD and cap_len >= offset + 40:
        next_hdr = data[offset + 6]
        pkt["src_ip"] = _fmt_ipv6(data[offset + 8:offset + 24])
        pkt["dst_ip"] = _fmt_ipv6(data[offset + 24:offset + 40])
        pkt["protocol"] = "IPv6"
        pkt["info"] = f"NextHdr={next_hdr} Len={total_len}"
        return pkt

    pkt["protocol"] = f"ETH(0x{ethertype:04X})"
    pkt["info"] = f"{pkt['src_mac']} -> {pkt['dst_mac']}"
    return pkt


def build_tcp_streams(packets):
    """Group TCP packets with payloads into bidirectional conversations (Step 3)."""
    grouped = {}
    for pkt in packets:
        key = pkt.get("stream_key")
        if not key or not pkt.get("payload_text"):
            continue
        grouped.setdefault(key, []).append(pkt)

    streams = []
    for key, pkts in grouped.items():
        pkts.sort(key=lambda p: p.get("seq", 0))
        first = pkts[0]
        client_ep = f"{first['src_ip']}:{first['src_port']}"
        segments = []
        alerts = []
        total_bytes = 0
        for p in pkts:
            src_ep = f"{p['src_ip']}:{p['src_port']}"
            dst_ep = f"{p['dst_ip']}:{p['dst_port']}"
            direction = "client" if src_ep == client_ep else "server"
            total_bytes += int(p.get("payload_len", 0))
            if p.get("alert") and p.get("alert_reason"):
                if p["alert_reason"] not in alerts:
                    alerts.append(p["alert_reason"])
            segments.append(
                {
                    "seq": p.get("seq", 0),
                    "direction": direction,
                    "src": src_ep,
                    "dst": dst_ep,
                    "time": p.get("time", ""),
                    "protocol": p.get("protocol", "TCP"),
                    "text": p.get("payload_text", ""),
                    "alert": bool(p.get("alert")),
                    "alert_reason": p.get("alert_reason", ""),
                }
            )
        streams.append(
            {
                "stream_key": key,
                "protocol": first.get("protocol", "TCP"),
                "packet_count": len(segments),
                "total_bytes": total_bytes,
                "has_alert": bool(alerts),
                "alerts": alerts,
                "segments": segments,
            }
        )

    streams.sort(key=lambda s: (not s["has_alert"], s["segments"][0]["seq"] if s["segments"] else 0))
    return streams


def parse_pcap_bytes(data, max_packets=MAX_STORED_PACKETS):
    """Read standard libpcap (.pcap) bytes into [(ts_sec, ts_usec, orig_len, raw_bytes), ...]."""
    raw = bytes(data or b"")
    if len(raw) < 24:
        raise ValueError("Invalid .pcap file: header too short (< 24 bytes).")
    if len(raw) > MAX_PCAP_BYTES:
        raise ValueError(f".pcap file exceeds safety cap ({MAX_PCAP_BYTES // (1024 * 1024)} MB).")

    magic = raw[:4]
    if magic == PCAP_MAGIC_USEC_LE:
        endian, nsec = "<", False
    elif magic == PCAP_MAGIC_USEC_BE:
        endian, nsec = ">", False
    elif magic == PCAP_MAGIC_NSEC_LE:
        endian, nsec = "<", True
    elif magic == PCAP_MAGIC_NSEC_BE:
        endian, nsec = ">", True
    else:
        raise ValueError("Unsupported file format (expected standard libpcap .pcap magic).")

    _vmaj, _vmin, _tz, _sigfigs, _snaplen, _linktype = struct.unpack(f"{endian}HHIIII", raw[4:24])
    frames = []
    pos = 24
    total_len = len(raw)
    while pos + 16 <= total_len and len(frames) < max_packets:
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", raw[pos:pos + 16])
        pos += 16
        if incl_len > 262144 or pos + incl_len > total_len:
            break  # Stop cleanly on truncated trailing record
        ts_usec = ts_sub // 1000 if nsec else ts_sub
        frame_bytes = raw[pos:pos + incl_len]
        pos += incl_len
        frames.append((ts_sec, ts_usec, orig_len, frame_bytes))
    return frames


def write_pcap_bytes(frames, linktype=1):
    """Serialize [(ts_sec, ts_usec, orig_len, raw_bytes), ...] as Wireshark-compatible .pcap bytes."""
    chunks = [
        PCAP_MAGIC_USEC_LE,
        struct.pack("<HHIIII", 2, 4, 0, 0, 65535, int(linktype)),
    ]
    for ts_sec, ts_usec, orig_len, frame_bytes in frames:
        payload = bytes(frame_bytes)
        incl_len = len(payload)
        chunks.append(
            struct.pack(
                "<IIII",
                int(ts_sec) & 0xFFFFFFFF,
                int(ts_usec) & 0xFFFFFFFF,
                incl_len,
                int(orig_len) if orig_len else incl_len,
            )
        )
        chunks.append(payload)
    return b"".join(chunks)


class WireTapCounter:
    """Live Npcap/libpcap capture + decoder + TCP streams + .pcap I/O (Steps 1-4)."""

    def __init__(self, max_packets=MAX_STORED_PACKETS):
        self.lock = threading.Lock()
        self.max_packets = int(max_packets)
        self.running = False
        self.interface = None
        self.loaded_source = None
        self.packet_count = 0
        self.byte_count = 0
        self.alert_count = 0
        self.last_packet_len = 0
        self.last_packet_time = None
        self.error = None
        self._seq = 0
        self._packets = deque(maxlen=self.max_packets)
        self._raw_frames = deque(maxlen=self.max_packets)
        self._stop_event = threading.Event()
        self._thread = None

    def _reset_buffers_locked(self, source=None):
        self.packet_count = 0
        self.byte_count = 0
        self.alert_count = 0
        self.last_packet_len = 0
        self.last_packet_time = None
        self.error = None
        self.loaded_source = source
        self._seq = 0
        self._packets.clear()
        self._raw_frames.clear()

    def _record_frame_locked(self, raw_bytes, ts_sec, ts_usec, orig_len):
        self._seq += 1
        pkt = decode_packet(
            raw_bytes,
            ts_sec=ts_sec,
            ts_usec=ts_usec,
            wire_len=orig_len,
            seq=self._seq,
        )
        self._packets.append(pkt)
        self._raw_frames.append((int(ts_sec), int(ts_usec), int(orig_len), bytes(raw_bytes)))
        self.packet_count += 1
        self.byte_count += int(orig_len)
        if pkt["alert"]:
            self.alert_count += 1
        self.last_packet_len = int(orig_len)
        self.last_packet_time = pkt["time"]

    def start(self, interface_id):
        """Open the selected network interface and capture + decode live packets."""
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
            self._reset_buffers_locked(source="live")

        def capture_loop():
            hdr_ptr = ctypes.POINTER(_PcapPkthdr)()
            data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
            try:
                while not self._stop_event.is_set():
                    res = lib.pcap_next_ex(handle, ctypes.byref(hdr_ptr), ctypes.byref(data_ptr))
                    if res == 0:
                        continue
                    if res < 0:
                        with self.lock:
                            self.error = "Capture stopped by network driver."
                        break
                    hdr = hdr_ptr.contents
                    caplen = int(hdr.caplen)
                    orig_len = int(hdr.len)
                    ts_sec = float(hdr.ts.tv_sec)
                    ts_usec = int(hdr.ts.tv_usec)
                    frame_bytes = ctypes.string_at(data_ptr, caplen) if caplen > 0 else b""
                    with self.lock:
                        self._record_frame_locked(frame_bytes, ts_sec, ts_usec, orig_len)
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

    def clear(self):
        """Clear stored packets and streams."""
        with self.lock:
            self._reset_buffers_locked(source="live" if self.running else None)
        return self.snapshot()

    def load_pcap_bytes(self, data, source_name="upload.pcap"):
        """Load packets from a saved Wireshark .pcap file into memory."""
        frames = parse_pcap_bytes(data, max_packets=self.max_packets)
        self.stop()
        with self.lock:
            self.interface = None
            self._reset_buffers_locked(source=str(source_name or "upload.pcap"))
            for ts_sec, ts_usec, orig_len, frame_bytes in frames:
                self._record_frame_locked(frame_bytes, ts_sec, ts_usec, orig_len)
        return self.snapshot()

    def export_pcap_bytes(self):
        """Export currently buffered raw frames as Wireshark-compatible .pcap bytes."""
        with self.lock:
            frames = list(self._raw_frames)
        return write_pcap_bytes(frames, linktype=1)

    def get_packets(self, limit=250, protocol=None, query=None, alerts_only=False):
        """Return filtered decoded packet dicts (newest last for chronological reading)."""
        proto_filter = (protocol or "").strip().lower()
        q = (query or "").strip().lower()
        max_items = max(1, min(int(limit or 250), self.max_packets))

        with self.lock:
            items = list(self._packets)
            alert_total = self.alert_count

        filtered = []
        for pkt in items:
            if alerts_only and not pkt.get("alert"):
                continue
            if proto_filter and proto_filter != "all" and pkt.get("protocol", "").lower() != proto_filter:
                continue
            if q:
                haystack = (
                    f"{pkt.get('src_ip', '')} {pkt.get('dst_ip', '')} "
                    f"{pkt.get('src_port', '')} {pkt.get('dst_port', '')} "
                    f"{pkt.get('protocol', '')} {pkt.get('info', '')} "
                    f"{pkt.get('payload_text', '')} {pkt.get('alert_reason', '')}"
                ).lower()
                if q not in haystack:
                    continue
            filtered.append(pkt)

        return {
            "total": len(filtered),
            "alert_count": alert_total,
            "packets": filtered[-max_items:],
        }

    def get_streams(self):
        """Return summary metadata for all reconstructed TCP streams."""
        with self.lock:
            items = list(self._packets)
        streams = build_tcp_streams(items)
        return [
            {
                "stream_key": s["stream_key"],
                "protocol": s["protocol"],
                "packet_count": s["packet_count"],
                "total_bytes": s["total_bytes"],
                "has_alert": s["has_alert"],
                "alerts": s["alerts"],
            }
            for s in streams
        ]

    def get_stream(self, stream_key):
        """Return full stitched client/server conversation for one TCP stream."""
        with self.lock:
            items = list(self._packets)
        for s in build_tcp_streams(items):
            if s["stream_key"] == stream_key:
                return s
        return None

    def snapshot(self):
        """Return a thread-safe JSON-serializable counter summary."""
        with self.lock:
            return {
                "running": self.running,
                "interface": self.interface,
                "source": self.loaded_source,
                "packet_count": self.packet_count,
                "stored_count": len(self._packets),
                "byte_count": self.byte_count,
                "alert_count": self.alert_count,
                "last_packet_len": self.last_packet_len,
                "last_packet_time": self.last_packet_time,
                "error": self.error,
            }
