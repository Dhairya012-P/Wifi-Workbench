import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wire_tap


def _eth(dst=b"\x11\x22\x33\x44\x55\x66", src=b"\xaa\xbb\xcc\xdd\xee\xff", ethertype=0x0800):
    return struct.pack("!6s6sH", dst, src, ethertype)


def _ipv4(src_ip, dst_ip, proto, payload):
    total_len = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return hdr + payload


def _tcp_frame(src_ip, src_port, dst_ip, dst_port, payload=b"", flags=0x18, seq=1):
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, 0, 0x50, flags, 8192, 0, 0)
    return _eth() + _ipv4(src_ip, dst_ip, 6, tcp_hdr + payload)


def _udp_frame(src_ip, src_port, dst_ip, dst_port, payload=b""):
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    return _eth() + _ipv4(src_ip, dst_ip, 17, udp_hdr + payload)


def _arp_frame(oper, sha, spa, tpa):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, oper, sha, socket.inet_aton(spa), b"\x00" * 6, socket.inet_aton(tpa))
    return _eth(dst=b"\xff" * 6, src=sha, ethertype=0x0806) + body


def _icmp_frame(src_ip, dst_ip, icmp_type=8, code=0):
    return _eth() + _ipv4(src_ip, dst_ip, 1, struct.pack("!BBHHH", icmp_type, code, 0, 1, 1))


def _dns_query_frame(domain="example.com"):
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    dns_hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    return _udp_frame("192.168.1.5", 53000, "192.168.1.1", 53, dns_hdr + qname + struct.pack("!HH", 1, 1))


class TestWiresharkStep2Decoding(unittest.TestCase):
    def test_decode_arp_and_icmp(self):
        arp = wire_tap.decode_packet(_arp_frame(1, b"\x08\x00\x27\x01\x02\x03", "192.168.1.5", "192.168.1.1"), ts_sec=100, seq=1)
        self.assertEqual(arp["protocol"], "ARP")
        self.assertIn("Who has 192.168.1.1? Tell 192.168.1.5", arp["info"])

        icmp = wire_tap.decode_packet(_icmp_frame("192.168.1.5", "192.168.1.1", icmp_type=8), ts_sec=101, seq=2)
        self.assertEqual(icmp["protocol"], "ICMP")
        self.assertEqual(icmp["info"], "Echo (ping) request")

    def test_decode_dns_and_compression_loop_guard(self):
        dns = wire_tap.decode_packet(_dns_query_frame("lab.example.org"), ts_sec=102, seq=3)
        self.assertEqual(dns["protocol"], "DNS")
        self.assertEqual(dns["info"], "Query lab.example.org")

        # Self-referencing DNS compression pointer must terminate safely
        evil_dns = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c"
        self.assertEqual(wire_tap._decode_dns_name(evil_dns, 12), "?")

    def test_decode_vlan_and_truncated_frames(self):
        vlan = struct.pack("!6s6sHHH", b"\x11" * 6, b"\x22" * 6, 0x8100, 100, 0x0800) + _ipv4("10.0.0.1", "10.0.0.2", 1, b"\x00\x00\x00\x00")
        pkt = wire_tap.decode_packet(vlan, ts_sec=103, seq=4)
        self.assertEqual(pkt["protocol"], "ICMP")
        self.assertEqual(pkt["src_ip"], "10.0.0.1")

        short = wire_tap.decode_packet(b"\x01\x02\x03", ts_sec=104, seq=5)
        self.assertEqual(short["protocol"], "RAW")


class TestWiresharkStep3StreamsAndAlerts(unittest.TestCase):
    def test_ftp_cleartext_alerts_and_tcp_stream_stitching(self):
        frames = [
            _tcp_frame("192.168.1.5", 50001, "192.168.1.1", 21, b"USER admin\r\n", seq=1),
            _tcp_frame("192.168.1.1", 21, "192.168.1.5", 50001, b"331 Password required\r\n", seq=2),
            _tcp_frame("192.168.1.5", 50001, "192.168.1.1", 21, b"PASS supersecret\r\n", seq=3),
            _tcp_frame("192.168.1.5", 50002, "192.168.1.1", 80, b"POST /login HTTP/1.1\r\n\r\nuser=a&password=xyz", seq=4),
            _tcp_frame("192.168.1.5", 50003, "192.168.1.1", 80, b"GET /health HTTP/1.1\r\n\r\n", seq=5),
        ]
        decoded = [wire_tap.decode_packet(f, ts_sec=1000 + i, seq=i + 1) for i, f in enumerate(frames)]
        self.assertTrue(decoded[0]["alert"])
        self.assertNotIn("admin", decoded[0]["alert_reason"])
        self.assertTrue(decoded[2]["alert"])
        self.assertNotIn("supersecret", decoded[2]["alert_reason"])
        self.assertTrue(decoded[3]["alert"])
        self.assertNotIn("xyz", decoded[3]["alert_reason"])
        self.assertFalse(decoded[4]["alert"])

        streams = wire_tap.build_tcp_streams(decoded)
        self.assertEqual(len(streams), 3)
        ftp_stream = next(s for s in streams if s["protocol"] == "FTP")
        self.assertTrue(ftp_stream["has_alert"])
        self.assertEqual([seg["direction"] for seg in ftp_stream["segments"]], ["client", "server", "client"])


class TestWiresharkStep4PcapIO(unittest.TestCase):
    def test_pcap_round_trip_and_big_endian_and_errors(self):
        raw_frames = [
            (1700000001, 123, len(_dns_query_frame()), _dns_query_frame("example.com")),
            (1700000002, 456, len(_tcp_frame("192.168.1.5", 50100, "192.168.1.1", 21, b"PASS lab\r\n")), _tcp_frame("192.168.1.5", 50100, "192.168.1.1", 21, b"PASS lab\r\n")),
        ]
        pcap_le = wire_tap.write_pcap_bytes(raw_frames)
        parsed = wire_tap.parse_pcap_bytes(pcap_le)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0][3], raw_frames[0][3])
        self.assertEqual(parsed[1][0], 1700000002)

        # Big-endian pcap check
        f0 = raw_frames[0][3]
        pcap_be = wire_tap.PCAP_MAGIC_USEC_BE + struct.pack(">HHIIII", 2, 4, 0, 0, 65535, 1) + struct.pack(">IIII", 1700000003, 0, len(f0), len(f0)) + f0
        parsed_be = wire_tap.parse_pcap_bytes(pcap_be)
        self.assertEqual(len(parsed_be), 1)
        self.assertEqual(parsed_be[0][3], f0)

        # Invalid magic / too short
        with self.assertRaises(ValueError):
            wire_tap.parse_pcap_bytes(b"short")
        with self.assertRaises(ValueError):
            wire_tap.parse_pcap_bytes(b"NOTP" + b"\x00" * 24)

    def test_wire_tap_counter_import_filter_export_clear(self):
        frames = [
            (1700000010, 0, len(_dns_query_frame("a.test")), _dns_query_frame("a.test")),
            (1700000011, 0, len(_tcp_frame("192.168.1.5", 51000, "192.168.1.1", 21, b"PASS secret\r\n")), _tcp_frame("192.168.1.5", 51000, "192.168.1.1", 21, b"PASS secret\r\n")),
        ]
        blob = wire_tap.write_pcap_bytes(frames)
        counter = wire_tap.WireTapCounter()
        snap = counter.load_pcap_bytes(blob, source_name="lab.pcap")
        self.assertEqual(snap["packet_count"], 2)
        self.assertEqual(snap["alert_count"], 1)
        self.assertEqual(snap["source"], "lab.pcap")

        self.assertEqual(counter.get_packets(protocol="DNS")["total"], 1)
        self.assertEqual(counter.get_packets(alerts_only=True)["total"], 1)
        self.assertEqual(counter.get_packets(query="a.test")["total"], 1)

        streams = counter.get_streams()
        self.assertEqual(len(streams), 1)
        full = counter.get_stream(streams[0]["stream_key"])
        self.assertTrue(full["has_alert"])

        exported = counter.export_pcap_bytes()
        self.assertEqual(len(wire_tap.parse_pcap_bytes(exported)), 2)

        cleared = counter.clear()
        self.assertEqual(cleared["packet_count"], 0)
        self.assertEqual(cleared["alert_count"], 0)


if __name__ == "__main__":
    unittest.main()
