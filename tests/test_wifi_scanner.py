import contextlib
import errno
import io
import json
import os
import socket
import sys
import tempfile
import unittest
from unittest import mock

# Allow importing wifi_scanner from parent directory
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wifi_scanner


class TestMacNormalization(unittest.TestCase):
    def test_valid_formats(self):
        self.assertEqual(wifi_scanner.normalize_mac("08-63-32-61-fb-c3"), "08:63:32:61:FB:C3")
        self.assertEqual(wifi_scanner.normalize_mac("8:0:27:1:a:f"), "08:00:27:01:0A:0F")
        self.assertEqual(wifi_scanner.normalize_mac("aa:bb:cc:dd:ee:ff"), "AA:BB:CC:DD:EE:FF")

    def test_invalid_formats(self):
        self.assertIsNone(wifi_scanner.normalize_mac("invalid"))
        self.assertIsNone(wifi_scanner.normalize_mac("00:11:22:33:44"))
        self.assertIsNone(wifi_scanner.normalize_mac("zz:11:22:33:44:55"))


class TestSubnetDetectionParsers(unittest.TestCase):
    def test_parse_ipconfig_prefix(self):
        sample = """
Ethernet adapter Wi-Fi:

   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 10.20.5.12
   Subnet Mask . . . . . . . . . . . : 255.255.252.0
   Default Gateway . . . . . . . . . : 10.20.4.1
"""
        self.assertEqual(wifi_scanner.parse_ipconfig_prefix(sample, "10.20.5.12"), 22)
        self.assertIsNone(wifi_scanner.parse_ipconfig_prefix(sample, "192.168.1.5"))

    def test_parse_ip_addr_prefix(self):
        sample = "2: wlan0    inet 192.168.50.14/23 brd 192.168.51.255 scope global wlan0"
        self.assertEqual(wifi_scanner.parse_ip_addr_prefix(sample, "192.168.50.14"), 23)
        self.assertIsNone(wifi_scanner.parse_ip_addr_prefix(sample, "192.168.1.1"))

    def test_parse_ifconfig_prefix(self):
        sample = "en0: flags=8863<UP>\n\tinet 172.16.4.20 netmask 0xfffffe00 broadcast 172.16.5.255"
        self.assertEqual(wifi_scanner.parse_ifconfig_prefix(sample, "172.16.4.20"), 23)

    def test_parse_local_mac_parsers(self):
        win_out = (
            "Wireless LAN adapter Wi-Fi:\n"
            "   Physical Address. . . . . . . . . : 4c-23-38-ad-81-91\n"
            "   IPv4 Address. . . . . . . . . . . : 192.168.58.161(Preferred)\n"
        )
        self.assertEqual(wifi_scanner.parse_ipconfig_mac(win_out, "192.168.58.161"), "4C:23:38:AD:81:91")
        self.assertIsNone(wifi_scanner.parse_ipconfig_mac(win_out, "192.168.58.99"))

        mac_out = "en0: flags=8863<UP>\n\tether a4:83:e7:11:22:33\n\tinet 192.168.1.44 netmask 0xffffff00\n"
        self.assertEqual(wifi_scanner.parse_ifconfig_mac(mac_out, "192.168.1.44"), "A4:83:E7:11:22:33")

        linux_addr = "3: wlan0    inet 10.0.0.15/24 brd 10.0.0.255 scope global wlan0\n"
        linux_link = "3: wlan0: <BROADCAST,MULTICAST,UP> mtu 1500 link/ether b8:27:eb:11:22:33 brd ff:ff:ff:ff:ff:ff\n"
        self.assertEqual(wifi_scanner.parse_ip_link_mac(linux_addr, linux_link, "10.0.0.15"), "B8:27:EB:11:22:33")


class TestArpParsing(unittest.TestCase):
    def test_parse_proc_net_arp_filters_zero_mac(self):
        content = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.1      0x1         0x2         08:63:32:61:fb:c3     *        wlan0\n"
            "192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlan0\n"
        )
        parsed = wifi_scanner.parse_proc_net_arp(content)
        self.assertEqual(parsed, {"192.168.1.1": "08:63:32:61:FB:C3"})

    def test_parse_proc_net_arp_empty(self):
        self.assertEqual(wifi_scanner.parse_proc_net_arp(""), {})

    def test_parse_arp_output_cross_platform(self):
        sample = """
Interface: 192.168.1.10 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           08-63-32-61-fb-c3     dynamic
  192.168.1.2           00-00-00-00-00-00     static
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
? (192.168.1.5) at 8:0:27:1:a:f on en0 ifscope [ethernet]
? (192.168.1.6) at (incomplete) on en0 ifscope [ethernet]
"""
        parsed = wifi_scanner.parse_arp_output(sample)
        self.assertEqual(
            parsed,
            {
                "192.168.1.1": "08:63:32:61:FB:C3",
                "192.168.1.5": "08:00:27:01:0A:0F",
            },
        )


class TestScanAndCli(unittest.TestCase):
    def test_scan_filters_and_formats(self):
        arp_data = {
            "192.168.1.0": "AA:AA:AA:AA:AA:00",     # network addr -> excluded
            "192.168.1.1": "08:63:32:61:FB:C3",     # active
            "192.168.1.20": "11:22:33:44:55:66",    # arp-cached
            "192.168.1.255": "AA:AA:AA:AA:AA:FF",   # broadcast -> excluded
            "224.0.0.22": "01:00:5E:00:00:16",      # multicast -> excluded
            "10.0.0.5": "AA:BB:CC:DD:EE:FF",        # outside subnet -> excluded
        }

        def fake_probe(ip, timeout=0.5, use_tcp=True):
            return str(ip) == "192.168.1.1"

        with (
            mock.patch.object(wifi_scanner, "probe_host", side_effect=fake_probe),
            mock.patch.object(wifi_scanner, "get_arp_table", return_value=arp_data),
            mock.patch.object(wifi_scanner, "get_local_ip", return_value=None),
            mock.patch.object(wifi_scanner, "get_hostname", side_effect=lambda ip: f"host-{ip}"),
        ):
            devices = wifi_scanner.scan("192.168.1.0/29", workers=4, quiet=True)

        # /29 covers 192.168.1.0 - 192.168.1.7, so .20 is outside /29
        self.assertEqual(
            devices,
            [
                {
                    "ip": "192.168.1.1",
                    "mac": "08:63:32:61:FB:C3",
                    "hostname": "host-192.168.1.1",
                    "status": "active",
                    "vendor": "Unknown",
                    "randomized_mac": False,
                }
            ],
        )

    def test_scan_includes_local_host_when_missing_from_arp(self):
        arp_data = {"192.168.1.1": "08:63:32:61:FB:C3"}
        with (
            mock.patch.object(wifi_scanner, "probe_host", side_effect=lambda ip, *_args: str(ip) == "192.168.1.1"),
            mock.patch.object(wifi_scanner, "get_arp_table", return_value=arp_data),
            mock.patch.object(wifi_scanner, "get_local_ip", return_value="192.168.1.5"),
            mock.patch.object(wifi_scanner, "get_local_mac", return_value="4C:23:38:AD:81:91"),
            mock.patch.object(wifi_scanner, "get_hostname", side_effect=lambda ip: f"host-{ip}"),
        ):
            devices = wifi_scanner.scan("192.168.1.0/29", workers=4, quiet=True)

        self.assertEqual([d["ip"] for d in devices], ["192.168.1.1", "192.168.1.5"])
        self.assertEqual(devices[1]["mac"], "4C:23:38:AD:81:91")
        self.assertEqual(devices[1]["status"], "active")

    def test_scan_large_subnet_guard(self):
        with self.assertRaises(ValueError):
            wifi_scanner.scan("10.0.0.0/16", force=False, quiet=True)

    def test_cli_json_and_output_file(self):
        mock_devices = [
            {
                "ip": "192.168.1.1",
                "mac": "08:63:32:61:FB:C3",
                "hostname": "router.local",
                "status": "active",
            }
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "scan.json")
            with mock.patch.object(wifi_scanner, "scan", return_value=mock_devices):
                rc = wifi_scanner.main(["192.168.1.0/24", "--json", "-o", out_path])
            self.assertEqual(rc, 0)
            with open(out_path, encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertEqual(loaded, mock_devices)

    def test_cli_invalid_cidr_returns_2(self):
        rc = wifi_scanner.main(["not-a-cidr"])
        self.assertEqual(rc, 2)


class TestDraft2SecurityIntelligence(unittest.TestCase):
    def test_randomized_mac_detection(self):
        self.assertFalse(wifi_scanner.is_randomized_mac("08:63:32:61:FB:C3"))
        self.assertFalse(wifi_scanner.is_randomized_mac("B8:27:EB:11:22:33"))
        self.assertTrue(wifi_scanner.is_randomized_mac("E2:B8:C9:4B:E3:4F"))
        self.assertTrue(wifi_scanner.is_randomized_mac("0A:AE:F4:92:48:75"))
        self.assertTrue(wifi_scanner.is_randomized_mac("CA:36:D6:54:FA:D9"))
        self.assertFalse(wifi_scanner.is_randomized_mac("invalid"))

    def test_lookup_mac_vendor(self):
        self.assertEqual(wifi_scanner.lookup_mac_vendor("B8:27:EB:01:02:03"), "Raspberry Pi")
        self.assertEqual(wifi_scanner.lookup_mac_vendor("50-C7-BF-AA-BB-CC"), "TP-Link")
        self.assertEqual(wifi_scanner.lookup_mac_vendor("E2:B8:C9:4B:E3:4F"), "Private / Randomized")
        self.assertEqual(wifi_scanner.lookup_mac_vendor("08:63:32:61:FB:C3"), "Unknown")

    def test_analyze_arp_integrity(self):
        clean_devices = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3"},
            {"ip": "192.168.1.5", "mac": "E2:B8:C9:4B:E3:4F"},
        ]
        res_clean = wifi_scanner.analyze_arp_integrity(clean_devices)
        self.assertEqual(res_clean["status"], "clean")
        self.assertEqual(res_clean["duplicate_macs"], [])

        spoof_devices = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3"},
            {"ip": "192.168.1.50", "mac": "08:63:32:61:FB:C3"},
        ]
        res_warn = wifi_scanner.analyze_arp_integrity(spoof_devices)
        self.assertEqual(res_warn["status"], "warning")
        self.assertEqual(
            res_warn["duplicate_macs"],
            [{"mac": "08:63:32:61:FB:C3", "ips": ["192.168.1.1", "192.168.1.50"]}],
        )


class TestDraft3Baseline(unittest.TestCase):
    def test_save_and_load_baseline(self):
        devices = [
            {"ip": "192.168.1.10", "mac": "aa-bb-cc-dd-ee-10", "hostname": "laptop"},
            {"ip": "192.168.1.1", "mac": "08:63:32:61:fb:c3", "hostname": "router.local"},
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "nested", "baseline.json")
            saved = wifi_scanner.save_baseline(path, devices, network="192.168.1.0/24")
            self.assertEqual(saved["version"], 1)
            self.assertEqual(saved["network"], "192.168.1.0/24")
            self.assertEqual([d["ip"] for d in saved["devices"]], ["192.168.1.1", "192.168.1.10"])
            self.assertEqual(saved["devices"][1]["mac"], "AA:BB:CC:DD:EE:10")

            loaded = wifi_scanner.load_baseline(path)
            self.assertEqual(loaded["devices"], saved["devices"])

            list_path = os.path.join(tmpdir, "plain_list.json")
            with open(list_path, "w", encoding="utf-8") as f:
                json.dump(devices, f)
            loaded_list = wifi_scanner.load_baseline(list_path)
            self.assertEqual(len(loaded_list["devices"]), 2)

            bad_path = os.path.join(tmpdir, "bad.json")
            with open(bad_path, "w", encoding="utf-8") as f:
                f.write("{not-json")
            with self.assertRaises(ValueError):
                wifi_scanner.load_baseline(bad_path)

            with self.assertRaises(ValueError):
                wifi_scanner.load_baseline(os.path.join(tmpdir, "missing.json"))

    def test_compare_baseline_labels(self):
        baseline = {
            "version": 1,
            "network": "192.168.1.0/24",
            "devices": [
                {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3", "hostname": "router"},
                {"ip": "192.168.1.20", "mac": "11:22:33:44:55:66", "hostname": "nas"},
                {"ip": "192.168.1.30", "mac": "AA:BB:CC:DD:EE:30", "hostname": "printer"},
            ],
        }
        current = [
            {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3", "hostname": "router", "status": "active"},
            {"ip": "192.168.1.20", "mac": "DE:AD:BE:EF:00:01", "hostname": "nas", "status": "active"},
            {"ip": "192.168.1.99", "mac": "E2:B8:C9:4B:E3:99", "hostname": "Unknown", "status": "active"},
        ]

        report = wifi_scanner.compare_baseline(current, baseline)
        self.assertEqual(report["status"], "alert")
        self.assertEqual(
            report["counts"],
            {"TRUSTED": 1, "NEW": 1, "MAC_CHANGED": 1, "MISSING": 1},
        )
        by_ip = {d["ip"]: d for d in report["devices"]}
        self.assertEqual(by_ip["192.168.1.1"]["baseline_status"], "TRUSTED")
        self.assertEqual(by_ip["192.168.1.20"]["baseline_status"], "MAC_CHANGED")
        self.assertEqual(by_ip["192.168.1.20"]["expected_mac"], "11:22:33:44:55:66")
        self.assertEqual(by_ip["192.168.1.99"]["baseline_status"], "NEW")
        self.assertEqual(len(report["missing_devices"]), 1)
        self.assertEqual(report["missing_devices"][0]["ip"], "192.168.1.30")
        self.assertEqual(report["missing_devices"][0]["baseline_status"], "MISSING")
        self.assertEqual(report["missing_devices"][0]["status"], "missing")

        clean_report = wifi_scanner.compare_baseline(
            [
                {"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3", "hostname": "router", "status": "active"},
                {"ip": "192.168.1.20", "mac": "11:22:33:44:55:66", "hostname": "nas", "status": "active"},
                {"ip": "192.168.1.30", "mac": "AA:BB:CC:DD:EE:30", "hostname": "printer", "status": "active"},
            ],
            baseline,
        )
        self.assertEqual(clean_report["status"], "clean")

        degraded_report = wifi_scanner.compare_baseline(
            [{"ip": "192.168.1.1", "mac": "08:63:32:61:FB:C3", "hostname": "router", "status": "active"}],
            baseline,
        )
        self.assertEqual(degraded_report["status"], "degraded")

    def test_cli_save_and_compare_baseline(self):
        trusted_scan = [
            {
                "ip": "192.168.1.1",
                "mac": "08:63:32:61:FB:C3",
                "hostname": "router.local",
                "status": "active",
                "vendor": "Unknown",
                "randomized_mac": False,
            },
            {
                "ip": "192.168.1.10",
                "mac": "B8:27:EB:11:22:33",
                "hostname": "pi.local",
                "status": "active",
                "vendor": "Raspberry Pi",
                "randomized_mac": False,
            },
        ]
        second_scan = [
            {
                "ip": "192.168.1.1",
                "mac": "08:63:32:61:FB:C3",
                "hostname": "router.local",
                "status": "active",
                "vendor": "Unknown",
                "randomized_mac": False,
            },
            {
                "ip": "192.168.1.55",
                "mac": "E2:B8:C9:4B:E3:4F",
                "hostname": "Unknown",
                "status": "active",
                "vendor": "Private / Randomized",
                "randomized_mac": True,
            },
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            base_path = os.path.join(tmpdir, "baseline.json")
            out_json = os.path.join(tmpdir, "diff.json")
            out_csv = os.path.join(tmpdir, "diff.csv")

            with mock.patch.object(wifi_scanner, "scan", return_value=trusted_scan):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc_save = wifi_scanner.main(["192.168.1.0/24", "--save-baseline", base_path, "--json"])
            self.assertEqual(rc_save, 0)
            self.assertTrue(os.path.exists(base_path))

            with mock.patch.object(wifi_scanner, "scan", return_value=second_scan):
                rc_diff = wifi_scanner.main(
                    ["192.168.1.0/24", "--baseline", base_path, "--json", "-o", out_json]
                )
                rc_csv = wifi_scanner.main(
                    ["192.168.1.0/24", "--baseline", base_path, "--csv", "-o", out_csv]
                )
            self.assertEqual(rc_diff, 0)
            self.assertEqual(rc_csv, 0)

            report = wifi_scanner.compare_baseline(
                [
                    {
                        "ip": "192.168.1.1",
                        "mac": "DE:AD:BE:EF:00:01",
                        "hostname": "router.local",
                        "status": "active",
                        "vendor": "Unknown",
                    }
                ],
                wifi_scanner.load_baseline(base_path),
            )
            table_out = wifi_scanner.format_table(report["devices"], baseline_report=report)
            self.assertIn("MAC_CHANGED", table_out)
            self.assertIn("MISSING", table_out)
            self.assertIn("expected 08:63:32:61:FB:C3", table_out)

            with open(out_json, encoding="utf-8") as f:
                diff_rows = json.load(f)
            labels = {d["ip"]: d["baseline_status"] for d in diff_rows}
            self.assertEqual(
                labels,
                {
                    "192.168.1.1": "TRUSTED",
                    "192.168.1.55": "NEW",
                    "192.168.1.10": "MISSING",
                },
            )

            with open(out_csv, encoding="utf-8") as f:
                csv_text = f.read()
            self.assertIn("baseline_status", csv_text)
            self.assertIn("MISSING", csv_text)

            rc_missing = wifi_scanner.main(["192.168.1.0/24", "--baseline", os.path.join(tmpdir, "nope.json")])
            self.assertEqual(rc_missing, 2)


class TestZenmapBabyStep1(unittest.TestCase):
    def test_inspect_host_ports_open_closed_filtered(self):
        class FakeSocket:
            def __init__(self, behavior):
                self.behavior = behavior
                self.port = None

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, _t):
                return None

            def connect_ex(self, addr):
                self.port = addr[1]
                kind = self.behavior[self.port]
                if kind == "open":
                    return 0
                if kind == "closed":
                    return errno.ECONNREFUSED
                return errno.ETIMEDOUT

            def sendall(self, _data):
                return None

            def recv(self, _size):
                if self.port == 22:
                    return b"SSH-2.0-OpenSSH_9.6\r\n"
                return b""

        behavior = {22: "open", 80: "closed", 23: "filtered"}
        with mock.patch.object(socket, "socket", side_effect=lambda *a, **kw: FakeSocket(behavior)):
            report = wifi_scanner.inspect_host_ports("192.168.1.1", ports=(22, 23, 80), timeout=0.3)

        self.assertEqual(report["ip"], "192.168.1.1")
        self.assertEqual(report["summary"], "1 OPEN / 3 CHECKED · RISK: CLEAN")
        self.assertEqual(report["exposure"]["rating"], "CLEAN")
        by_port = {p["port"]: p for p in report["ports"]}
        self.assertEqual({k: v["state"] for k, v in by_port.items()}, {22: "OPEN", 23: "FILTERED", 80: "CLOSED"})
        self.assertEqual(by_port[22]["banner"], "SSH-2.0-OpenSSH_9.6")
        self.assertEqual(by_port[80]["banner"], "")
        self.assertEqual(by_port[23]["banner"], "")

    def test_cli_ports_json_and_invalid_ip(self):
        fake_report = {
            "ip": "192.168.1.1",
            "ports": [
                {"port": 80, "service": "HTTP", "state": "OPEN", "latency_ms": 2.4},
                {"port": 22, "service": "SSH", "state": "FILTERED", "latency_ms": 500.0},
            ],
            "open_ports": [{"port": 80, "service": "HTTP", "state": "OPEN", "latency_ms": 2.4}],
            "summary": "1 OPEN / 2 CHECKED",
        }
        buf = io.StringIO()
        with mock.patch.object(wifi_scanner, "inspect_host_ports", return_value=fake_report):
            with contextlib.redirect_stdout(buf):
                rc = wifi_scanner.main(["--ports", "192.168.1.1", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue()), fake_report)

        table_text = wifi_scanner.format_port_report(fake_report)
        self.assertIn("80/tcp", table_text)
        self.assertIn("1 OPEN / 2 CHECKED", table_text)

        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(wifi_scanner.main(["--ports", "not-an-ip"]), 2)


class TestZenmapBabyStep2(unittest.TestCase):
    def test_banner_helpers_clean_and_http(self):
        self.assertEqual(
            wifi_scanner._clean_banner_text(b"\xff\xfb\x01  Welcome\tTelnet\r\nSecond line\r\n"),
            "Welcome Telnet",
        )
        self.assertEqual(wifi_scanner._clean_banner_text(b""), "")
        self.assertEqual(
            wifi_scanner._parse_http_banner(
                b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n"
            ),
            "HTTP/1.1 200 OK \u00b7 nginx/1.24.0",
        )
        self.assertEqual(
            wifi_scanner._parse_http_banner(b"HTTP/1.0 404 Not Found\r\n\r\n"),
            "HTTP/1.0 404 Not Found",
        )

    def test_inspect_host_ports_grabs_banners_and_skips_binary_ports(self):
        calls = {"sent": {}, "recv": []}

        class FakeSocket:
            def __init__(self):
                self.port = None

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, _t):
                return None

            def connect_ex(self, addr):
                self.port = addr[1]
                return 0

            def sendall(self, data):
                calls["sent"][self.port] = data

            def recv(self, _size):
                calls["recv"].append(self.port)
                if self.port == 21:
                    return b"220 Lab FTP Ready\r\n"
                if self.port == 22:
                    return b"SSH-2.0-OpenSSH_9.6\r\n"
                if self.port == 23:
                    raise socket.timeout("timed out")
                if self.port == 80:
                    return b"HTTP/1.0 200 OK\r\nServer: TinyHTTP/0.1\r\n\r\n"
                return b""

        with mock.patch.object(socket, "socket", side_effect=lambda *a, **kw: FakeSocket()):
            report = wifi_scanner.inspect_host_ports(
                "192.168.1.1", ports=(21, 22, 23, 80, 443, 445, 3389), timeout=0.3
            )

        by_port = {p["port"]: p for p in report["ports"]}
        self.assertEqual(by_port[21]["banner"], "220 Lab FTP Ready")
        self.assertEqual(by_port[22]["banner"], "SSH-2.0-OpenSSH_9.6")
        self.assertEqual(by_port[23]["state"], "OPEN")
        self.assertEqual(by_port[23]["banner"], "")
        self.assertEqual(by_port[80]["banner"], "HTTP/1.0 200 OK \u00b7 TinyHTTP/0.1")
        self.assertIn(b"HEAD / HTTP/1.0\r\nHost: 192.168.1.1\r\n", calls["sent"][80])
        # TLS/binary ports should not be banner-probed
        for skipped in (443, 445, 3389):
            self.assertNotIn(skipped, calls["recv"])
            self.assertEqual(by_port[skipped]["banner"], "")

        table_text = wifi_scanner.format_port_report(report)
        self.assertIn("BANNER", table_text)
        self.assertIn("SSH-2.0-OpenSSH_9.6", table_text)
        self.assertIn("HTTP/1.0 200 OK \u00b7 TinyHTTP/0.1", table_text)

    def test_cli_ports_csv_includes_banner(self):
        fake_report = {
            "ip": "192.168.1.1",
            "ports": [
                {
                    "port": 22,
                    "service": "SSH",
                    "state": "OPEN",
                    "latency_ms": 1.2,
                    "banner": "SSH-2.0-OpenSSH_9.6",
                }
            ],
            "open_ports": [],
            "summary": "1 OPEN / 1 CHECKED",
        }
        buf = io.StringIO()
        with mock.patch.object(wifi_scanner, "inspect_host_ports", return_value=fake_report):
            with contextlib.redirect_stdout(buf):
                rc = wifi_scanner.main(["--ports", "192.168.1.1", "--csv"])
        self.assertEqual(rc, 0)
        csv_out = buf.getvalue()
        self.assertIn("port,service,state,risk,risk_note,latency_ms,banner", csv_out)
        self.assertIn("SSH-2.0-OpenSSH_9.6", csv_out)


class TestZenmapBabyStep3(unittest.TestCase):
    def test_rate_port_exposure_and_summary(self):
        self.assertEqual(wifi_scanner.rate_port_exposure(21, "OPEN"), ("FLAGGED", "Cleartext FTP"))
        self.assertEqual(wifi_scanner.rate_port_exposure(23, "OPEN"), ("FLAGGED", "Cleartext Telnet"))
        self.assertEqual(wifi_scanner.rate_port_exposure(80, "OPEN"), ("REVIEW", "Unencrypted HTTP"))
        self.assertEqual(wifi_scanner.rate_port_exposure(445, "OPEN"), ("REVIEW", "SMB file sharing"))
        self.assertEqual(wifi_scanner.rate_port_exposure(443, "OPEN")[0], "CLEAN")
        self.assertEqual(wifi_scanner.rate_port_exposure(21, "FILTERED"), ("NONE", ""))

        clean_exp = wifi_scanner.summarize_exposure([
            {"port": 22, "service": "SSH", "state": "OPEN", "risk": "CLEAN", "risk_note": "Encrypted"},
            {"port": 21, "service": "FTP", "state": "FILTERED", "risk": "NONE", "risk_note": ""},
        ])
        self.assertEqual(clean_exp["rating"], "CLEAN")

        review_exp = wifi_scanner.summarize_exposure([
            {"port": 80, "service": "HTTP", "state": "OPEN", "risk": "REVIEW", "risk_note": "Unencrypted HTTP"},
        ])
        self.assertEqual(review_exp["rating"], "REVIEW")
        self.assertEqual(review_exp["review_count"], 1)

        flagged_exp = wifi_scanner.summarize_exposure([
            {"port": 21, "service": "FTP", "state": "OPEN", "risk": "FLAGGED", "risk_note": "Cleartext FTP"},
            {"port": 80, "service": "HTTP", "state": "OPEN", "risk": "REVIEW", "risk_note": "Unencrypted HTTP"},
        ])
        self.assertEqual(flagged_exp["rating"], "FLAGGED")
        self.assertEqual(flagged_exp["flagged_count"], 1)
        self.assertEqual(flagged_exp["review_count"], 1)
        self.assertIn("21/FTP: Cleartext FTP", flagged_exp["reasons"])

    def test_inspect_host_ports_includes_exposure_and_table_risk(self):
        class FakeSocket:
            def __init__(self):
                self.port = None

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, _t):
                return None

            def connect_ex(self, addr):
                self.port = addr[1]
                return 0 if self.port in (23, 80, 443) else errno.ECONNREFUSED

            def sendall(self, _data):
                return None

            def recv(self, _size):
                return b""

        with mock.patch.object(socket, "socket", side_effect=lambda *a, **kw: FakeSocket()):
            report = wifi_scanner.inspect_host_ports("192.168.1.1", ports=(21, 23, 80, 443), timeout=0.3)

        self.assertEqual(report["exposure"]["rating"], "FLAGGED")
        self.assertIn("RISK: FLAGGED", report["summary"])
        by_port = {p["port"]: p for p in report["ports"]}
        self.assertEqual(by_port[21]["risk"], "NONE")
        self.assertEqual(by_port[23]["risk"], "FLAGGED")
        self.assertEqual(by_port[80]["risk"], "REVIEW")
        self.assertEqual(by_port[443]["risk"], "CLEAN")

        table_out = wifi_scanner.format_port_report(report)
        self.assertIn("RISK", table_out)
        self.assertIn("FLAGGED", table_out)
        self.assertIn("23/Telnet: Cleartext Telnet", table_out)


if __name__ == "__main__":
    unittest.main()
