import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import audit_log
import web_ui


class TestAuditLogger(unittest.TestCase):
    def test_record_filter_rotate_and_clear(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "workbench.jsonl"
            logger = audit_log.AuditLogger(log_path=log_path, max_bytes=450, backup_count=2)
            try:
                logger.record("INFO", "scan.start", "Started scan on 192.0.2.0/24")
                logger.record("ALERT", "ports.check", "FLAGGED 21/FTP on 192.0.2.1")
                for i in range(8):
                    logger.record("WARNING", "test.rot", f"Rotation padding message #{i} " + ("x" * 60))

                all_ev = logger.get_events(limit=50)
                self.assertEqual(all_ev["total"], 10)
                self.assertEqual(logger.get_events(level="ALERT")["returned"], 1)
                self.assertEqual(logger.get_events(query="192.0.2.1")["returned"], 1)
                # Confirm rotation occurred
                self.assertTrue((Path(tmpdir) / "workbench.jsonl.1").exists())

                logger.clear()
                after = logger.get_events(limit=50)
                self.assertEqual(after["total"], 1)
                self.assertEqual(after["events"][0]["event"], "logs.clear")
            finally:
                logger.close()


class TestWebSecurityHardening(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.baseline_path = os.path.join(self.tmpdir.name, "baseline.json")
        self.log_path = os.path.join(self.tmpdir.name, "audit.jsonl")
        self.server = web_ui.create_server(
            "127.0.0.1", 0, baseline_path=self.baseline_path, log_path=self.log_path
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.audit_logger.close()
        self.server.shutdown()
        self.server.server_close()
        self.tmpdir.cleanup()

    def _req(self, path, method="GET", body=None, headers=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = dict(headers or {})
        if body is not None:
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), err.read().decode("utf-8")

    def test_security_headers_on_html_and_json(self):
        st_html, hdr_html, _ = self._req("/")
        self.assertEqual(st_html, 200)
        self.assertEqual(hdr_html.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdr_html.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdr_html.get("Referrer-Policy"), "no-referrer")
        self.assertIn("default-src 'self'", hdr_html.get("Content-Security-Policy", ""))

        st_api, hdr_api, _ = self._req("/api/health")
        self.assertEqual(st_api, 200)
        self.assertEqual(hdr_api.get("X-Content-Type-Options"), "nosniff")

    def test_csrf_blocks_cross_origin_and_logs_alert(self):
        st_bad, _, _ = self._req(
            "/api/baseline",
            method="DELETE",
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(st_bad, 403)

        st_same, _, _ = self._req(
            "/api/wire/clear",
            method="POST",
            body={},
            headers={"Origin": f"http://127.0.0.1:{self.port}"},
        )
        self.assertEqual(st_same, 200)

        st_logs, _, logs_body = self._req("/api/logs?level=ALERT")
        self.assertEqual(st_logs, 200)
        events = json.loads(logs_body)["events"]
        self.assertTrue(any(e["event"] == "security.csrf_blocked" for e in events))

        st_clr, _, _ = self._req("/api/logs/clear", method="POST", body={})
        self.assertEqual(st_clr, 200)

    def test_sanitize_filename_strips_traversal(self):
        self.assertEqual(web_ui._sanitize_filename("../../evil/capture.pcap"), "capture.pcap")
        self.assertEqual(web_ui._sanitize_filename(r"C:\secret\..\dump.pcap"), "dump.pcap")
        self.assertEqual(web_ui._sanitize_filename(".."), "upload.pcap")


if __name__ == "__main__":
    unittest.main()
