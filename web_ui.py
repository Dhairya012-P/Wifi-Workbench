#!/usr/bin/env python3
"""
Web Dashboard UI for Universal Network Scanner (pure Python stdlib).

Usage:
    python web_ui.py
    python web_ui.py --port 8765 --no-browser
"""

import argparse
import base64
import binascii
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser

import audit_log
import wifi_scanner
import wire_tap

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"
DEFAULT_BASELINE_PATH = Path(__file__).resolve().parent / wifi_scanner.DEFAULT_BASELINE_FILE
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
}


def _apply_baseline(devices, baseline_path):
    """Compare devices against baseline_path if it exists; return (devices, report_or_none)."""
    path = Path(baseline_path)
    if not path.exists():
        cleaned = []
        for d in devices:
            entry = dict(d)
            entry.pop("baseline_status", None)
            entry.pop("expected_mac", None)
            cleaned.append(entry)
        return cleaned, None
    try:
        baseline = wifi_scanner.load_baseline(path)
    except ValueError as exc:
        return devices, {
            "status": "error",
            "baseline_count": 0,
            "counts": {"TRUSTED": 0, "NEW": 0, "MAC_CHANGED": 0, "MISSING": 0},
            "missing_devices": [],
            "summary": f"BASELINE ERROR: {exc}",
        }
    report = wifi_scanner.compare_baseline(devices, baseline)
    return report["devices"], {
        "status": report["status"],
        "baseline_count": report["baseline_count"],
        "network": report["network"],
        "updated_at": report["updated_at"],
        "counts": report["counts"],
        "missing_devices": report["missing_devices"],
        "summary": report["summary"],
    }


def _add_security_headers(handler):
    for key, val in SECURITY_HEADERS.items():
        handler.send_header(key, val)


def _is_trusted_origin(handler):
    """Block cross-origin browser state-changing requests (CSRF guard)."""
    origin = (handler.headers.get("Origin") or "").strip()
    if not origin:
        return True  # Non-browser CLI / local scripts omit Origin
    parsed_origin = urllib.parse.urlparse(origin)
    if parsed_origin.scheme not in ("http", "https") or not parsed_origin.netloc:
        return False
    host = (handler.headers.get("Host") or "").strip().lower()
    origin_netloc = parsed_origin.netloc.lower()
    if host and origin_netloc == host:
        return True
    origin_host = (parsed_origin.hostname or "").lower()
    host_only = host.split(":")[0]
    if origin_host in ("127.0.0.1", "localhost") and host_only in ("127.0.0.1", "localhost"):
        return origin_netloc.split(":")[-1] == (host.split(":")[-1] if ":" in host else "")
    return False


def _sanitize_filename(name, fallback="upload.pcap"):
    cleaned = Path(str(name or "").replace("\\", "/")).name.strip()
    if not cleaned or cleaned in (".", ".."):
        return fallback
    return cleaned[:120]


def _send_json(handler, status, payload):
    body = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    _add_security_headers(handler)
    handler.end_headers()
    handler.wfile.write(body)


def _validate_scan_payload(payload):
    """Validate and normalize scan request JSON; raise ValueError on invalid input."""
    target = str(payload.get("target") or "").strip() or wifi_scanner.get_default_network()
    net = ipaddress.ip_network(target, strict=False)

    try:
        workers = int(payload.get("workers", 64))
        timeout = float(payload.get("timeout", 0.5))
    except (TypeError, ValueError) as exc:
        raise ValueError("workers and timeout must be numeric.") from exc

    if workers < 1 or workers > 512:
        raise ValueError("workers must be between 1 and 512.")
    if timeout <= 0 or timeout > 10:
        raise ValueError("timeout must be between 0 and 10 seconds.")

    ping_only = bool(payload.get("ping_only", False))
    force = bool(payload.get("force", False))

    total_hosts = max(0, net.num_addresses - 2) if net.prefixlen < 31 else net.num_addresses
    if total_hosts > wifi_scanner.MAX_HOSTS_DEFAULT and not force:
        raise ValueError(
            f"Subnet {net} has {total_hosts} hosts (limit {wifi_scanner.MAX_HOSTS_DEFAULT}). "
            "Enable Force >4096 hosts to scan larger ranges."
        )

    return {
        "target": str(net),
        "workers": workers,
        "timeout": timeout,
        "ping_only": ping_only,
        "force": force,
        "total_hosts": total_hosts,
    }


class ScanJobStore:
    """Thread-safe in-memory store for scan jobs."""

    def __init__(self, baseline_path=None):
        self.lock = threading.Lock()
        self.jobs = {}
        self.active_job_id = None
        self.last_completed_job_id = None
        self.baseline_path = Path(baseline_path) if baseline_path else DEFAULT_BASELINE_PATH

    def try_start(self, params):
        """Register a new scan job or return None if one is already running."""
        with self.lock:
            if self.active_job_id is not None:
                active = self.jobs.get(self.active_job_id)
                if active and active["phase"] not in ("done", "error"):
                    return None

            job_id = uuid.uuid4().hex[:12]
            self.jobs[job_id] = {
                "job_id": job_id,
                "target": params["target"],
                "gateway_ip": wifi_scanner.infer_gateway_ip(params["target"]),
                "local_ip": wifi_scanner.get_local_ip(),
                "phase": "probing",
                "completed": 0,
                "total": params["total_hosts"],
                "started_at": time.perf_counter(),
                "elapsed_seconds": 0.0,
                "devices": [],
                "arp_integrity": None,
                "baseline_report": None,
                "error": None,
            }
            self.active_job_id = job_id
            return job_id

    def update_progress(self, job_id, info):
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return
            job["phase"] = info.get("phase", job["phase"])
            job["completed"] = info.get("completed", job["completed"])
            job["total"] = info.get("total", job["total"])
            job["elapsed_seconds"] = round(time.perf_counter() - job["started_at"], 2)

    def finish(self, job_id, devices):
        annotated_devices, baseline_report = _apply_baseline(devices, self.baseline_path)
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return
            job["phase"] = "done"
            job["devices"] = annotated_devices
            job["arp_integrity"] = wifi_scanner.analyze_arp_integrity(annotated_devices)
            job["baseline_report"] = baseline_report
            job["completed"] = len(annotated_devices)
            job["total"] = len(annotated_devices)
            job["elapsed_seconds"] = round(time.perf_counter() - job["started_at"], 2)
            self.last_completed_job_id = job_id
            if self.active_job_id == job_id:
                self.active_job_id = None

    def latest_scan(self):
        with self.lock:
            if not self.last_completed_job_id:
                return None, None
            job = self.jobs.get(self.last_completed_job_id)
            if not job or job["phase"] != "done":
                return None, None
            return list(job["devices"]), job["target"]

    def reapply_baseline(self):
        with self.lock:
            if not self.last_completed_job_id:
                return
            job = self.jobs.get(self.last_completed_job_id)
            if not job or job["phase"] != "done":
                return
            devices_copy = list(job["devices"])
        annotated_devices, baseline_report = _apply_baseline(devices_copy, self.baseline_path)
        with self.lock:
            job = self.jobs.get(self.last_completed_job_id)
            if job and job["phase"] == "done":
                job["devices"] = annotated_devices
                job["baseline_report"] = baseline_report

    def fail(self, job_id, error_msg):
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return
            job["phase"] = "error"
            job["error"] = error_msg
            job["elapsed_seconds"] = round(time.perf_counter() - job["started_at"], 2)
            if self.active_job_id == job_id:
                self.active_job_id = None

    def snapshot(self, job_id):
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return None
            snap = dict(job)
            if snap["phase"] not in ("done", "error"):
                snap["elapsed_seconds"] = round(time.perf_counter() - snap["started_at"], 2)
            snap.pop("started_at", None)
            return snap


def make_handler(job_store, wire_counter=None, logger=None):
    """Create a request handler bound to ScanJobStore, WireTapCounter, and AuditLogger."""
    if wire_counter is None:
        wire_counter = wire_tap.WireTapCounter()
    if logger is None:
        logger = audit_log.AuditLogger()

    class ScannerRequestHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _guard_csrf(self, path):
            if not _is_trusted_origin(self):
                origin = (self.headers.get("Origin") or "").strip()[:120]
                logger.record(
                    "ALERT",
                    "security.csrf_blocked",
                    f"Blocked cross-origin {self.command} to {path}.",
                    {"origin": origin},
                )
                _send_json(self, HTTPStatus.FORBIDDEN, {"error": "Cross-origin request blocked."})
                return False
            return True

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                if not STATIC_INDEX.exists():
                    _send_json(self, HTTPStatus.NOT_FOUND, {"error": "Dashboard HTML not found."})
                    return
                html_bytes = STATIC_INDEX.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                _add_security_headers(self)
                self.end_headers()
                self.wfile.write(html_bytes)
                return

            if path == "/api/defaults":
                default_net = wifi_scanner.get_default_network()
                baseline_exists = job_store.baseline_path.exists()
                baseline_count = 0
                if baseline_exists:
                    try:
                        baseline_count = len(wifi_scanner.load_baseline(job_store.baseline_path)["devices"])
                    except ValueError:
                        baseline_count = 0
                _send_json(
                    self,
                    HTTPStatus.OK,
                    {
                        "default_network": default_net,
                        "local_ip": wifi_scanner.get_local_ip(),
                        "gateway_ip": wifi_scanner.infer_gateway_ip(default_net),
                        "max_hosts_default": wifi_scanner.MAX_HOSTS_DEFAULT,
                        "baseline_exists": baseline_exists,
                        "baseline_count": baseline_count,
                    },
                )
                return

            if path == "/api/baseline":
                if not job_store.baseline_path.exists():
                    _send_json(
                        self,
                        HTTPStatus.OK,
                        {
                            "exists": False,
                            "path": job_store.baseline_path.name,
                            "network": None,
                            "updated_at": None,
                            "count": 0,
                            "devices": [],
                        },
                    )
                    return
                try:
                    data = wifi_scanner.load_baseline(job_store.baseline_path)
                except ValueError as exc:
                    _send_json(self, HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
                _send_json(
                    self,
                    HTTPStatus.OK,
                    {
                        "exists": True,
                        "path": job_store.baseline_path.name,
                        "network": data["network"],
                        "updated_at": data["updated_at"],
                        "count": len(data["devices"]),
                        "devices": data["devices"],
                    },
                )
                return

            if path == "/api/health":
                _send_json(self, HTTPStatus.OK, {"status": "ok"})
                return

            if path == "/api/logs":
                query = urllib.parse.parse_qs(parsed.query)
                try:
                    limit = int(query.get("limit", ["100"])[0])
                except ValueError:
                    limit = 100
                level = query.get("level", [""])[0]
                search = query.get("q", [""])[0]
                _send_json(self, HTTPStatus.OK, logger.get_events(limit=limit, level=level, query=search))
                return

            if path == "/api/wire/interfaces":
                _send_json(
                    self,
                    HTTPStatus.OK,
                    {"interfaces": wire_tap.list_capture_interfaces()},
                )
                return

            if path == "/api/wire/status":
                _send_json(self, HTTPStatus.OK, wire_counter.snapshot())
                return

            if path == "/api/wire/packets":
                query = urllib.parse.parse_qs(parsed.query)
                try:
                    limit = int(query.get("limit", ["250"])[0])
                except ValueError:
                    limit = 250
                protocol = query.get("protocol", [""])[0]
                search = query.get("q", [""])[0]
                alerts_only = query.get("alerts", ["0"])[0] in ("1", "true", "yes")
                _send_json(
                    self,
                    HTTPStatus.OK,
                    wire_counter.get_packets(
                        limit=limit,
                        protocol=protocol,
                        query=search,
                        alerts_only=alerts_only,
                    ),
                )
                return

            if path == "/api/wire/streams":
                _send_json(self, HTTPStatus.OK, {"streams": wire_counter.get_streams()})
                return

            if path == "/api/wire/stream":
                query = urllib.parse.parse_qs(parsed.query)
                key = query.get("key", [""])[0].strip()
                if not key:
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": "key is required."})
                    return
                stream = wire_counter.get_stream(key)
                if stream is None:
                    _send_json(self, HTTPStatus.NOT_FOUND, {"error": "TCP stream not found."})
                    return
                _send_json(self, HTTPStatus.OK, stream)
                return

            if path == "/api/wire/pcap/export":
                pcap_bytes = wire_counter.export_pcap_bytes()
                logger.record(
                    "INFO",
                    "wire.pcap_export",
                    "Exported capture to .pcap.",
                    {"bytes": len(pcap_bytes)},
                )
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
                self.send_header("Content-Disposition", 'attachment; filename="capture.pcap"')
                self.send_header("Content-Length", str(len(pcap_bytes)))
                self.send_header("Cache-Control", "no-store")
                _add_security_headers(self)
                self.end_headers()
                self.wfile.write(pcap_bytes)
                return

            if path.startswith("/api/scan/"):
                job_id = path[len("/api/scan/"):].strip("/")
                snap = job_store.snapshot(job_id)
                if snap is None:
                    _send_json(self, HTTPStatus.NOT_FOUND, {"error": "Scan job not found."})
                    return
                _send_json(self, HTTPStatus.OK, snap)
                return

            _send_json(self, HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def _read_json_body(self, max_bytes=1024 * 1024):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ValueError("Invalid Content-Length") from exc
            if length < 0:
                raise ValueError("Invalid Content-Length")
            if length > max_bytes:
                raise ValueError(f"Request body exceeds limit ({max_bytes // (1024 * 1024)} MB).")
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError("Malformed JSON body") from exc
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
            return payload

        def do_DELETE(self):
            parsed = urllib.parse.urlparse(self.path)
            if not self._guard_csrf(parsed.path):
                return
            if parsed.path != "/api/baseline":
                _send_json(self, HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            if job_store.baseline_path.exists():
                job_store.baseline_path.unlink()
            job_store.reapply_baseline()
            logger.record("WARNING", "baseline.clear", "Trusted baseline cleared.")
            _send_json(self, HTTPStatus.OK, {"cleared": True})

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            if not self._guard_csrf(parsed.path):
                return
            if parsed.path == "/api/logs/clear":
                entry = logger.clear()
                _send_json(self, HTTPStatus.OK, {"cleared": True, "entry": entry})
                return
            if parsed.path == "/api/baseline":
                try:
                    payload = self._read_json_body()
                except ValueError as exc:
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                devices = payload.get("devices")
                network = payload.get("network")
                if devices is None:
                    latest_devices, latest_target = job_store.latest_scan()
                    if latest_devices is None:
                        _send_json(
                            self,
                            HTTPStatus.BAD_REQUEST,
                            {"error": "No devices provided and no completed scan available."},
                        )
                        return
                    devices = latest_devices
                    network = network or latest_target

                if not isinstance(devices, list) or not devices:
                    _send_json(
                        self,
                        HTTPStatus.BAD_REQUEST,
                        {"error": "devices must be a non-empty list."},
                    )
                    return

                saved = wifi_scanner.save_baseline(job_store.baseline_path, devices, network=network)
                if not saved["devices"]:
                    if job_store.baseline_path.exists():
                        job_store.baseline_path.unlink()
                    _send_json(
                        self,
                        HTTPStatus.BAD_REQUEST,
                        {"error": "No valid device records (IP + MAC) to trust."},
                    )
                    return

                job_store.reapply_baseline()
                annotated_devices, baseline_report = _apply_baseline(devices, job_store.baseline_path)
                logger.record(
                    "INFO",
                    "baseline.save",
                    f"Saved trusted baseline ({len(saved['devices'])} device(s)).",
                    {"network": network, "count": len(saved["devices"])},
                )
                _send_json(
                    self,
                    HTTPStatus.OK,
                    {
                        "saved": True,
                        "path": job_store.baseline_path.name,
                        "count": len(saved["devices"]),
                        "updated_at": saved["updated_at"],
                        "baseline": saved,
                        "devices": annotated_devices,
                        "baseline_report": baseline_report,
                    },
                )
                return

            if parsed.path == "/api/ports":
                try:
                    payload = self._read_json_body()
                except ValueError as exc:
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                ip_raw = str(payload.get("ip") or "").strip()
                if not ip_raw:
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": "ip is required."})
                    return

                try:
                    report = wifi_scanner.inspect_host_ports(ip_raw)
                except ValueError as exc:
                    logger.record("WARNING", "ports.invalid", f"Rejected invalid port scan target: {exc}")
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                exposure = report.get("exposure") or {}
                rating = exposure.get("rating", "CLEAN")
                logger.record(
                    "ALERT" if rating == "FLAGGED" else ("WARNING" if rating == "REVIEW" else "INFO"),
                    "ports.check",
                    f"Port audit on {report['ip']}: {report['summary']}",
                    {"ip": report["ip"], "rating": rating, "open_count": len(report.get("open_ports", []))},
                )
                _send_json(self, HTTPStatus.OK, report)
                return

            if parsed.path == "/api/wire/start":
                try:
                    payload = self._read_json_body()
                except ValueError as exc:
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                iface = str(payload.get("interface") or "").strip()
                try:
                    snap = wire_counter.start(iface)
                except (ValueError, RuntimeError) as exc:
                    logger.record("WARNING", "wire.start_failed", f"Wire Tap start failed: {exc}")
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                logger.record("INFO", "wire.start", "Started live Wire Tap capture.", {"interface": iface[:80]})
                _send_json(self, HTTPStatus.OK, snap)
                return

            if parsed.path == "/api/wire/stop":
                snap = wire_counter.stop()
                logger.record(
                    "ALERT" if snap.get("alert_count", 0) > 0 else "INFO",
                    "wire.stop",
                    f"Stopped Wire Tap ({snap.get('packet_count', 0)} packets, {snap.get('alert_count', 0)} alerts).",
                    {"packets": snap.get("packet_count", 0), "alerts": snap.get("alert_count", 0)},
                )
                _send_json(self, HTTPStatus.OK, snap)
                return

            if parsed.path == "/api/wire/clear":
                logger.record("INFO", "wire.clear", "Cleared Wire Tap packet buffer.")
                _send_json(self, HTTPStatus.OK, wire_counter.clear())
                return

            if parsed.path == "/api/wire/pcap/import":
                try:
                    payload = self._read_json_body(max_bytes=18 * 1024 * 1024)
                except ValueError as exc:
                    logger.record("WARNING", "wire.pcap_rejected", f"Rejected .pcap upload: {exc}")
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                b64_data = str(payload.get("data_b64") or "").strip()
                filename = _sanitize_filename(payload.get("filename"), fallback="upload.pcap")
                if not b64_data:
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": "data_b64 is required."})
                    return
                try:
                    raw_pcap = base64.b64decode(b64_data, validate=True)
                except (binascii.Error, ValueError) as exc:
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": f"Invalid base64 data: {exc}"})
                    return
                try:
                    snap = wire_counter.load_pcap_bytes(raw_pcap, source_name=filename)
                except ValueError as exc:
                    logger.record("WARNING", "wire.pcap_invalid", f"Invalid .pcap '{filename}': {exc}")
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                logger.record(
                    "ALERT" if snap.get("alert_count", 0) > 0 else "INFO",
                    "wire.pcap_import",
                    f"Loaded {filename} ({snap.get('packet_count', 0)} packets, {snap.get('alert_count', 0)} alerts).",
                    {"filename": filename, "packets": snap.get("packet_count", 0), "alerts": snap.get("alert_count", 0)},
                )
                _send_json(self, HTTPStatus.OK, snap)
                return

            if parsed.path != "/api/scan":
                _send_json(self, HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return

            try:
                payload = self._read_json_body()
                params = _validate_scan_payload(payload)
            except ValueError as exc:
                _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            query = urllib.parse.parse_qs(parsed.query)
            sync_mode = query.get("sync", ["0"])[0] == "1"

            if sync_mode:
                started = time.perf_counter()
                try:
                    devices = wifi_scanner.scan(
                        params["target"],
                        workers=params["workers"],
                        timeout=params["timeout"],
                        use_tcp=not params["ping_only"],
                        force=params["force"],
                        quiet=True,
                    )
                except ValueError as exc:
                    _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                annotated_devices, baseline_report = _apply_baseline(devices, job_store.baseline_path)
                arp_info = wifi_scanner.analyze_arp_integrity(annotated_devices)
                if arp_info["status"] == "warning":
                    logger.record("ALERT", "arp.spoof_warning", arp_info["summary"], {"target": params["target"]})
                if baseline_report and baseline_report.get("status") == "alert":
                    logger.record("ALERT", "baseline.drift", baseline_report["summary"], {"target": params["target"]})
                logger.record(
                    "INFO",
                    "scan.sync_done",
                    f"Completed sync scan on {params['target']} ({len(annotated_devices)} host(s)).",
                    {"target": params["target"], "count": len(annotated_devices)},
                )
                _send_json(
                    self,
                    HTTPStatus.OK,
                    {
                        "target": params["target"],
                        "gateway_ip": wifi_scanner.infer_gateway_ip(params["target"]),
                        "local_ip": wifi_scanner.get_local_ip(),
                        "duration_seconds": round(time.perf_counter() - started, 3),
                        "count": len(annotated_devices),
                        "arp_integrity": arp_info,
                        "baseline_report": baseline_report,
                        "devices": annotated_devices,
                    },
                )
                return

            job_id = job_store.try_start(params)
            if job_id is None:
                logger.record("WARNING", "scan.conflict", "Rejected scan: another scan is already running.")
                _send_json(
                    self,
                    HTTPStatus.CONFLICT,
                    {"error": "A scan is already in progress."},
                )
                return

            logger.record("INFO", "scan.start", f"Started async scan on {params['target']}.", {"job_id": job_id})

            def runner():
                try:
                    devices = wifi_scanner.scan(
                        params["target"],
                        workers=params["workers"],
                        timeout=params["timeout"],
                        use_tcp=not params["ping_only"],
                        force=params["force"],
                        quiet=True,
                        progress_callback=lambda info: job_store.update_progress(job_id, info),
                    )
                    job_store.finish(job_id, devices)
                    snap = job_store.snapshot(job_id) or {}
                    arp_info = snap.get("arp_integrity") or {}
                    base_rep = snap.get("baseline_report") or {}
                    if arp_info.get("status") == "warning":
                        logger.record("ALERT", "arp.spoof_warning", arp_info.get("summary", ""), {"job_id": job_id})
                    if base_rep.get("status") == "alert":
                        logger.record("ALERT", "baseline.drift", base_rep.get("summary", ""), {"job_id": job_id})
                    logger.record(
                        "INFO",
                        "scan.done",
                        f"Finished scan on {params['target']} ({len(devices)} host(s)).",
                        {"job_id": job_id, "count": len(devices)},
                    )
                except Exception as exc:
                    job_store.fail(job_id, str(exc))
                    logger.record("ERROR", "scan.error", f"Scan failed: {exc}", {"job_id": job_id})

            threading.Thread(target=runner, daemon=True).start()
            _send_json(
                self,
                HTTPStatus.ACCEPTED,
                {"job_id": job_id, "target": params["target"]},
            )

    return ScannerRequestHandler


def create_server(host="127.0.0.1", port=8765, baseline_path=None, log_path=None):
    """Create a ThreadingHTTPServer bound to host:port with audit logging & security guards."""
    store = ScanJobStore(baseline_path=baseline_path)
    counter = wire_tap.WireTapCounter()
    logger = audit_log.AuditLogger(log_path=log_path)
    if host not in ("127.0.0.1", "localhost", "::1"):
        logger.record(
            "WARNING",
            "security.non_loopback_bind",
            f"Server bound to non-loopback address {host}:{port}.",
            {"host": host, "port": port},
        )
    server = ThreadingHTTPServer((host, port), make_handler(store, wire_counter=counter, logger=logger))
    server.wire_counter = counter
    server.audit_logger = logger
    return server


def run_web_ui(host="127.0.0.1", port=8765, open_browser=True):
    """Start the local web dashboard and block until Ctrl+C."""
    try:
        server = create_server(host=host, port=port)
    except OSError:
        server = create_server(host=host, port=0)

    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}/"
    server.audit_logger.record("INFO", "server.start", f"Web UI started at {url}")
    print(f"[*] Wi-Fi Workbench Web UI running at {url}")
    print("[*] Press Ctrl+C to stop.")

    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping web server.")
    finally:
        if hasattr(server, "wire_counter"):
            server.wire_counter.stop()
        if hasattr(server, "audit_logger"):
            server.audit_logger.record("INFO", "server.stop", "Web UI stopped.")
            server.audit_logger.close()
        server.server_close()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Launch the Web Dashboard UI.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765).")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser.")
    args = parser.parse_args(argv)
    return run_web_ui(host=args.host, port=args.port, open_browser=not args.no_browser)


if __name__ == "__main__":
    sys.exit(main())
