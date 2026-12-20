#!/usr/bin/env python3
"""
Structured Rotating Audit Logger for Wi-Fi Workbench (pure Python stdlib).

Writes append-only JSON Lines (JSONL) events to `logs/workbench.jsonl` with
automatic rotation (2 MB x 3 backups). Never logs raw captured secrets/passwords.
"""

from collections import deque
from datetime import datetime, timezone
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import threading

DEFAULT_LOG_PATH = Path(__file__).resolve().parent / "logs" / "workbench.jsonl"
MAX_LOG_BYTES = 2 * 1024 * 1024
BACKUP_COUNT = 3
MAX_MEMORY_EVENTS = 500
VALID_LEVELS = {"INFO", "WARNING", "ALERT", "ERROR"}


class AuditLogger:
    """Thread-safe JSONL audit logger with rotation and bounded in-memory tail."""

    def __init__(self, log_path=None, max_bytes=MAX_LOG_BYTES, backup_count=BACKUP_COUNT):
        self.log_path = Path(log_path) if log_path else DEFAULT_LOG_PATH
        self.max_bytes = int(max_bytes)
        self.backup_count = int(backup_count)
        self._lock = threading.Lock()
        self._events = deque(maxlen=MAX_MEMORY_EVENTS)
        self._logger = None
        self._handler = None
        self._setup_handler()
        self._preload_tail()

    def _setup_handler(self):
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(
                str(self.log_path),
                maxBytes=self.max_bytes,
                backupCount=self.backup_count,
                encoding="utf-8",
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            logger_name = f"wifi_workbench.audit.{id(self)}"
            logger = logging.getLogger(logger_name)
            logger.setLevel(logging.INFO)
            logger.propagate = False
            logger.handlers.clear()
            logger.addHandler(handler)
            self._logger = logger
            self._handler = handler
        except OSError:
            self._logger = None
            self._handler = None

    def _preload_tail(self):
        if not self.log_path.exists():
            return
        try:
            with self.log_path.open("r", encoding="utf-8", errors="replace") as f:
                lines = deque(f, maxlen=MAX_MEMORY_EVENTS)
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        self._events.append(item)
                except json.JSONDecodeError:
                    continue
        except OSError:
            pass

    def record(self, level, event, message, details=None):
        """Record a structured audit event safely."""
        lvl = str(level or "INFO").upper()
        if lvl not in VALID_LEVELS:
            lvl = "INFO"
        entry = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": lvl,
            "event": str(event or "system"),
            "message": str(message or "")[:280],
        }
        if isinstance(details, dict) and details:
            entry["details"] = details

        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            self._events.append(entry)
            if self._logger is not None:
                try:
                    self._logger.info(line)
                    if self._handler is not None:
                        self._handler.flush()
                except OSError:
                    pass
        return entry

    def get_events(self, limit=100, level=None, query=None):
        """Return recent audit events (newest first) with optional filtering."""
        max_items = max(1, min(int(limit or 100), MAX_MEMORY_EVENTS))
        lvl_filter = (level or "").strip().upper()
        q = (query or "").strip().lower()

        with self._lock:
            items = list(self._events)

        filtered = []
        for entry in reversed(items):
            if lvl_filter and lvl_filter != "ALL" and entry.get("level") != lvl_filter:
                continue
            if q:
                blob = f"{entry.get('event', '')} {entry.get('message', '')} {entry.get('details', '')}".lower()
                if q not in blob:
                    continue
            filtered.append(entry)
            if len(filtered) >= max_items:
                break

        return {
            "path": self.log_path.name,
            "total": len(items),
            "returned": len(filtered),
            "events": filtered,
        }

    def clear(self):
        """Clear in-memory buffer and truncate the active audit log file."""
        with self._lock:
            self._events.clear()
            if self._handler is not None:
                try:
                    self._handler.close()
                except OSError:
                    pass
                self._handler = None
            try:
                if self.log_path.exists():
                    self.log_path.unlink()
            except OSError:
                pass
            self._setup_handler()
        return self.record("INFO", "logs.clear", "Audit log cleared by user.")

    def close(self):
        """Close the underlying file handler cleanly."""
        with self._lock:
            if self._handler is not None:
                try:
                    self._handler.close()
                except OSError:
                    pass
                if self._logger is not None:
                    self._logger.handlers.clear()
                self._handler = None
