"""Append-only audit log and structured application logging.

Every network action the scanner takes is recorded as an audit event so an
operator (or the target's owner) can reconstruct exactly what was sent.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .models import scrub_secrets

_MAX_FIELD = 500


def _safe(value: Any) -> Any:
    if isinstance(value, str):
        value = scrub_secrets(value)
        return value if len(value) <= _MAX_FIELD else value[:_MAX_FIELD] + "...[truncated]"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_safe(v) for v in value][:50]
    if isinstance(value, dict):
        return {str(k): _safe(v) for k, v in list(value.items())[:50]}
    return _safe(str(value))


class AuditLog:
    """Thread-safe in-memory audit trail with an optional JSON-lines file sink."""

    def __init__(self, sink: Path | None = None, max_entries: int = 20_000) -> None:
        self._lock = threading.Lock()
        self._entries: list[dict[str, Any]] = []
        self._max = max_entries
        self._dropped = 0
        self._seq = 0
        self._fh = None
        if sink is not None:
            sink.parent.mkdir(parents=True, exist_ok=True)
            self._fh = sink.open("a", encoding="utf-8")

    def record(self, event: str, **fields: Any) -> None:
        with self._lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
                "event": event,
                **{k: _safe(v) for k, v in fields.items()},
            }
            if len(self._entries) < self._max:
                self._entries.append(entry)
            else:
                self._dropped += 1
            if self._fh is not None:
                self._fh.write(json.dumps(entry, sort_keys=True) + "\n")
                self._fh.flush()

    @property
    def entries(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._entries)

    @property
    def dropped(self) -> int:
        return self._dropped

    def count(self, event: str) -> int:
        with self._lock:
            return sum(1 for e in self._entries if e["event"] == event)

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "fields", None)
        if isinstance(extra, dict):
            payload.update({k: _safe(v) for k, v in extra.items()})
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, sort_keys=True)


def configure_logging(level: str = "INFO", json_output: bool = True) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter() if json_output else logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger("aegis")
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    root.propagate = False


def monotonic() -> float:
    return time.monotonic()
