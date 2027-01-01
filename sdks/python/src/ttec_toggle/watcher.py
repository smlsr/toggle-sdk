"""Bounded in-memory Flag Query & Miss Watcher telemetry for the Toggle Python SDK."""

from __future__ import annotations

import json
import os
import threading
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from ttec_toggle.version import VERSION, user_agent

DEFAULT_MAX_WATCHER_UNKNOWN_KEYS = 1000
WATCHER_OVERFLOW_FLAG_KEY = "__cardinality_overflow__"
DEFAULT_WATCHER_FLUSH_INTERVAL_SECONDS = 15.0


def _is_disabled(value: str | None) -> bool:
    if value is None:
        return True
    trimmed = value.strip()
    return not trimmed or trimmed.lower() == "disabled"


def derive_watcher_endpoint(raw_endpoint: str | None) -> str:
    """Derive `<origin>/ingest/v1/watcher` from a remote Toggle or relay URL."""
    if _is_disabled(raw_endpoint):
        return ""
    parsed = urllib.parse.urlparse((raw_endpoint or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}/ingest/v1/watcher"


def infer_value_kind(
    expected_type: type | tuple[type, ...] | None,
    default_value: Any,
) -> str:
    """Return canonical Watcher value kind (`boolean`, `string`, `number`, `object`, `unknown`)."""
    if expected_type is bool:
        return "boolean"
    if expected_type is str:
        return "string"
    if expected_type is int or expected_type is float or expected_type == (int, float):
        return "number"
    if expected_type is object or expected_type in (dict, list, (dict, list)):
        return "object"
    if isinstance(default_value, bool):
        return "boolean"
    if isinstance(default_value, str):
        return "string"
    if isinstance(default_value, (int, float)):
        return "number"
    if isinstance(default_value, (dict, list)):
        return "object"
    return "unknown"


def classify_watcher_outcome(reason: str, error_code: str) -> str:
    """Map evaluation reason + error_code to Watcher outcome."""
    if error_code == "FLAG_NOT_FOUND":
        return "miss"
    if error_code == "TYPE_MISMATCH":
        return "type_mismatch"
    if reason.upper() == "DISABLED":
        return "disabled"
    if error_code or reason.upper() == "ERROR":
        return "error"
    return "hit"


class WatcherTelemetry:
    """Thread-safe bounded query & miss aggregator flushing to /ingest/v1/watcher.

    Strictly performs zero network I/O and starts zero threads when `offline=True`
    or when `endpoint` / `api_key` is empty or disabled.
    """

    def __init__(
        self,
        *,
        endpoint: str = "",
        api_key: str = "",
        source_name: str = "",
        service_name: str = "",
        flush_interval_seconds: float = DEFAULT_WATCHER_FLUSH_INTERVAL_SECONDS,
        max_unknown: int = DEFAULT_MAX_WATCHER_UNKNOWN_KEYS,
        timeout_seconds: float = 3.0,
        offline: bool = False,
    ) -> None:
        self._endpoint = "" if _is_disabled(endpoint) else endpoint.strip()
        self._api_key = api_key.strip()
        self._service_name = (
            source_name.strip()
            or (os.getenv("TOGGLE_SOURCE_NAME") or "").strip()
            or service_name.strip()
            or (os.getenv("TOGGLE_SERVICE_NAME") or "").strip()
            or (os.getenv("OTEL_SERVICE_NAME") or "").strip()
        )
        self._flush_interval = max(0.05, flush_interval_seconds)
        self._max_unknown = max(1, max_unknown)
        self._timeout = max(0.1, timeout_seconds)
        self._offline = offline

        self._lock = threading.RLock()
        self._buckets: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self._unknown_keys: set[str] = set()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def can_flush(self) -> bool:
        return (
            (not self._offline)
            and bool(self._endpoint)
            and (not _is_disabled(self._api_key))
        )

    def has_pending(self) -> bool:
        with self._lock:
            return bool(self._buckets)

    def record(
        self,
        flag_key: str,
        value_kind: str,
        outcome: str,
        error_code: str = "",
    ) -> None:
        if not self.can_flush():
            return
        trimmed = flag_key.strip()
        if not trimmed:
            return
        vk = value_kind or "unknown"
        oc = outcome or "hit"
        now_iso = datetime.now(timezone.utc).isoformat()

        with self._lock:
            key_flag = trimmed
            if oc in ("miss", "type_mismatch", "error"):
                if trimmed not in self._unknown_keys:
                    if len(self._unknown_keys) >= self._max_unknown:
                        key_flag = WATCHER_OVERFLOW_FLAG_KEY
                    else:
                        self._unknown_keys.add(trimmed)

            bk = (key_flag, vk, oc, error_code)
            existing = self._buckets.get(bk)
            if existing is not None:
                existing["count"] += 1
                existing["last_seen_at"] = now_iso
                return
            self._buckets[bk] = {
                "flag_key": key_flag,
                "value_kind": vk,
                "outcome": oc,
                "error_code": error_code,
                "count": 1,
                "first_seen_at": now_iso,
                "last_seen_at": now_iso,
            }

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in self._buckets.values()]

    def _drain(self) -> list[dict[str, Any]]:
        with self._lock:
            if not self._buckets:
                return []
            events = [dict(v) for v in self._buckets.values()]
            self._buckets.clear()
            self._unknown_keys.clear()
            return events

    def flush(self) -> None:
        if not self.can_flush():
            return
        events = self._drain()
        if not events:
            return
        payload = json.dumps(
            {
                "sdk_name": "toggle-python",
                "sdk_version": VERSION,
                "source_name": self._service_name,
                "service_name": self._service_name,
                "source": "sdk_ingest",
                "events": events,
            }
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": user_agent(),
            "X-Toggle-SDK": f"toggle-python/{VERSION}",
            "X-API-Key": self._api_key,
            "Authorization": f"Bearer {self._api_key}",
        }
        if self._service_name:
            headers["X-Toggle-Source-Name"] = self._service_name
            headers["X-Toggle-Service"] = self._service_name
        req = urllib.request.Request(
            self._endpoint,
            data=payload,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            resp.read(1024)

    def start(self) -> None:
        if not self.can_flush() or self._thread is not None:
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.wait(self._flush_interval):
                try:
                    self.flush()
                except Exception:  # noqa: BLE001
                    pass

        self._thread = threading.Thread(
            target=_loop, name="toggle-watcher-flusher", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
