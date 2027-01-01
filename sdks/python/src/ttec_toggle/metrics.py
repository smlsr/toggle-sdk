# SPDX-License-Identifier: MIT
"""OpenTelemetry metrics and Google Cloud Logging structured JSON formatter."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from opentelemetry import metrics as otel_metrics
from opentelemetry.metrics import MeterProvider

from ttec_toggle.version import INSTRUMENTATION_SCOPE_NAME, VERSION

METRIC_EVALUATIONS = "toggle.sdk.evaluations"
METRIC_EVALUATION_DURATION = "toggle.sdk.evaluation.duration"
METRIC_PROVIDER_STATE = "toggle.sdk.provider.state"
METRIC_FLAG_QUERIES = "toggle.sdk.flag.queries"
METRIC_FLAG_MISSES = "toggle.sdk.flag.misses"
METRIC_SEGMENTS_SPOOF_STRIPPED = "toggle.segments.spoof.stripped"
METRIC_SEGMENTS_LOOKUP_COUNT = "toggle.segments.lookup.count"
METRIC_SEGMENTS_LOOKUP_DURATION = "toggle.segments.lookup.duration"
METRIC_SEGMENTS_REPLICA_LAG = "toggle.segments.replica.lag_seconds"
METRIC_SEGMENTS_STATUS = "toggle.segments.status"

DEFAULT_OTEL_FLUSH_INTERVAL_MS = 5000


def _parse_flush_interval_ms(raw: str) -> int | None:
    s = raw.strip()
    if not s:
        return None
    if s.isdigit():
        val = int(s)
        return val if val > 0 else None
    for suffix, mult in (("ms", 1), ("s", 1000), ("m", 60000)):
        if s.endswith(suffix):
            num_part = s[: -len(suffix)]
            try:
                val = round(float(num_part) * mult)
                return val if val > 0 else None
            except ValueError:
                return None
    return None


def resolve_otel_flush_interval_ms(override_ms: int | None = None) -> int:
    """Resolve periodic OTel metric flush interval in milliseconds (default 5000ms)."""
    if override_ms is not None and override_ms > 0:
        return int(override_ms)
    for key in ("TOGGLE_OTEL_FLUSH_INTERVAL_MS", "TOGGLE_OTEL_FLUSH_INTERVAL", "OTEL_METRIC_EXPORT_INTERVAL"):
        parsed = _parse_flush_interval_ms(os.environ.get(key) or "")
        if parsed is not None:
            return parsed
    return DEFAULT_OTEL_FLUSH_INTERVAL_MS


class State(str, Enum):
    """Runtime operational state of the Toggle Python SDK."""

    OFF = "off"
    ON = "on"
    DEGRADED = "degraded"
    MISCONFIGURED = "misconfigured"


_STATE_CODES: dict[State, int] = {
    State.OFF: 0,
    State.ON: 1,
    State.DEGRADED: 2,
    State.MISCONFIGURED: 3,
}

_SEGMENT_STATUS_CODES: dict[str, int] = {
    "ok": 0,
    "stale": 1,
    "unavailable": 2,
    "not_configured": 3,
}


class ToggleMetrics:
    """Emits OpenTelemetry metrics for Toggle SDK evaluations and provider state.

    Never emits targetingKey, tenant, user, email, hash, or flag values as attributes.
    """

    def __init__(
        self,
        flag_set: str,
        meter_provider: MeterProvider | None = None,
    ) -> None:
        self.flag_set = flag_set
        self.spoof_stripped_total = 0
        self.segment_status_code = 3
        self.segment_lag_seconds = 0.0
        mp = meter_provider if meter_provider is not None else otel_metrics.get_meter_provider()
        meter = mp.get_meter(
            name=INSTRUMENTATION_SCOPE_NAME,
            version=VERSION,
        )
        self._evaluations = meter.create_counter(
            name=METRIC_EVALUATIONS,
            unit="{evaluation}",
            description="Total feature flag evaluations performed by the Toggle Python SDK",
        )
        self._duration = meter.create_histogram(
            name=METRIC_EVALUATION_DURATION,
            unit="us",
            description="Feature flag evaluation latency in microseconds",
        )
        self._state = meter.create_gauge(
            name=METRIC_PROVIDER_STATE,
            description="Current Toggle SDK provider state (0=off, 1=on, 2=degraded, 3=misconfigured)",
        )
        self._flag_queries = meter.create_counter(
            name=METRIC_FLAG_QUERIES,
            unit="{query}",
            description="Total typed feature flag queries evaluated by the Toggle Python SDK",
        )
        self._flag_misses = meter.create_counter(
            name=METRIC_FLAG_MISSES,
            unit="{miss}",
            description="Total unprovisioned or type-mismatched flag misses in the Toggle Python SDK",
        )
        self._spoof_stripped = meter.create_counter(
            name=METRIC_SEGMENTS_SPOOF_STRIPPED,
            unit="{key}",
            description="Total reserved toggle.* or currentDateTime keys stripped from caller contexts",
        )
        self._segment_lookup_count = meter.create_counter(
            name=METRIC_SEGMENTS_LOOKUP_COUNT,
            unit="{lookup}",
            description="Total Big Segment membership lookups by outcome and mode",
        )
        self._segment_lookup_duration = meter.create_histogram(
            name=METRIC_SEGMENTS_LOOKUP_DURATION,
            unit="ms",
            description="Big Segment membership lookup duration in milliseconds",
        )
        self._segment_replica_lag = meter.create_gauge(
            name=METRIC_SEGMENTS_REPLICA_LAG,
            unit="s",
            description="Age in seconds since the local Big Segment replica last synced",
        )
        self._segment_status = meter.create_gauge(
            name=METRIC_SEGMENTS_STATUS,
            description="Current Big Segment replica status (0=ok, 1=stale, 2=unavailable, 3=not_configured)",
        )

    def record_evaluation(
        self,
        *,
        flag_key: str,
        variant: str,
        reason: str,
        error_type: str = "",
        flag_version: str = "",
        duration_us: float = 0.0,
    ) -> None:
        attrs: dict[str, str] = {
            "feature_flag.key": flag_key,
            "feature_flag.set.id": self.flag_set,
            "feature_flag.result.variant": variant,
            "feature_flag.result.reason": reason,
            "toggle.sdk.version": VERSION,
        }
        if error_type:
            attrs["error.type"] = error_type
        if flag_version:
            attrs["feature_flag.version"] = flag_version
        self._evaluations.add(1, attrs)
        self._duration.record(duration_us, attrs)

    def record_query(self, *, value_kind: str, outcome: str, error_type: str = "") -> None:
        q_attrs: dict[str, str] = {
            "feature_flag.set.id": self.flag_set,
            "value_kind": value_kind or "unknown",
            "outcome": outcome or "hit",
            "toggle.sdk.version": VERSION,
        }
        self._flag_queries.add(1, q_attrs)
        if outcome in ("miss", "type_mismatch"):
            m_attrs = dict(q_attrs)
            if error_type:
                m_attrs["error.type"] = error_type
            self._flag_misses.add(1, m_attrs)

    def record_state(self, state: State) -> None:
        self._state.set(
            _STATE_CODES.get(state, -1),
            {
                "feature_flag.set.id": self.flag_set,
                "toggle.sdk.state": state.value,
                "toggle.sdk.version": VERSION,
            },
        )

    def record_spoof_stripped(self, count: int = 1, entry: str = "sdk") -> None:
        if count <= 0:
            return
        self.spoof_stripped_total += count
        self._spoof_stripped.add(
            count,
            {
                "entry": entry or "sdk",
                "feature_flag.set.id": self.flag_set,
                "toggle.sdk.version": VERSION,
            },
        )

    def record_segment_lookup(
        self,
        *,
        outcome: str,
        mode: str = "replicated",
        duration_ms: float = 0.0,
    ) -> None:
        self._segment_lookup_count.add(
            1,
            {
                "outcome": outcome or "unknown",
                "mode": mode or "replicated",
                "feature_flag.set.id": self.flag_set,
                "toggle.sdk.version": VERSION,
            },
        )
        self._segment_lookup_duration.record(
            duration_ms,
            {
                "mode": mode or "replicated",
                "feature_flag.set.id": self.flag_set,
                "toggle.sdk.version": VERSION,
            },
        )

    def record_segment_health(self, status: str, lag_seconds: float) -> None:
        self.segment_status_code = _SEGMENT_STATUS_CODES.get(status, 2)
        self.segment_lag_seconds = max(0.0, lag_seconds)
        attrs = {
            "feature_flag.set.id": self.flag_set,
            "toggle.sdk.version": VERSION,
        }
        self._segment_replica_lag.set(self.segment_lag_seconds, attrs)
        self._segment_status.set(self.segment_status_code, attrs)


class CloudLoggingFormatter(logging.Formatter):
    """Formats Python LogRecords as Google Cloud Logging structured JSON."""

    _SEVERITY_MAP = {
        logging.DEBUG: "DEBUG",
        logging.INFO: "INFO",
        logging.WARNING: "WARNING",
        logging.ERROR: "ERROR",
        logging.CRITICAL: "CRITICAL",
    }

    def format(self, record: logging.LogRecord) -> str:
        labels: dict[str, str] = {"version": VERSION}
        run_id = getattr(record, "playwright_run_id", "")
        test_id = getattr(record, "playwright_test_id", "")
        req_id = getattr(record, "request_id", "")
        if run_id:
            labels["playwright_run_id"] = str(run_id)
        if test_id:
            labels["playwright_test_id"] = str(test_id)
        if req_id:
            labels["request_id"] = str(req_id)

        entry: dict[str, Any] = {
            "severity": self._SEVERITY_MAP.get(record.levelno, "INFO"),
            "message": record.getMessage(),
            "time": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "logging.googleapis.com/labels": labels,
        }
        trace = getattr(record, "trace", "")
        if trace:
            entry["logging.googleapis.com/trace"] = str(trace)
        return json.dumps(entry, separators=(",", ":"))
