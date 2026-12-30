"""OpenTelemetry OTLP/HTTP metrics exporter and Google Cloud Logging JSON emitter."""

from __future__ import annotations

from collections import Counter
import datetime as dt
import json
import os
import sys
import time
from typing import Any
import urllib.error
import urllib.request

from .models import GuardResult


def _otel_attr(key: str, value: str | int | float | bool) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": str(value)}}


def build_otlp_metrics_payload(
    result: GuardResult,
    *,
    start_time_unix_nano: int | None = None,
    end_time_unix_nano: int | None = None,
) -> dict[str, Any]:
    """Build an OTLP/HTTP JSON ExportMetricsServiceRequest payload for flag-guard."""
    now_ns = end_time_unix_nano if end_time_unix_nano is not None else time.time_ns()
    start_ns = (
        start_time_unix_nano
        if start_time_unix_nano is not None
        else max(0, now_ns - int(result.duration_ms * 1_000_000))
    )

    finding_counts: Counter[tuple[str, str]] = Counter()
    for f in result.findings:
        finding_counts[(f.rule_id, f.severity)] += 1

    finding_data_points: list[dict[str, Any]] = []
    if finding_counts:
        for (rule_id, severity), count in sorted(finding_counts.items()):
            finding_data_points.append(
                {
                    "attributes": [
                        _otel_attr("rule_id", rule_id),
                        _otel_attr("severity", severity),
                        _otel_attr("mode", result.mode),
                        _otel_attr("source", result.source),
                    ],
                    "startTimeUnixNano": str(start_ns),
                    "timeUnixNano": str(now_ns),
                    "asInt": str(count),
                }
            )
    else:
        finding_data_points.append(
            {
                "attributes": [
                    _otel_attr("rule_id", "none"),
                    _otel_attr("severity", "info"),
                    _otel_attr("mode", result.mode),
                    _otel_attr("source", result.source),
                ],
                "startTimeUnixNano": str(start_ns),
                "timeUnixNano": str(now_ns),
                "asInt": "0",
            }
        )

    scanned_data_points: list[dict[str, Any]] = []
    if result.scanned_files_by_language:
        for lang, count in sorted(result.scanned_files_by_language.items()):
            scanned_data_points.append(
                {
                    "attributes": [
                        _otel_attr("mode", result.mode),
                        _otel_attr("language", lang),
                    ],
                    "startTimeUnixNano": str(start_ns),
                    "timeUnixNano": str(now_ns),
                    "asInt": str(count),
                }
            )
    else:
        scanned_data_points.append(
            {
                "attributes": [
                    _otel_attr("mode", result.mode),
                    _otel_attr("language", "all"),
                ],
                "startTimeUnixNano": str(start_ns),
                "timeUnixNano": str(now_ns),
                "asInt": str(result.scanned_files),
            }
        )

    metrics = [
        {
            "name": "toggle.flag_guard.findings",
            "description": "Number of policy findings reported by flag-guard",
            "unit": "{finding}",
            "sum": {
                "aggregationTemporality": 1,  # AGGREGATION_TEMPORALITY_DELTA
                "isMonotonic": True,
                "dataPoints": finding_data_points,
            },
        },
        {
            "name": "toggle.flag_guard.scanned_files",
            "description": "Number of source and manifest files scanned by flag-guard",
            "unit": "{file}",
            "sum": {
                "aggregationTemporality": 1,
                "isMonotonic": True,
                "dataPoints": scanned_data_points,
            },
        },
        {
            "name": "toggle.flag_guard.duration_ms",
            "description": "Execution duration of flag-guard run in milliseconds",
            "unit": "ms",
            "gauge": {
                "dataPoints": [
                    {
                        "attributes": [_otel_attr("mode", result.mode)],
                        "timeUnixNano": str(now_ns),
                        "asDouble": round(result.duration_ms, 3),
                    }
                ]
            },
        },
    ]

    resource_attrs = [
        _otel_attr("service.name", "flag-guard"),
        _otel_attr("service.version", result.version),
    ]
    env_name = os.environ.get("DEPLOYMENT_ENVIRONMENT") or os.environ.get("TOGGLE_ENV")
    if env_name:
        resource_attrs.append(_otel_attr("deployment.environment.name", env_name))

    return {
        "resourceMetrics": [
            {
                "resource": {"attributes": resource_attrs},
                "scopeMetrics": [
                    {
                        "scope": {
                            "name": "ttec.toggle.flag_guard",
                            "version": result.version,
                        },
                        "metrics": metrics,
                    }
                ],
            }
        ]
    }


def resolve_otlp_metrics_endpoint(explicit_endpoint: str | None = None) -> str | None:
    """Resolve OTLP/HTTP metrics endpoint from CLI arg or standard OTEL env vars."""
    if explicit_endpoint:
        ep = explicit_endpoint.rstrip("/")
        return ep if ep.endswith("/v1/metrics") else f"{ep}/v1/metrics"
    direct = os.environ.get("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "").strip()
    if direct:
        return direct
    base = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if base:
        ep = base.rstrip("/")
        return ep if ep.endswith("/v1/metrics") else f"{ep}/v1/metrics"
    return None


def _parse_otlp_headers() -> dict[str, str]:
    raw = (
        os.environ.get("OTEL_EXPORTER_OTLP_METRICS_HEADERS")
        or os.environ.get("OTEL_EXPORTER_OTLP_HEADERS")
        or ""
    ).strip()
    headers: dict[str, str] = {}
    if not raw:
        return headers
    for part in raw.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            headers[k.strip()] = v.strip()
    return headers


def export_otlp_metrics(
    result: GuardResult,
    *,
    endpoint: str | None = None,
    timeout: int = 5,
    start_time_unix_nano: int | None = None,
) -> bool:
    """Flush OTLP/HTTP JSON metrics on exit. Returns True if exported, False if skipped/failed."""
    target = resolve_otlp_metrics_endpoint(endpoint)
    if not target:
        return False

    payload = build_otlp_metrics_payload(result, start_time_unix_nano=start_time_unix_nano)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": f"toggle-flag-guard/{result.version}",
    }
    headers.update(_parse_otlp_headers())

    req = urllib.request.Request(
        target,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, OSError) as exc:
        log_cloud_json(
            "WARNING",
            f"OTLP metrics export failed: {exc}",
            version=result.version,
        )
        return False


def log_cloud_json(
    severity: str,
    message: str,
    *,
    version: str,
    trace: str | None = None,
    extra_labels: dict[str, str] | None = None,
    stream: Any = None,
) -> None:
    """Emit structured Google Cloud Logging JSON when TOGGLE_LOG_FORMAT=gcp or stream provided."""
    if stream is None and os.environ.get("TOGGLE_LOG_FORMAT", "").lower() != "gcp":
        return
    labels: dict[str, str] = {"service": "flag-guard", "version": version}
    for env_key, label_key in (
        ("PLAYWRIGHT_RUN_ID", "x-playwright-run-id"),
        ("PLAYWRIGHT_TEST_ID", "x-playwright-test-id"),
    ):
        val = os.environ.get(env_key)
        if val:
            labels[label_key] = val
    if extra_labels:
        labels.update(extra_labels)

    entry: dict[str, Any] = {
        "severity": severity.upper(),
        "message": message,
        "time": dt.datetime.now(dt.timezone.utc).isoformat(),
        "logging.googleapis.com/labels": labels,
    }
    if trace:
        entry["logging.googleapis.com/trace"] = trace

    target_stream = stream if stream is not None else sys.stderr
    target_stream.write(json.dumps(entry) + "\n")
