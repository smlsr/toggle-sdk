# SPDX-License-Identifier: MIT
"""OFREP v1 HTTP relay client for the Toggle Python SDK."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ttec_toggle.evaluator import EvaluationDetails
from ttec_toggle.metrics import ToggleMetrics
from ttec_toggle.sanitize import sanitize_evaluation_context
from ttec_toggle.version import VERSION, user_agent
from ttec_toggle.watcher import (
    WatcherTelemetry,
    classify_watcher_outcome,
    infer_value_kind,
)


class OFREPClient:
    """Evaluates flags remotely against an OFREP v1 endpoint."""

    def __init__(
        self,
        *,
        endpoint: str,
        api_key: str,
        source_name: str = "",
        service_name: str = "",
        timeout_seconds: float = 5.0,
        metrics: ToggleMetrics | None = None,
        watcher: WatcherTelemetry | None = None,
    ) -> None:
        self._endpoint = endpoint.strip().rstrip("/")
        self._api_key = api_key.strip()
        self._service_name = (
            source_name.strip()
            or (os.getenv("TOGGLE_SOURCE_NAME") or "").strip()
            or service_name.strip()
            or (os.getenv("TOGGLE_SERVICE_NAME") or "").strip()
            or (os.getenv("OTEL_SERVICE_NAME") or "").strip()
        )
        self._timeout = timeout_seconds
        self._metrics = metrics
        self._watcher = watcher

    def _headers(self, value_kind: str = "") -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": user_agent(),
            "X-Toggle-SDK": f"toggle-python/{VERSION}",
        }
        if self._service_name:
            headers["X-Toggle-Source-Name"] = self._service_name
            headers["X-Toggle-Service"] = self._service_name
        if value_kind:
            headers["X-Toggle-Value-Kind"] = value_kind
        if self._api_key:
            headers["X-API-Key"] = self._api_key
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    def _endpoint_disabled(self) -> bool:
        return not self._endpoint or self._endpoint.lower() == "disabled"

    def ping(self, timeout_seconds: float | None = None) -> None:
        if self._endpoint_disabled():
            raise RuntimeError("OFREP endpoint is empty or disabled")
        timeout = self._timeout if timeout_seconds is None else max(0.01, timeout_seconds)
        req = urllib.request.Request(
            f"{self._endpoint}/health",
            headers=self._headers(),
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status >= 500:
                raise RuntimeError(f"OFREP health returned HTTP {resp.status}")

    def evaluate_bulk(self, context: dict[str, Any]) -> dict[str, EvaluationDetails]:
        if self._endpoint_disabled():
            return {}
        clean_ctx, stripped = sanitize_evaluation_context(context)
        if stripped > 0 and self._metrics is not None:
            self._metrics.record_spoof_stripped(stripped, "sdk")
        payload = json.dumps({"context": clean_ctx}).encode("utf-8")
        req = urllib.request.Request(
            f"{self._endpoint}/ofrep/v1/evaluate/flags",
            data=payload,
            headers=self._headers(),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            body = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
        out: dict[str, EvaluationDetails] = {}
        for item in body.get("flags", []):
            key = str(item.get("key", ""))
            if not key:
                continue
            out[key] = EvaluationDetails(
                flag_key=key,
                value=item.get("value"),
                variant=str(item.get("variant", "")),
                reason=str(item.get("reason", "STATIC")),
                error_code=str(item.get("errorCode", "")),
                error_message=str(item.get("errorDetails", "")),
                flag_metadata=dict(item.get("metadata") or {}),
            )
        return out

    def evaluate(
        self,
        flag_key: str,
        default_value: Any,
        context: dict[str, Any],
        expected_type: type | tuple[type, ...] | None = None,
    ) -> EvaluationDetails:
        started = time.perf_counter_ns()
        value_kind = infer_value_kind(expected_type, default_value)
        clean_ctx, stripped = sanitize_evaluation_context(context)
        if stripped > 0 and self._metrics is not None:
            self._metrics.record_spoof_stripped(stripped, "sdk")
        details = self._evaluate_once(flag_key, default_value, clean_ctx, expected_type, value_kind)
        elapsed_us = (time.perf_counter_ns() - started) / 1000.0
        outcome = classify_watcher_outcome(details.reason, details.error_code)
        if self._metrics is not None:
            self._metrics.record_evaluation(
                flag_key=flag_key,
                variant=details.variant,
                reason=details.reason,
                error_type=details.error_code,
                flag_version=str(details.flag_metadata.get("version", "")),
                duration_us=elapsed_us,
            )
            self._metrics.record_query(
                value_kind=value_kind,
                outcome=outcome,
                error_type=details.error_code,
            )
        if self._watcher is not None:
            self._watcher.record(flag_key, value_kind, outcome, details.error_code)
        return details

    def _evaluate_once(
        self,
        flag_key: str,
        default_value: Any,
        context: dict[str, Any],
        expected_type: type | tuple[type, ...] | None,
        value_kind: str = "",
    ) -> EvaluationDetails:
        if self._endpoint_disabled():
            return EvaluationDetails(
                flag_key=flag_key,
                value=default_value,
                reason="DEFAULT",
            )
        if not str(context.get("targetingKey", "")).strip():
            return EvaluationDetails(
                flag_key=flag_key,
                value=default_value,
                reason="DEFAULT",
                error_code="TARGETING_KEY_MISSING",
                error_message="targetingKey is required",
            )

        encoded_key = urllib.parse.quote(flag_key, safe="")
        payload = json.dumps({"context": context}).encode("utf-8")
        req = urllib.request.Request(
            f"{self._endpoint}/ofrep/v1/evaluate/flags/{encoded_key}",
            data=payload,
            headers=self._headers(value_kind=value_kind),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                parsed = json.loads(resp.read(1024 * 1024).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body_text = exc.read(65536).decode("utf-8", errors="replace")
            try:
                err_json = json.loads(body_text)
            except json.JSONDecodeError:
                err_json = {}
            code = str(err_json.get("errorCode") or ("FLAG_NOT_FOUND" if exc.code == 404 else "GENERAL"))
            reason = "DEFAULT" if code == "FLAG_NOT_FOUND" else "ERROR"
            return EvaluationDetails(
                flag_key=flag_key,
                value=default_value,
                reason=reason,
                error_code=code,
                error_message=str(err_json.get("errorDetails") or f"HTTP {exc.code}"),
            )
        except Exception as exc:  # noqa: BLE001
            return EvaluationDetails(
                flag_key=flag_key,
                value=default_value,
                reason="ERROR",
                error_code="GENERAL",
                error_message=str(exc),
            )

        val = parsed.get("value", default_value)
        if expected_type is not None:
            wrong_bool = isinstance(val, bool) and (
                expected_type is int
                or (isinstance(expected_type, tuple) and int in expected_type and bool not in expected_type)
            )
            if wrong_bool or not isinstance(val, expected_type):
                return EvaluationDetails(
                    flag_key=flag_key,
                    value=default_value,
                    reason="ERROR",
                    error_code="TYPE_MISMATCH",
                    error_message=f"flag {flag_key!r} returned {type(val).__name__}",
                    flag_metadata=dict(parsed.get("metadata") or {}),
                )

        return EvaluationDetails(
            flag_key=flag_key,
            value=val,
            variant=str(parsed.get("variant", "")),
            reason=str(parsed.get("reason", "STATIC")),
            error_code=str(parsed.get("errorCode", "")),
            error_message=str(parsed.get("errorDetails", "")),
            flag_metadata=dict(parsed.get("metadata") or {}),
        )
