"""In-process local cached GOFF rule evaluator with ETag conditional polling."""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from ttec_toggle.metrics import ToggleMetrics
from ttec_toggle.version import user_agent
from ttec_toggle.watcher import (
    WatcherTelemetry,
    classify_watcher_outcome,
    infer_value_kind,
)

_LOGGER = logging.getLogger("ttec_toggle.evaluator")
_MAX_PREREQ_DEPTH = 8


@dataclass(frozen=True)
class EvaluationDetails:
    """OpenFeature-compatible flag resolution details."""

    flag_key: str
    value: Any
    variant: str = ""
    reason: str = "STATIC"
    error_code: str = ""
    error_message: str = ""
    flag_metadata: dict[str, Any] = field(default_factory=dict)


def _fnv1a_32(text: str) -> int:
    h = 0x811C9DC5
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _bucket_percentage(flag_key: str, bucketing_key: str) -> float:
    """Deterministic percentage bucket in [0, 100) using FNV-1a 32-bit."""
    digest = _fnv1a_32(f"{flag_key}:{bucketing_key}")
    return (digest % 100000) / 1000.0


def _parse_literal(token: str) -> Any:
    token = token.strip()
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        if not inner:
            return []
        return [_parse_literal(part) for part in _split_csv(inner)]
    if (token.startswith('"') and token.endswith('"')) or (
        token.startswith("'") and token.endswith("'")
    ):
        return token[1:-1]
    lower = token.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    try:
        if "." in token:
            return float(token)
        return int(token)
    except ValueError:
        return token


def _split_csv(text: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    in_quote: str | None = None
    for ch in text:
        if in_quote:
            cur.append(ch)
            if ch == in_quote:
                in_quote = None
        elif ch in ('"', "'"):
            in_quote = ch
            cur.append(ch)
        elif ch == ",":
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


_CLAUSE_RE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)\s+(eq|neq|in|co|sw|ew|lt|lte|gt|gte)\s+(.+?)\s*$"
)


def _eval_clause(clause: str, context: dict[str, Any]) -> bool:
    match = _CLAUSE_RE.match(clause)
    if not match:
        return False
    attr_name, op, rhs_raw = match.groups()
    if attr_name not in context:
        return False
    lhs = context[attr_name]
    rhs = _parse_literal(rhs_raw)

    if op == "eq":
        return lhs == rhs
    if op == "neq":
        return lhs != rhs
    if op == "in":
        if isinstance(rhs, list):
            return lhs in rhs or "*" in rhs
        return False
    if op == "co":
        return isinstance(lhs, str) and isinstance(rhs, str) and rhs in lhs
    if op == "sw":
        return isinstance(lhs, str) and isinstance(rhs, str) and lhs.startswith(rhs)
    if op == "ew":
        return isinstance(lhs, str) and isinstance(rhs, str) and lhs.endswith(rhs)
    if op in ("lt", "lte", "gt", "gte"):
        try:
            lf = float(lhs)
            rf = float(rhs)
        except (TypeError, ValueError):
            return False
        if op == "lt":
            return lf < rf
        if op == "lte":
            return lf <= rf
        if op == "gt":
            return lf > rf
        return lf >= rf
    return False


def evaluate_query(query: str, context: dict[str, Any]) -> bool:
    """Evaluate a GOFF query expression with `or` / `and` combinators."""
    trimmed = query.strip()
    if not trimmed:
        return False
    or_branches = re.split(r"\s+or\s+", trimmed)
    for branch in or_branches:
        and_clauses = re.split(r"\s+and\s+", branch.strip())
        if all(_eval_clause(c.strip().strip("()"), context) for c in and_clauses):
            return True
    return False


def _select_rule_variation(
    flag_key: str,
    rule: dict[str, Any],
    bucketing_key: str,
) -> tuple[str | None, str]:
    percentages = rule.get("percentage")
    if isinstance(percentages, dict) and percentages:
        bucket = _bucket_percentage(flag_key, bucketing_key)
        cumulative = 0.0
        for variant_name in sorted(percentages.keys()):
            cumulative += float(percentages[variant_name])
            if bucket < cumulative:
                return variant_name, "SPLIT"
        last_variant = sorted(percentages.keys())[-1]
        return last_variant, "SPLIT"
    variation = rule.get("variation")
    if isinstance(variation, str) and variation:
        return variation, "TARGETING_MATCH"
    return None, "DEFAULT"


class LocalRuleEvaluator:
    """Thread-safe in-process GOFF flag evaluator with optional ETag HTTP polling."""

    def __init__(
        self,
        *,
        initial_flags: dict[str, dict[str, Any]] | None = None,
        endpoint: str = "",
        api_key: str = "",
        poll_interval_seconds: float = 10.0,
        timeout_seconds: float = 5.0,
        metrics: ToggleMetrics | None = None,
        watcher: WatcherTelemetry | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._flags: dict[str, dict[str, Any]] = dict(initial_flags or {})
        self._etag: str = ""
        self._endpoint = endpoint.strip().rstrip("/")
        self._api_key = api_key.strip()
        self._poll_interval = max(0.05, poll_interval_seconds)
        self._timeout = timeout_seconds
        self._metrics = metrics
        self._watcher = watcher
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def set_flags(self, flags: dict[str, dict[str, Any]], etag: str = "") -> None:
        with self._lock:
            self._flags = dict(flags)
            self._etag = etag

    def _endpoint_disabled(self) -> bool:
        return not self._endpoint or self._endpoint.lower() == "disabled"

    def refresh(self, timeout_seconds: float | None = None) -> None:
        if self._endpoint_disabled():
            return
        headers = {
            "Accept": "application/json",
            "User-Agent": user_agent(),
        }
        if self._api_key:
            headers["X-API-Key"] = self._api_key
            headers["Authorization"] = f"Bearer {self._api_key}"
        with self._lock:
            if self._etag:
                headers["If-None-Match"] = self._etag

        timeout = self._timeout if timeout_seconds is None else max(0.01, timeout_seconds)
        req = urllib.request.Request(self._endpoint, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(2 * 1024 * 1024)
                parsed = json.loads(raw.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise ValueError("GOFF flag document must be a JSON object")
                etag = resp.headers.get("ETag", "")
                self.set_flags(parsed, etag)
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return
            raise

    def start_polling(self) -> None:
        if self._endpoint_disabled() or self._thread is not None:
            return
        self._stop_event.clear()

        def _loop() -> None:
            failing = False
            last_warn = 0.0
            while not self._stop_event.wait(self._poll_interval):
                try:
                    self.refresh()
                except Exception as exc:  # noqa: BLE001
                    now = time.monotonic()
                    if not failing or (now - last_warn) >= 60.0:
                        _LOGGER.warning(
                            "toggle local flag refresh failed; serving last-known-good snapshot: %s",
                            exc,
                        )
                        last_warn = now
                    failing = True
                else:
                    if failing:
                        _LOGGER.info("toggle local flag refresh recovered")
                        failing = False

        self._thread = threading.Thread(target=_loop, name="toggle-local-poller", daemon=True)
        self._thread.start()

    def shutdown(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def evaluate(
        self,
        flag_key: str,
        default_value: Any,
        context: dict[str, Any],
        expected_type: type | tuple[type, ...] | None = None,
    ) -> EvaluationDetails:
        started = time.perf_counter_ns()
        details = self._evaluate_internal(flag_key, default_value, context, depth=0)
        if (
            expected_type is not None
            and not details.error_code
            and details.reason != "PREREQUISITE_FAILED"
            and details.reason != "DISABLED"
        ):
            val = details.value
            # In Python bool is a subclass of int; guard against bool matching int.
            wrong_bool_as_int = isinstance(val, bool) and expected_type is int
            if wrong_bool_as_int or not isinstance(val, expected_type):
                details = EvaluationDetails(
                    flag_key=flag_key,
                    value=default_value,
                    variant="",
                    reason="ERROR",
                    error_code="TYPE_MISMATCH",
                    error_message=f"flag {flag_key!r} returned {type(val).__name__}",
                )
        elapsed_us = (time.perf_counter_ns() - started) / 1000.0
        value_kind = infer_value_kind(expected_type, default_value)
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

    def _evaluate_internal(
        self,
        flag_key: str,
        default_value: Any,
        context: dict[str, Any],
        depth: int,
    ) -> EvaluationDetails:
        if depth > _MAX_PREREQ_DEPTH:
            return EvaluationDetails(
                flag_key=flag_key,
                value=default_value,
                reason="ERROR",
                error_code="GENERAL",
                error_message="prerequisite cycle or max depth exceeded",
            )

        targeting_key = str(context.get("targetingKey", "")).strip()
        if not targeting_key:
            return EvaluationDetails(
                flag_key=flag_key,
                value=default_value,
                reason="DEFAULT",
                error_code="TARGETING_KEY_MISSING",
                error_message="targetingKey is required",
            )

        with self._lock:
            flag_def = self._flags.get(flag_key)

        if flag_def is None:
            return EvaluationDetails(
                flag_key=flag_key,
                value=default_value,
                reason="DEFAULT",
                error_code="FLAG_NOT_FOUND",
                error_message=f"flag {flag_key!r} not found",
            )

        metadata = dict(flag_def.get("metadata") or {})
        if "version" in flag_def and flag_def["version"]:
            metadata["version"] = str(flag_def["version"])

        if flag_def.get("disable") is True:
            return EvaluationDetails(
                flag_key=flag_key,
                value=default_value,
                reason="DISABLED",
                flag_metadata=metadata,
            )

        depends_on = metadata.get("dependsOn")
        if isinstance(depends_on, dict):
            for parent_key, expected in depends_on.items():
                parent_res = self._evaluate_internal(parent_key, None, context, depth + 1)
                if parent_res.error_code or parent_res.reason in ("PREREQUISITE_FAILED", "DISABLED"):
                    return EvaluationDetails(
                        flag_key=flag_key,
                        value=default_value,
                        reason="PREREQUISITE_FAILED",
                        flag_metadata={**metadata, "prerequisite_failed": True},
                    )
                if parent_res.value != expected and parent_res.variant != str(expected):
                    return EvaluationDetails(
                        flag_key=flag_key,
                        value=default_value,
                        reason="PREREQUISITE_FAILED",
                        flag_metadata={**metadata, "prerequisite_failed": True},
                    )

        variations = flag_def.get("variations") or {}
        bucketing_attr = flag_def.get("bucketingKey")
        bucketing_key = (
            str(context.get(bucketing_attr, targeting_key)) if bucketing_attr else targeting_key
        )

        for rule in flag_def.get("targeting") or []:
            if not isinstance(rule, dict) or rule.get("disable") is True:
                continue
            query = str(rule.get("query") or "")
            if evaluate_query(query, context):
                variant, reason = _select_rule_variation(flag_key, rule, bucketing_key)
                if variant is not None and variant in variations:
                    return EvaluationDetails(
                        flag_key=flag_key,
                        value=variations[variant],
                        variant=variant,
                        reason=reason,
                        flag_metadata=metadata,
                    )

        default_rule = flag_def.get("defaultRule") or {}
        if isinstance(default_rule, dict):
            variant, reason = _select_rule_variation(flag_key, default_rule, bucketing_key)
            if variant is not None and variant in variations:
                final_reason = "SPLIT" if reason == "SPLIT" else "STATIC"
                return EvaluationDetails(
                    flag_key=flag_key,
                    value=variations[variant],
                    variant=variant,
                    reason=final_reason,
                    flag_metadata=metadata,
                )

        return EvaluationDetails(
            flag_key=flag_key,
            value=default_value,
            reason="DEFAULT",
            flag_metadata=metadata,
        )
