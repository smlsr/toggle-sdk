# SPDX-License-Identifier: MIT
"""In-process local cached GOFF rule evaluator with certified recursive-descent nikunjy engine."""

from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Mapping

from ttec_toggle.metrics import ToggleMetrics
from ttec_toggle.sanitize import sanitize_evaluation_context
from ttec_toggle.segments import BIG_SEGMENTS_METADATA_KEY, SegmentReplica
from ttec_toggle.version import VERSION, user_agent
from ttec_toggle.watcher import (
    WatcherTelemetry,
    classify_watcher_outcome,
    infer_value_kind,
)

_LOGGER = logging.getLogger("ttec_toggle.evaluator")
_MAX_PREREQ_DEPTH = 8

_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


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

    @property
    def big_segments_status(self) -> str | None:
        val = self.flag_metadata.get(BIG_SEGMENTS_METADATA_KEY)
        return str(val) if isinstance(val, str) and val else None


# ---------- Certified Recursive-Descent nikunjy / GOFF Query Engine ----------


@dataclass(frozen=True)
class _SemVer:
    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...]


def _parse_semver(raw: str) -> _SemVer | None:
    m = _SEMVER_RE.match(raw.strip())
    if not m:
        return None
    pre = tuple(m.group(4).split(".")) if m.group(4) else ()
    return _SemVer(int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)


def _compare_semver(a: _SemVer, b: _SemVer) -> int:
    if a.major != b.major:
        return a.major - b.major
    if a.minor != b.minor:
        return a.minor - b.minor
    if a.patch != b.patch:
        return a.patch - b.patch
    if not a.prerelease and not b.prerelease:
        return 0
    if not a.prerelease:
        return 1
    if not b.prerelease:
        return -1
    for i in range(max(len(a.prerelease), len(b.prerelease))):
        if i >= len(a.prerelease):
            return -1
        if i >= len(b.prerelease):
            return 1
        ai, bi = a.prerelease[i], b.prerelease[i]
        a_num, b_num = ai.isdigit(), bi.isdigit()
        if a_num and b_num:
            diff = int(ai) - int(bi)
            if diff != 0:
                return diff
        elif a_num and not b_num:
            return -1
        elif not a_num and b_num:
            return 1
        elif ai != bi:
            return -1 if ai < bi else 1
    return 0


@dataclass(frozen=True)
class _Token:
    kind: str
    text: str
    value: Any = None


def _tokenize_query(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append(_Token("lparen", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(_Token("rparen", ")"))
            i += 1
            continue
        if ch == "[":
            tokens.append(_Token("lbracket", "["))
            i += 1
            continue
        if ch == "]":
            tokens.append(_Token("rbracket", "]"))
            i += 1
            continue
        if ch == ",":
            tokens.append(_Token("comma", ","))
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            chars: list[str] = []
            closed = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    esc = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'"}
                    chars.append(esc.get(nxt, nxt))
                    i += 2
                    continue
                if c == quote:
                    closed = True
                    i += 1
                    break
                chars.append(c)
                i += 1
            if not closed:
                raise ValueError("unterminated string literal")
            s = "".join(chars)
            tokens.append(_Token("string", s, s))
            continue

        two = text[i : i + 2]
        if two in ("==", "!=", ">=", "<="):
            tokens.append(_Token("op", two))
            i += 2
            continue
        if ch in (">", "<"):
            tokens.append(_Token("op", ch))
            i += 1
            continue

        if ch.isdigit() or (ch == "-" and i + 1 < n and text[i + 1].isdigit()):
            j = i + 1 if ch == "-" else i
            while j < n and (text[j].isalnum() or text[j] in ".-+"):
                j += 1
            raw = text[i:j]
            sv = _parse_semver(raw)
            if sv is not None:
                tokens.append(_Token("semver", raw, sv))
            else:
                num: int | float = float(raw) if ("." in raw or "e" in raw.lower()) else int(raw)
                tokens.append(_Token("number", raw, num))
            i = j
            continue

        if ch.isalpha() or ch in ("_", "$"):
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_.-$:"):
                j += 1
            raw = text[i:j]
            low = raw.lower()
            if low == "true":
                tokens.append(_Token("bool", raw, True))
            elif low == "false":
                tokens.append(_Token("bool", raw, False))
            elif low == "null":
                tokens.append(_Token("null", raw, None))
            else:
                tokens.append(_Token("ident", raw))
            i = j
            continue

        raise ValueError(f"unexpected character in query: {ch!r}")

    tokens.append(_Token("eof", ""))
    return tokens


_OP_MAP: dict[str, str] = {
    "==": "eq",
    "!=": "ne",
    ">": "gt",
    "<": "lt",
    ">=": "ge",
    "<=": "le",
    "eq": "eq",
    "ne": "ne",
    "neq": "ne",
    "gt": "gt",
    "lt": "lt",
    "ge": "ge",
    "gte": "ge",
    "le": "le",
    "lte": "le",
    "co": "co",
    "sw": "sw",
    "ew": "ew",
    "in": "in",
}


class _QueryParser:
    def __init__(self, tokens: list[_Token]) -> None:
        self._tokens = tokens
        self._pos = 0

    def _peek(self) -> _Token:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else _Token("eof", "")

    def _consume(self) -> _Token:
        tok = self._peek()
        self._pos += 1
        return tok

    def parse(self) -> tuple[Any, ...]:
        node = self._parse_or()
        if self._peek().kind != "eof":
            raise ValueError(f"unexpected trailing token: {self._peek().text!r}")
        return node

    def _parse_or(self) -> tuple[Any, ...]:
        # Matches upstream go-feature-flag/rules (JsonQuery.g4): `and` and `or` share
        # a single left-associative LOGICAL_OPERATOR precedence level.
        left = self._parse_not()
        while self._peek().kind == "ident":
            op = self._peek().text.lower()
            if op not in ("and", "or"):
                break
            self._consume()
            right = self._parse_not()
            left = (op, left, right)
        return left

    def _parse_not(self) -> tuple[Any, ...]:
        if self._peek().kind == "ident" and self._peek().text.lower() == "not":
            self._consume()
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> tuple[Any, ...]:
        if self._peek().kind == "lparen":
            self._consume()
            node = self._parse_or()
            if self._peek().kind != "rparen":
                raise ValueError("expected closing ')'")
            self._consume()
            return node
        return self._parse_comparison()

    def _parse_comparison(self) -> tuple[Any, ...]:
        attr_tok = self._consume()
        if attr_tok.kind != "ident":
            raise ValueError(f"expected attribute identifier, got {attr_tok.text!r}")
        op_tok = self._consume()
        if op_tok.kind == "ident" and op_tok.text.lower() == "pr":
            return ("present", attr_tok.text)
        op_key = op_tok.text if op_tok.kind == "op" else op_tok.text.lower()
        op = _OP_MAP.get(op_key)
        if op is None:
            raise ValueError(f"expected operator after {attr_tok.text!r}, got {op_tok.text!r}")
        val = self._parse_list() if op == "in" else self._parse_scalar()
        return ("compare", attr_tok.text, op, val)

    def _parse_list(self) -> list[Any]:
        if self._peek().kind != "lbracket":
            raise ValueError("expected '[' after 'in' operator")
        self._consume()
        items: list[Any] = []
        if self._peek().kind != "rbracket":
            items.append(self._parse_scalar())
            while self._peek().kind == "comma":
                self._consume()
                if self._peek().kind == "rbracket":
                    break
                items.append(self._parse_scalar())
        if self._peek().kind != "rbracket":
            raise ValueError("expected closing ']'")
        self._consume()
        return items

    def _parse_scalar(self) -> Any:
        tok = self._consume()
        if tok.kind in ("string", "number", "semver", "bool", "null"):
            return tok.value
        raise ValueError(f"expected literal value, got {tok.kind}")


def _resolve_attribute(context: Mapping[str, Any], attr_path: str) -> tuple[bool, Any]:
    if attr_path in context:
        return True, context[attr_path]
    if "." not in attr_path:
        return False, None
    cur: Any = context
    for part in attr_path.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


class _InvalidRuleOperationError(Exception):
    """Mirrors upstream go-feature-flag/rules ErrInvalidOperation (not negatable by `not`)."""


def _is_number(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return math.isfinite(float(val))


def _eval_compare(op: str, found: bool, lhs: Any, rhs: Any) -> bool:
    # Null comparisons: match upstream nikunjy/rules NullOperation.
    if rhs is None:
        if op == "eq":
            return (not found) or (lhs is None)
        if op == "ne":
            return found and (lhs is not None)
        raise _InvalidRuleOperationError(f"invalid null operator: {op}")

    # Validate operator/RHS compatibility before checking missing LHS so `not (x co 5)`
    # propagates ErrInvalidOperation to False instead of negating to True.
    if op == "in" and not isinstance(rhs, list):
        raise _InvalidRuleOperationError("in operator requires a list literal")
    if op in ("co", "sw", "ew") and not isinstance(rhs, str):
        raise _InvalidRuleOperationError(f"{op} operator requires a string literal")
    if isinstance(rhs, bool) and op not in ("eq", "ne"):
        raise _InvalidRuleOperationError(f"invalid boolean operator: {op}")

    # Missing/None LHS returns False for every non-null comparison (including `ne` and `eq false`).
    if not found or lhs is None:
        return False

    if op == "in":
        if not isinstance(rhs, list):
            raise _InvalidRuleOperationError("in operator requires a list literal")
        if isinstance(lhs, str):
            for item in rhs:
                if isinstance(item, str) and lhs == item:
                    return True
                if isinstance(item, _SemVer):
                    lhs_sv = _parse_semver(lhs)
                    if lhs_sv is not None and _compare_semver(lhs_sv, item) == 0:
                        return True
            return False
        if isinstance(lhs, bool):
            return any(isinstance(item, bool) and lhs == item for item in rhs)
        if _is_number(lhs):
            return any(_is_number(item) and float(lhs) == float(item) for item in rhs)
        return False

    if isinstance(rhs, _SemVer):
        if not isinstance(lhs, str):
            return False
        lhs_sv = _parse_semver(lhs)
        if lhs_sv is None:
            return False
        cmp = _compare_semver(lhs_sv, rhs)
        if op == "eq":
            return cmp == 0
        if op == "ne":
            return cmp != 0
        if op == "gt":
            return cmp > 0
        if op == "lt":
            return cmp < 0
        if op == "ge":
            return cmp >= 0
        if op == "le":
            return cmp <= 0
        return False

    if isinstance(rhs, bool):
        if not isinstance(lhs, bool):
            return False
        if op == "eq":
            return lhs is rhs
        if op == "ne":
            return lhs is not rhs
        return False

    if _is_number(rhs):
        if not _is_number(lhs):
            return False
        lf, rf = float(lhs), float(rhs)
        if op == "eq":
            return lf == rf
        if op == "ne":
            return lf != rf
        if op == "gt":
            return lf > rf
        if op == "lt":
            return lf < rf
        if op == "ge":
            return lf >= rf
        if op == "le":
            return lf <= rf
        return False

    if isinstance(rhs, str):
        if not isinstance(lhs, str):
            return False
        ll, rl = lhs.lower(), rhs.lower()
        if op == "eq":
            return ll == rl
        if op == "ne":
            return ll != rl
        if op == "gt":
            return ll > rl
        if op == "lt":
            return ll < rl
        if op == "ge":
            return ll >= rl
        if op == "le":
            return ll <= rl
        if op == "co":
            return rl in ll
        if op == "sw":
            return ll.startswith(rl)
        if op == "ew":
            return ll.endswith(rl)
        return False

    return False


def _eval_ast(node: tuple[Any, ...], context: Mapping[str, Any]) -> bool:
    kind = node[0]
    if kind == "or":
        return _eval_ast(node[1], context) or _eval_ast(node[2], context)
    if kind == "and":
        return _eval_ast(node[1], context) and _eval_ast(node[2], context)
    if kind == "not":
        return not _eval_ast(node[1], context)
    if kind == "present":
        found, val = _resolve_attribute(context, node[1])
        return found and val is not None
    if kind == "compare":
        found, val = _resolve_attribute(context, node[1])
        return _eval_compare(node[2], found, val, node[3])
    return False


@lru_cache(maxsize=2048)
def _compile_query(trimmed: str) -> tuple[Any, ...] | None:
    try:
        tokens = _tokenize_query(trimmed)
        return _QueryParser(tokens).parse()
    except Exception:  # noqa: BLE001
        return None


def evaluate_query(query: str, context: Mapping[str, Any]) -> bool:
    """Evaluate a GOFF / nikunjy query expression with full recursive-descent grammar."""
    trimmed = query.strip()
    if not trimmed:
        # Matches upstream GOFF modules/core/flag/rule.go: empty query matches all contexts.
        return True
    ast = _compile_query(trimmed)
    if ast is None:
        return False
    try:
        return _eval_ast(ast, context)
    except _InvalidRuleOperationError:
        return False


# ---------- Deterministic Bucketing & Local Rule Evaluator ----------

_PERCENTAGE_MULTIPLIER = 1000.0


def _build_goff_hash(flag_name: str, bucketing_key: str, max_percentage: int) -> int:
    """Upstream GOFF modules/core@v0.9.1 `utils.BuildHash`.

    FNV-1a 32-bit over UTF-8 bytes of `flag_name` directly followed by `bucketing_key`
    (no separator), reduced modulo `max_percentage`.
    """
    if max_percentage <= 0:
        return 0
    h = 0x811C9DC5
    for b in flag_name.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    for b in bucketing_key.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h % max_percentage


def _select_rule_variation(
    flag_key: str,
    rule: dict[str, Any],
    bucketing_key: str,
) -> tuple[str | None, str]:
    percentages = rule.get("percentage")
    if isinstance(percentages, dict) and percentages:
        total_weight = sum(float(v) for v in percentages.values())
        max_percentage = int(total_weight * _PERCENTAGE_MULTIPLIER)
        if max_percentage <= 0:
            return None, "DEFAULT"
        hash_id = _build_goff_hash(flag_key, bucketing_key, max_percentage)
        # Matches upstream GOFF modules/core/flag/rule.go: sort ascending, iterate in REVERSE order.
        start = 0.0
        for variant_name in reversed(sorted(percentages.keys())):
            end = start + (float(percentages[variant_name]) * _PERCENTAGE_MULTIPLIER)
            if int(start) <= hash_id < int(end):
                return variant_name, "SPLIT"
            start = end
        return None, "DEFAULT"
    variation = rule.get("variation")
    if isinstance(variation, str) and variation:
        return variation, "TARGETING_MATCH"
    return None, "DEFAULT"


class LocalRuleEvaluator:
    """Thread-safe in-process GOFF flag evaluator with optional ETag HTTP polling and Big Segments."""

    def __init__(
        self,
        *,
        initial_flags: dict[str, dict[str, Any]] | None = None,
        endpoint: str = "",
        api_key: str = "",
        source_name: str = "",
        poll_interval_seconds: float = 10.0,
        timeout_seconds: float = 5.0,
        metrics: ToggleMetrics | None = None,
        watcher: WatcherTelemetry | None = None,
        segment_replica: SegmentReplica | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._flags: dict[str, dict[str, Any]] = dict(initial_flags or {})
        self._etag: str = ""
        self._endpoint = endpoint.strip().rstrip("/")
        self._api_key = api_key.strip()
        self._source_name = (
            source_name.strip()
            or (os.getenv("TOGGLE_SOURCE_NAME") or "").strip()
            or (os.getenv("TOGGLE_SERVICE_NAME") or "").strip()
            or (os.getenv("OTEL_SERVICE_NAME") or "").strip()
        )
        self._poll_interval = max(0.05, poll_interval_seconds)
        self._timeout = timeout_seconds
        self._metrics = metrics
        self._watcher = watcher
        self._segment_replica = segment_replica
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def set_segment_replica(self, replica: SegmentReplica | None) -> None:
        with self._lock:
            self._segment_replica = replica

    @property
    def segment_replica(self) -> SegmentReplica | None:
        with self._lock:
            return self._segment_replica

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
            "X-Toggle-SDK": f"toggle-python/{VERSION}",
        }
        if self._source_name:
            headers["X-Toggle-Source-Name"] = self._source_name
            headers["X-Toggle-Service"] = self._source_name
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
        clean_ctx, stripped = sanitize_evaluation_context(context)
        if stripped > 0 and self._metrics is not None:
            self._metrics.record_spoof_stripped(stripped, "sdk")

        eval_ctx = clean_ctx
        big_seg_status: str | None = None
        replica = self.segment_replica
        if replica is not None:
            enrich_res = replica.enrich_context(clean_ctx)
            eval_ctx = enrich_res.enriched
            big_seg_status = enrich_res.big_segments_status

        details = self._evaluate_internal(flag_key, default_value, eval_ctx, depth=0)
        if (
            expected_type is not None
            and not details.error_code
            and details.reason != "PREREQUISITE_FAILED"
            and details.reason != "DISABLED"
        ):
            val = details.value
            wrong_bool_as_int = isinstance(val, bool) and (
                expected_type is int
                or (isinstance(expected_type, tuple) and int in expected_type and bool not in expected_type)
            )
            if wrong_bool_as_int or not isinstance(val, expected_type):
                details = EvaluationDetails(
                    flag_key=flag_key,
                    value=default_value,
                    variant="",
                    reason="ERROR",
                    error_code="TYPE_MISMATCH",
                    error_message=f"flag {flag_key!r} returned {type(val).__name__}",
                    flag_metadata=dict(details.flag_metadata),
                )

        if big_seg_status is not None:
            merged_meta = dict(details.flag_metadata)
            merged_meta[BIG_SEGMENTS_METADATA_KEY] = big_seg_status
            details = EvaluationDetails(
                flag_key=details.flag_key,
                value=details.value,
                variant=details.variant,
                reason=details.reason,
                error_code=details.error_code,
                error_message=details.error_message,
                flag_metadata=merged_meta,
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
        bucketing_key = targeting_key
        if bucketing_attr:
            found_bk, raw_bk = _resolve_attribute(context, str(bucketing_attr))
            if not found_bk or not isinstance(raw_bk, str) or not raw_bk:
                return EvaluationDetails(
                    flag_key=flag_key,
                    value=default_value,
                    reason="ERROR",
                    error_code="TARGETING_KEY_MISSING",
                    error_message=f"bucketingKey attribute {bucketing_attr!r} is missing or non-string",
                    flag_metadata=metadata,
                )
            bucketing_key = raw_bk

        active_rules = [
            rule
            for rule in (flag_def.get("targeting") or [])
            if isinstance(rule, dict) and rule.get("disable") is not True
        ]
        for rule in active_rules:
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
                if reason == "SPLIT":
                    final_reason = "SPLIT"
                else:
                    final_reason = "DEFAULT" if active_rules else "STATIC"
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
