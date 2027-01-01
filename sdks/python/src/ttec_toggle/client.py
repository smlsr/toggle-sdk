# SPDX-License-Identifier: MIT
"""Toggle Python client, OpenFeature-compatible provider, dormancy, and BFF snapshots."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from enum import Enum
from typing import Any, Callable, Mapping, Protocol

from opentelemetry.metrics import MeterProvider

from ttec_toggle.evaluator import EvaluationDetails, LocalRuleEvaluator
from ttec_toggle.metrics import State, ToggleMetrics
from ttec_toggle.ofrep import OFREPClient
from ttec_toggle.scopes import Scope, get_active_scope
from ttec_toggle.segments import (
    BIG_SEGMENTS_STATUS_NOT_CONFIGURED,
    DEFAULT_SEGMENT_POLL_INTERVAL_SECONDS,
    SegmentReplica,
)
from ttec_toggle.version import VERSION, VERSION_HEADER
from ttec_toggle.watcher import (
    DEFAULT_WATCHER_FLUSH_INTERVAL_SECONDS,
    WatcherTelemetry,
    derive_watcher_endpoint,
)

_LOGGER = logging.getLogger("ttec_toggle")


class EvaluationMode(str, Enum):
    """Selects local in-process rule evaluation or remote OFREP evaluation."""

    LOCAL = "local"
    OFREP = "ofrep"


class FeatureProvider(Protocol):
    """OpenFeature-compatible provider interface."""

    def evaluate(
        self,
        flag_key: str,
        default_value: Any,
        context: dict[str, Any],
        expected_type: type | tuple[type, ...] | None = None,
    ) -> EvaluationDetails: ...


class NoopProvider:
    """Dormant provider returning caller code defaults with zero network I/O."""

    def evaluate(
        self,
        flag_key: str,
        default_value: Any,
        context: dict[str, Any],
        expected_type: type | tuple[type, ...] | None = None,
    ) -> EvaluationDetails:
        return EvaluationDetails(
            flag_key=flag_key,
            value=default_value,
            variant="",
            reason="DEFAULT",
        )


def _is_disabled(value: str | None) -> bool:
    if value is None:
        return True
    trimmed = value.strip()
    return not trimmed or trimmed.lower() == "disabled"


def _is_kill_switch_off(value: str | None) -> bool:
    if value is None:
        return False
    trimmed = value.strip().lower()
    return trimmed in ("false", "0", "off", "no")


def _resolve_env_first(*keys: str) -> str:
    for key in keys:
        val = (os.getenv(key) or "").strip()
        if val:
            return val
    return ""


def _parse_ms_env(key: str, default_seconds: float) -> float:
    raw = (os.getenv(key) or "").strip()
    if not raw:
        return default_seconds
    try:
        ms = int(raw)
    except ValueError:
        return default_seconds
    return (ms / 1000.0) if ms > 0 else default_seconds


class ToggleProvider:
    """OpenFeature-compatible provider wrapping local GOFF rules, Big Segments, or OFREP."""

    def __init__(
        self,
        *,
        service: str,
        source_name: str | None = None,
        endpoint: str | None = None,
        api_key: str | None = None,
        flag_set: str | None = None,
        mode: EvaluationMode = EvaluationMode.LOCAL,
        static_flags: dict[str, dict[str, Any]] | None = None,
        poll_interval_seconds: float | None = None,
        bootstrap_timeout_seconds: float | None = None,
        retry_initial_seconds: float = 5.0,
        retry_max_seconds: float = 300.0,
        feature_flags_enabled: bool | None = None,
        meter_provider: MeterProvider | None = None,
        logger: logging.Logger | None = None,
        watcher_endpoint: str | None = None,
        watcher_flush_interval_seconds: float | None = None,
        watcher_enabled: bool | None = None,
        offline: bool = False,
        segments_endpoint: str | None = None,
        segments_cache_dir: str | None = None,
        segments_poll_interval_seconds: float | None = None,
        segments_sse_enabled: bool = False,
        segment_replica: SegmentReplica | None = None,
    ) -> None:
        self.service = service
        self.source_name = (
            (source_name or "").strip()
            or _resolve_env_first("TOGGLE_SOURCE_NAME")
            or service.strip()
            or _resolve_env_first("TOGGLE_SERVICE_NAME", "OTEL_SERVICE_NAME")
        )
        self.flag_set = flag_set or os.getenv("TOGGLE_FLAG_SET") or service
        self.logger = logger or _LOGGER
        self.metrics = ToggleMetrics(flag_set=self.flag_set, meter_provider=meter_provider)

        self._lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._state: State = State.OFF
        self._active: FeatureProvider = NoopProvider()
        self._local: LocalRuleEvaluator | None = None
        self._segment_replica: SegmentReplica | None = None
        self._stop_retry = threading.Event()
        self._shutdown = False
        self._retry_thread: threading.Thread | None = None

        eff_endpoint = (
            endpoint
            if endpoint is not None
            else _resolve_env_first("GOFF_PROXY_URL", "TOGGLE_RELAY_URL")
        )
        eff_key = (
            api_key
            if api_key is not None
            else _resolve_env_first("GOFF_API_KEY", "TOGGLE_SERVER_SDK_KEY")
        )
        eff_poll = (
            poll_interval_seconds
            if poll_interval_seconds is not None
            else _parse_ms_env("TOGGLE_POLL_INTERVAL_MS", 10.0)
        )
        eff_bootstrap_timeout = (
            bootstrap_timeout_seconds
            if bootstrap_timeout_seconds is not None
            else _parse_ms_env("TOGGLE_BOOTSTRAP_TIMEOUT_MS", 1.0)
        )
        eff_watcher_interval = (
            watcher_flush_interval_seconds
            if watcher_flush_interval_seconds is not None
            else _parse_ms_env(
                "TOGGLE_WATCHER_FLUSH_INTERVAL_MS", DEFAULT_WATCHER_FLUSH_INTERVAL_SECONDS
            )
        )

        kill_off = (
            (not feature_flags_enabled)
            if feature_flags_enabled is not None
            else (
                _is_kill_switch_off(os.getenv("FEATURE_FLAGS_ENABLED"))
                or _is_kill_switch_off(os.getenv("TOGGLE_ENABLED"))
            )
        )

        eff_watcher_ep = (
            watcher_endpoint
            if watcher_endpoint is not None
            else _resolve_env_first("TOGGLE_WATCHER_ENDPOINT", "TOGGLE_INGEST_URL")
        ).strip()
        watcher_disabled = (watcher_enabled is False) or (mode == EvaluationMode.OFREP)
        if watcher_disabled:
            eff_watcher_ep = ""
        elif (
            not eff_watcher_ep
            and not offline
            and not kill_off
            and not _is_disabled(eff_endpoint)
            and not _is_disabled(eff_key)
        ):
            if mode == EvaluationMode.LOCAL:
                eff_watcher_ep = derive_watcher_endpoint(eff_endpoint)

        self.watcher = WatcherTelemetry(
            endpoint=eff_watcher_ep,
            api_key=eff_key,
            source_name=self.source_name,
            service_name=self.source_name,
            flush_interval_seconds=eff_watcher_interval,
            offline=(
                offline
                or kill_off
                or watcher_disabled
                or _is_disabled(eff_endpoint)
                or _is_disabled(eff_key)
            ),
        )

        if segment_replica is not None:
            self._segment_replica = segment_replica
        elif not kill_off and not offline:
            eff_seg_ep = (
                segments_endpoint
                if segments_endpoint is not None
                else _resolve_env_first("TOGGLE_SEGMENTS_URL")
            ).strip()
            if not _is_disabled(eff_seg_ep):
                self._segment_replica = SegmentReplica(
                    endpoint=eff_seg_ep,
                    api_key=eff_key,
                    service=self.source_name,
                    cache_dir=(
                        segments_cache_dir
                        if segments_cache_dir is not None
                        else _resolve_env_first("TOGGLE_SEGMENTS_CACHE_DIR")
                    ),
                    poll_interval_seconds=(
                        segments_poll_interval_seconds
                        if segments_poll_interval_seconds is not None
                        else DEFAULT_SEGMENT_POLL_INTERVAL_SECONDS
                    ),
                    enable_sse=segments_sse_enabled,
                    metrics=self.metrics,
                )

        if kill_off:
            self._set_state(State.OFF)
            return

        if static_flags is not None and (offline or _is_disabled(eff_endpoint)):
            local = LocalRuleEvaluator(
                initial_flags=static_flags,
                metrics=self.metrics,
                watcher=self.watcher,
                segment_replica=self._segment_replica,
            )
            self._local = local
            self._active = local
            self._set_state(State.ON)
            return

        if offline or _is_disabled(eff_endpoint):
            self._set_state(State.OFF)
            return

        if _is_disabled(eff_key):
            self.logger.warning(
                "toggle endpoint is set without an API key; remaining dormant with code defaults"
            )
            self._set_state(State.OFF)
            return

        if mode == EvaluationMode.OFREP:
            ofrep = OFREPClient(
                endpoint=eff_endpoint,
                api_key=eff_key,
                source_name=self.source_name,
                service_name=self.source_name,
                metrics=self.metrics,
            )
            try:
                ofrep.ping(timeout_seconds=eff_bootstrap_timeout)
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("toggle OFREP endpoint unreachable at start: %s", exc)
                self._set_state(State.DEGRADED)

                def _recover_ofrep() -> FeatureProvider:
                    ofrep.ping()
                    return ofrep

                self._start_retry(
                    retry_initial_seconds,
                    retry_max_seconds,
                    _recover_ofrep,
                )
                return
            self._active = ofrep
            self._set_state(State.ON)
            return

        if self._segment_replica is not None:
            self._segment_replica.start(bootstrap_timeout_seconds=eff_bootstrap_timeout)

        local = LocalRuleEvaluator(
            initial_flags=static_flags,
            endpoint=eff_endpoint,
            api_key=eff_key,
            source_name=self.source_name,
            poll_interval_seconds=eff_poll,
            metrics=self.metrics,
            watcher=self.watcher,
            segment_replica=self._segment_replica,
        )
        self._local = local
        try:
            local.refresh(timeout_seconds=eff_bootstrap_timeout)
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("toggle local flag endpoint unreachable at start: %s", exc)
            self._set_state(State.DEGRADED)

            def _recover() -> FeatureProvider:
                local.refresh()
                with self._lifecycle_lock:
                    if self._shutdown or self._stop_retry.is_set():
                        return local
                    local.start_polling()
                    self.watcher.start()
                return local

            self._start_retry(retry_initial_seconds, retry_max_seconds, _recover)
            return

        local.start_polling()
        self.watcher.start()
        self._active = local
        self._set_state(State.ON)

    @property
    def state(self) -> State:
        with self._lock:
            return self._state

    @property
    def enabled(self) -> bool:
        return self.state == State.ON

    @property
    def segment_replica(self) -> SegmentReplica | None:
        return self._segment_replica

    @property
    def big_segments_status(self) -> str:
        if self._segment_replica is None:
            return BIG_SEGMENTS_STATUS_NOT_CONFIGURED
        return self._segment_replica.get_status()[1]

    def mark_misconfigured(self) -> None:
        self._set_state(State.MISCONFIGURED)

    def _set_state(self, new_state: State) -> None:
        with self._lock:
            self._state = new_state
        self.metrics.record_state(new_state)

    def _start_retry(self, initial: float, maximum: float, connect: Any) -> None:
        def _loop() -> None:
            delay = max(0.01, initial)
            cap = max(delay, maximum)
            while not self._stop_retry.wait(delay):
                try:
                    prov = connect()
                except Exception:  # noqa: BLE001
                    delay = min(cap, delay * 2.0)
                    continue
                with self._lock:
                    if self._shutdown or self._stop_retry.is_set():
                        return
                    self._active = prov
                    self._state = State.ON
                self.metrics.record_state(State.ON)
                return

        self._retry_thread = threading.Thread(
            target=_loop, name="toggle-provider-retry", daemon=True
        )
        self._retry_thread.start()

    def set_provider_override(self, provider: FeatureProvider) -> FeatureProvider:
        """Replace the active provider (used by pytest fixtures) and return the prior one."""
        with self._lock:
            prev = self._active
            self._active = provider
            self._state = State.ON
            return prev

    def restore_provider(self, provider: FeatureProvider, prev_state: State) -> None:
        with self._lock:
            self._active = provider
            self._state = prev_state

    def evaluate(
        self,
        flag_key: str,
        default_value: Any,
        context: dict[str, Any],
        expected_type: type | tuple[type, ...] | None = None,
    ) -> EvaluationDetails:
        with self._lock:
            active = self._active
        return active.evaluate(flag_key, default_value, context, expected_type)

    def flush_watcher(self) -> None:
        if self.enabled:
            self.watcher.flush()

    def shutdown(self) -> None:
        with self._lifecycle_lock:
            with self._lock:
                self._shutdown = True
            self._stop_retry.set()
            retry_thread = self._retry_thread
            self._retry_thread = None
        if retry_thread is not None:
            retry_thread.join(timeout=2.0)
        with self._lifecycle_lock:
            self.watcher.stop()
            local = self._local
            self._local = None
            seg = self._segment_replica
            self._segment_replica = None
        if seg is not None:
            seg.stop()
        if local is not None:
            local.shutdown()
        if self.enabled and self.watcher.can_flush() and self.watcher.has_pending():
            try:
                self.watcher.flush()
            except Exception:  # noqa: BLE001
                pass


class ToggleClient:
    """High-level OpenFeature-style client backed by a ToggleProvider."""

    def __init__(self, provider: ToggleProvider) -> None:
        self.provider = provider

    @property
    def state(self) -> State:
        return self.provider.state

    @property
    def enabled(self) -> bool:
        return self.provider.enabled

    @property
    def segment_replica(self) -> SegmentReplica | None:
        return self.provider.segment_replica

    @property
    def big_segments_status(self) -> str:
        return self.provider.big_segments_status

    def _resolve_context(self, scope: Scope | Mapping[str, Any] | None) -> dict[str, Any]:
        if scope is None:
            active = get_active_scope()
            return active.to_eval_context() if active is not None else {}
        if isinstance(scope, Mapping):
            return dict(scope)
        return scope.to_eval_context()

    def get_boolean_details(
        self, flag_key: str, default_value: bool, scope: Scope | Mapping[str, Any] | None = None
    ) -> EvaluationDetails:
        return self.provider.evaluate(
            flag_key, default_value, self._resolve_context(scope), expected_type=bool
        )

    def get_boolean_value(
        self, flag_key: str, default_value: bool, scope: Scope | Mapping[str, Any] | None = None
    ) -> bool:
        return bool(self.get_boolean_details(flag_key, default_value, scope).value)

    def get_string_details(
        self, flag_key: str, default_value: str, scope: Scope | Mapping[str, Any] | None = None
    ) -> EvaluationDetails:
        return self.provider.evaluate(
            flag_key, default_value, self._resolve_context(scope), expected_type=str
        )

    def get_string_value(
        self, flag_key: str, default_value: str, scope: Scope | Mapping[str, Any] | None = None
    ) -> str:
        return str(self.get_string_details(flag_key, default_value, scope).value)

    def get_integer_details(
        self, flag_key: str, default_value: int, scope: Scope | Mapping[str, Any] | None = None
    ) -> EvaluationDetails:
        return self.provider.evaluate(
            flag_key, default_value, self._resolve_context(scope), expected_type=int
        )

    def get_integer_value(
        self, flag_key: str, default_value: int, scope: Scope | Mapping[str, Any] | None = None
    ) -> int:
        return int(self.get_integer_details(flag_key, default_value, scope).value)

    def get_float_details(
        self, flag_key: str, default_value: float, scope: Scope | Mapping[str, Any] | None = None
    ) -> EvaluationDetails:
        return self.provider.evaluate(
            flag_key, default_value, self._resolve_context(scope), expected_type=(int, float)
        )

    def get_float_value(
        self, flag_key: str, default_value: float, scope: Scope | Mapping[str, Any] | None = None
    ) -> float:
        return float(self.get_float_details(flag_key, default_value, scope).value)

    def get_object_details(
        self, flag_key: str, default_value: Any, scope: Scope | Mapping[str, Any] | None = None
    ) -> EvaluationDetails:
        return self.provider.evaluate(
            flag_key, default_value, self._resolve_context(scope), expected_type=(dict, list)
        )

    def get_object_value(
        self, flag_key: str, default_value: Any, scope: Scope | Mapping[str, Any] | None = None
    ) -> Any:
        return self.get_object_details(flag_key, default_value, scope).value

    def flush_watcher(self) -> None:
        self.provider.flush_watcher()

    def shutdown(self) -> None:
        self.provider.shutdown()


_DEFAULT_CLIENT: ToggleClient | None = None
_DEFAULT_LOCK = threading.RLock()


def init_flags(service: str, **kwargs: Any) -> ToggleClient:
    """Initialize and register the default process-wide ToggleClient."""
    global _DEFAULT_CLIENT
    provider = ToggleProvider(service=service, **kwargs)
    client = ToggleClient(provider)
    with _DEFAULT_LOCK:
        if _DEFAULT_CLIENT is not None:
            _DEFAULT_CLIENT.shutdown()
        _DEFAULT_CLIENT = client
    return client


def get_client() -> ToggleClient:
    """Return the active default ToggleClient (creating a dormant one if uninitialized)."""
    global _DEFAULT_CLIENT
    with _DEFAULT_LOCK:
        if _DEFAULT_CLIENT is None:
            _DEFAULT_CLIENT = ToggleClient(ToggleProvider(service="default", endpoint=""))
        return _DEFAULT_CLIENT


def flags_enabled() -> bool:
    """Return True if the default ToggleClient is active (State.ON)."""
    return get_client().enabled


def state() -> State:
    """Return the operational State of the default ToggleClient."""
    return get_client().state


def shutdown() -> None:
    """Shut down the default ToggleClient."""
    global _DEFAULT_CLIENT
    with _DEFAULT_LOCK:
        if _DEFAULT_CLIENT is not None:
            _DEFAULT_CLIENT.shutdown()
            _DEFAULT_CLIENT = None


_BIG_SEGMENTS_STATUS_RANK = {
    "STORE_ERROR": 4,
    "BIG_SEGMENT_STALE": 3,
    "HEALTHY": 2,
    "NOT_CONFIGURED": 1,
}


def _merge_big_segments_status(cur: str | None, nxt: str | None) -> str | None:
    if nxt is None:
        return cur
    if cur is None or _BIG_SEGMENTS_STATUS_RANK.get(nxt, 0) > _BIG_SEGMENTS_STATUS_RANK.get(cur, 0):
        return nxt
    return cur


def snapshot(
    scope: Scope | Mapping[str, Any],
    allow_list: Mapping[str, bool],
    *,
    client: ToggleClient | None = None,
    poll_after_seconds: int = 30,
) -> tuple[dict[str, Any], str, dict[str, str]]:
    """Evaluate a browser boolean allow-list and return (body, etag, headers).

    Conforms to Blueprint §12.4 / ADR-0013 GET /v1/flags snapshot contract.
    """
    active_client = client or get_client()
    enabled = active_client.enabled
    flags_map: dict[str, bool] = {}
    big_seg_status: str | None = None
    for key in sorted(allow_list.keys()):
        default_val = bool(allow_list[key])
        if not enabled:
            flags_map[key] = default_val
        else:
            details = active_client.get_boolean_details(key, default_val, scope)
            flags_map[key] = bool(details.value)
            big_seg_status = _merge_big_segments_status(big_seg_status, details.big_segments_status)

    body: dict[str, Any] = {
        "enabled": enabled,
        "flags": flags_map,
        "pollAfterSeconds": poll_after_seconds,
    }
    if big_seg_status is not None:
        body["bigSegmentsStatus"] = big_seg_status
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    etag = f'"{hashlib.sha256(canonical).hexdigest()[:32]}"'
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "private, no-cache",
        "Vary": "Authorization",
        "ETag": etag,
        VERSION_HEADER: VERSION,
    }
    return body, etag, headers


def bff_snapshot(
    scope: Scope | Mapping[str, Any],
    allow_list: Mapping[str, Any],
    *,
    client: ToggleClient | None = None,
    poll_after_seconds: int = 30,
) -> tuple[dict[str, Any], str, dict[str, str]]:
    """Evaluate a multi-type BFF `/v1/flags` snapshot (`ADR-0013`) supporting
    boolean, string, integer, float, and JSON object/list flags plus `bigSegmentsStatus`.
    """
    active_client = client or get_client()
    enabled = active_client.enabled
    flags_map: dict[str, Any] = {}
    big_seg_status: str | None = None

    for key in sorted(allow_list.keys()):
        default_val = allow_list[key]
        if not enabled:
            flags_map[key] = default_val
            continue
        if isinstance(default_val, bool):
            details = active_client.get_boolean_details(key, default_val, scope)
        elif isinstance(default_val, str):
            details = active_client.get_string_details(key, default_val, scope)
        elif isinstance(default_val, int):
            details = active_client.get_integer_details(key, default_val, scope)
        elif isinstance(default_val, float):
            details = active_client.get_float_details(key, default_val, scope)
        else:
            details = active_client.get_object_details(key, default_val, scope)
        flags_map[key] = details.value
        big_seg_status = _merge_big_segments_status(big_seg_status, details.big_segments_status)

    body: dict[str, Any] = {
        "enabled": enabled,
        "flags": flags_map,
        "pollAfterSeconds": poll_after_seconds,
    }
    if big_seg_status is not None:
        body["bigSegmentsStatus"] = big_seg_status
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    etag = f'"{hashlib.sha256(canonical).hexdigest()[:32]}"'
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "private, no-cache",
        "Vary": "Authorization",
        "ETag": etag,
        VERSION_HEADER: VERSION,
    }
    return body, etag, headers


def create_wsgi_bff_snapshot_app(
    *,
    allow_list: Mapping[str, Any],
    get_scope: Callable[[Mapping[str, Any]], Scope | Mapping[str, Any] | None],
    client: ToggleClient | None = None,
    poll_after_seconds: int = 30,
) -> Callable[[Mapping[str, Any], Callable[..., Any]], list[bytes]]:
    """Create a stdlib WSGI handler serving ADR-0013 GET /v1/flags snapshots with ETag/304."""

    def _app(environ: Mapping[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        if method not in ("GET", "HEAD"):
            start_response("405 Method Not Allowed", [(VERSION_HEADER, VERSION)])
            return [b"Method Not Allowed"]

        scope = get_scope(environ)
        if scope is None:
            start_response("401 Unauthorized", [(VERSION_HEADER, VERSION)])
            return [b"Unauthorized"]

        body, etag, headers = bff_snapshot(
            scope, allow_list, client=client, poll_after_seconds=poll_after_seconds
        )
        inm = str(environ.get("HTTP_IF_NONE_MATCH", "")).strip()
        if inm and (inm == "*" or etag in [p.strip().removeprefix("W/") for p in inm.split(",")]):
            start_response("304 Not Modified", list(headers.items()))
            return []

        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        start_response("200 OK", list(headers.items()))
        return [] if method == "HEAD" else [raw]

    return _app
