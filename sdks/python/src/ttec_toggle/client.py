"""Toggle Python client, OpenFeature-compatible provider, dormancy, and snapshots."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from enum import Enum
from typing import Any, Mapping, Protocol

from opentelemetry.metrics import MeterProvider

from ttec_toggle.evaluator import EvaluationDetails, LocalRuleEvaluator
from ttec_toggle.metrics import State, ToggleMetrics
from ttec_toggle.ofrep import OFREPClient
from ttec_toggle.scopes import Scope, get_active_scope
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
    """OpenFeature-compatible provider wrapping local GOFF rules or OFREP with
    dormancy-by-default and background recovery from degraded startup.
    """

    def __init__(
        self,
        *,
        service: str,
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
    ) -> None:
        self.service = service
        self.flag_set = flag_set or os.getenv("TOGGLE_FLAG_SET") or service
        self.logger = logger or _LOGGER
        self.metrics = ToggleMetrics(flag_set=self.flag_set, meter_provider=meter_provider)

        self._lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._state: State = State.OFF
        self._active: FeatureProvider = NoopProvider()
        self._local: LocalRuleEvaluator | None = None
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
        # In OFREP mode, every evaluation hits Toggle's OFREP server with X-Toggle-SDK,
        # X-Toggle-Service, and X-Toggle-Value-Kind headers so the server captures queries/misses
        # directly; disabling client-side /ingest/v1/watcher flushes prevents double-counting.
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
            service_name=self.service,
            flush_interval_seconds=eff_watcher_interval,
            offline=(
                offline
                or kill_off
                or watcher_disabled
                or _is_disabled(eff_endpoint)
                or _is_disabled(eff_key)
            ),
        )

        if kill_off:
            self._set_state(State.OFF)
            return

        if static_flags is not None and (offline or _is_disabled(eff_endpoint)):
            local = LocalRuleEvaluator(
                initial_flags=static_flags,
                metrics=self.metrics,
                watcher=self.watcher,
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
                service_name=self.service,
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

        local = LocalRuleEvaluator(
            initial_flags=static_flags,
            endpoint=eff_endpoint,
            api_key=eff_key,
            poll_interval_seconds=eff_poll,
            metrics=self.metrics,
            watcher=self.watcher,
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
        # Serialize background thread teardown with _recover() using _lifecycle_lock (NOT _lock)
        # so concurrent flag evaluations never block on thread joins or synchronous HTTP flushes.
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
            flag_key, default_value, self._resolve_context(scope), expected_type=object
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


def snapshot(
    scope: Scope | Mapping[str, Any],
    allow_list: Mapping[str, bool],
    *,
    client: ToggleClient | None = None,
    poll_after_seconds: int = 30,
) -> tuple[dict[str, Any], str, dict[str, str]]:
    """Evaluate a browser boolean allow-list and return (body, etag, headers).

    Conforms to Blueprint §12.4 GET /v1/flags snapshot contract.
    """
    active_client = client or get_client()
    enabled = active_client.enabled
    flags_map: dict[str, bool] = {}
    for key in sorted(allow_list.keys()):
        default_val = bool(allow_list[key])
        if not enabled:
            flags_map[key] = default_val
        else:
            flags_map[key] = active_client.get_boolean_value(key, default_val, scope)

    body: dict[str, Any] = {
        "enabled": enabled,
        "flags": flags_map,
        "pollAfterSeconds": poll_after_seconds,
    }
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
