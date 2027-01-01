"""Unit test suite for the ttec_toggle Python SDK."""

from __future__ import annotations

import http.server
import json
import logging
import os
import threading
import time
from typing import Any

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader

from ttec_toggle import (
    ADDIScope,
    CloudLoggingFormatter,
    EdgeScope,
    EvaluationMode,
    HOSScope,
    METRIC_EVALUATION_DURATION,
    METRIC_EVALUATIONS,
    METRIC_PROVIDER_STATE,
    ProjectScope,
    State,
    VERSION,
    VERSION_HEADER,
    bind_scope,
    flags_enabled,
    resolve_otel_flush_interval_ms,
    hash_sensitive_value,
    init_flags,
    shutdown,
    snapshot,
    state,
    validate_version,
)
from ttec_toggle.testing import FlagOverrideController

SAMPLE_FLAGS: dict[str, dict[str, Any]] = {
    "HOS-1001": {
        "variations": {"off": False, "on": True},
        "targeting": [
            {
                "name": "enterprise-admin",
                "query": 'tenantId in ["tnt_acmecorp", "tnt_ttec_qa"] and role eq "admin"',
                "variation": "on",
            }
        ],
        "defaultRule": {"variation": "off"},
        "version": "1.2.0",
    },
    "HOS-1002": {
        "variations": {"off": False, "on": True},
        "defaultRule": {"variation": "on"},
        "metadata": {"dependsOn": {"HOS-1001": True}},
        "version": "1.0.0",
    },
    "ADDI-2001": {
        "variations": {"control": "legacy-v1", "fast": "neural-v2"},
        "targeting": [
            {
                "name": "es-en-pilot",
                "query": 'sourceLang eq "es-MX" and targetLang eq "en-US"',
                "variation": "fast",
            }
        ],
        "defaultRule": {"variation": "control"},
        "version": "2.1.0",
    },
    "HOS-ROLLOUT": {
        "variations": {"off": False, "on": True},
        "defaultRule": {"percentage": {"off": 50, "on": 50}},
    },
    "ops-retries": {
        "variations": {"high": 5},
        "defaultRule": {"variation": "high"},
    },
    "ops-ratio": {
        "variations": {"std": 1.75},
        "defaultRule": {"variation": "std"},
    },
    "ops-disabled": {
        "variations": {"on": True},
        "defaultRule": {"variation": "on"},
        "disable": True,
    },
}


def test_version_standard() -> None:
    assert validate_version(VERSION)
    env_ver = os.environ.get("TOGGLE_VERSION", "").strip().lower()
    if env_ver and validate_version(env_ver):
        assert VERSION == env_ver
    else:
        assert VERSION.startswith("1.0.0.")
    assert not validate_version("1.0.0")
    assert not validate_version("1.0.0.1.INVALID")


def test_dormancy_matrix() -> None:
    # 1. Empty endpoint -> State.OFF
    c_off = init_flags("py-dormant", endpoint="", api_key="")
    assert state() == State.OFF
    assert not flags_enabled()
    assert c_off.get_boolean_value("HOS-1001", True, HOSScope(tenant_id="tnt_acmecorp")) is True
    shutdown()

    # 2. Endpoint="disabled" -> State.OFF
    c_dis = init_flags("py-disabled", endpoint="disabled", api_key="tgl_sdk_dev_123")
    assert c_dis.state == State.OFF
    shutdown()

    # 3. Endpoint set without key -> State.OFF
    c_nokey = init_flags("py-nokey", endpoint="http://127.0.0.1:1", api_key="")
    assert c_nokey.state == State.OFF
    shutdown()

    # 4. Kill switch wins over static flags
    c_kill = init_flags(
        "py-kill",
        static_flags=SAMPLE_FLAGS,
        feature_flags_enabled=False,
    )
    assert c_kill.state == State.OFF
    shutdown()


def test_scopes_hmac_and_contextvars() -> None:
    hos = HOSScope(
        tenant_id="tnt_acmecorp",
        sub_tenant_id="sub_1",
        lob_id="lob_a",
        role="admin",
        actor_id="impersonator",
    )
    hos_ctx = hos.to_eval_context()
    assert hos_ctx["targetingKey"] == "tnt_acmecorp"
    assert "actorId" not in hos_ctx

    addi = ADDIScope(
        tenant_id="tnt_addi",
        directory_tn="+15551234567",
        pepper="secret-pepper",
        source_lang="es-MX",
        target_lang="en-US",
    )
    addi_ctx = addi.to_eval_context()
    assert len(addi_ctx["directoryTnHash"]) == 16
    assert "5551234567" not in addi_ctx["directoryTnHash"]
    assert "directory_tn" not in addi_ctx
    assert not addi.missing_pepper

    addi_no_pepper = ADDIScope(tenant_id="tnt_addi", directory_tn="+15551234567", pepper="")
    assert addi_no_pepper.missing_pepper
    assert "directoryTnHash" not in addi_no_pepper.to_eval_context()
    assert hash_sensitive_value("+15551234567", "") is None

    edge = EdgeScope(tenant_id="tnt_edge", site_id="site_01")
    assert edge.to_eval_context()["siteId"] == "site_01"

    proj = ProjectScope(
        project="custom",
        key="org_7",
        attributes={"tier": "gold", "blank": "  "},
        sensitive_raw={"phone": "+1999"},
        pepper="p",
    )
    pctx = proj.to_eval_context()
    assert pctx["tier"] == "gold"
    assert "blank" not in pctx
    assert len(pctx["phoneHash"]) == 16


def test_local_evaluator_prerequisites_rollout_and_otel() -> None:
    reader = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[reader])
    client = init_flags(
        "py-local",
        static_flags=SAMPLE_FLAGS,
        flag_set="hos-admin",
        meter_provider=mp,
    )
    try:
        admin = HOSScope(tenant_id="tnt_acmecorp", role="admin")
        with bind_scope(admin):
            assert client.get_boolean_value("HOS-1001", False) is True
            assert client.get_boolean_value("HOS-1002", False) is True
            assert client.get_integer_value("ops-retries", 1) == 5
            assert client.get_float_value("ops-ratio", 0.5) == 1.75
            disabled_details = client.get_boolean_details("ops-disabled", False)
            assert disabled_details.value is False
            assert disabled_details.reason == "DISABLED"

        viewer = HOSScope(tenant_id="tnt_globex", role="viewer")
        dep_details = client.get_boolean_details("HOS-1002", False, viewer)
        assert dep_details.value is False
        assert dep_details.reason == "PREREQUISITE_FAILED"

        addi = ADDIScope(tenant_id="tnt_addi", source_lang="es-MX", target_lang="en-US")
        assert client.get_string_value("ADDI-2001", "fallback", addi) == "neural-v2"

        # Deterministic percentage bucketing across repeated calls.
        r1 = client.get_boolean_value("HOS-ROLLOUT", False, HOSScope(tenant_id="tnt_bucket_42"))
        r2 = client.get_boolean_value("HOS-ROLLOUT", False, HOSScope(tenant_id="tnt_bucket_42"))
        assert r1 == r2

        # Snapshot contract verification.
        body, etag, headers = snapshot(
            admin,
            {"HOS-1001": False, "HOS-1002": False},
            client=client,
        )
        assert body["enabled"] is True
        assert body["flags"] == {"HOS-1001": True, "HOS-1002": True}
        assert body["pollAfterSeconds"] == 30
        assert headers["ETag"] == etag
        assert headers["Cache-Control"] == "private, no-cache"
        assert headers["Vary"] == "Authorization"
        assert headers[VERSION_HEADER] == VERSION

        # Verify OpenTelemetry metrics recorded with zero PII.
        metrics_data = reader.get_metrics_data()
        names: set[str] = set()
        for rm in metrics_data.resource_metrics:
            for sm in rm.scope_metrics:
                assert sm.scope.version == VERSION
                for m in sm.metrics:
                    names.add(m.name)
                    for dp in m.data.data_points:
                        attrs = dict(dp.attributes or {})
                        for forbidden in (
                            "targetingKey",
                            "tenantId",
                            "userId",
                            "directoryTnHash",
                            "feature_flag.value",
                        ):
                            assert forbidden not in attrs
        assert METRIC_EVALUATIONS in names
        assert METRIC_EVALUATION_DURATION in names
        assert METRIC_PROVIDER_STATE in names
    finally:
        shutdown()


def test_ofrep_remote_and_local_etag_recovery() -> None:
    healthy = {"ok": False}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                self.send_response(200 if healthy["ok"] else 503)
                self.end_headers()
                return
            if self.path == "/flags.json":
                if not healthy["ok"]:
                    self.send_response(503)
                    self.end_headers()
                    return
                if self.headers.get("If-None-Match") == '"v1"':
                    self.send_response(304)
                    self.end_headers()
                    return
                payload = json.dumps(SAMPLE_FLAGS).encode("utf-8")
                self.send_response(200)
                self.send_header("ETag", '"v1"')
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.headers.get("X-API-Key") != "tgl_ofr_dev_key":
                self.send_response(401)
                self.end_headers()
                return
            if self.path == "/ofrep/v1/evaluate/flags/HOS-1001":
                resp = json.dumps(
                    {
                        "key": "HOS-1001",
                        "value": True,
                        "variant": "on",
                        "reason": "TARGETING_MATCH",
                        "metadata": {"version": "1.2.0"},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(resp)
                return
            self.send_response(404)
            self.end_headers()
            self.wfile.write(json.dumps({"errorCode": "FLAG_NOT_FOUND"}).encode("utf-8"))

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # Local degraded -> recovered test.
        c_local = init_flags(
            "py-recover",
            endpoint=f"http://127.0.0.1:{port}/flags.json",
            api_key="tgl_sdk_dev_key",
            mode=EvaluationMode.LOCAL,
            retry_initial_seconds=0.02,
            retry_max_seconds=0.05,
            poll_interval_seconds=0.05,
        )
        assert c_local.state == State.DEGRADED
        healthy["ok"] = True
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and c_local.state != State.ON:
            time.sleep(0.02)
        assert c_local.state == State.ON
        assert (
            c_local.get_boolean_value("HOS-1001", False, HOSScope(tenant_id="tnt_acmecorp", role="admin"))
            is True
        )
        shutdown()

        # OFREP remote evaluation test.
        c_ofrep = init_flags(
            "py-ofrep",
            endpoint=f"http://127.0.0.1:{port}",
            api_key="tgl_ofr_dev_key",
            mode=EvaluationMode.OFREP,
        )
        assert c_ofrep.state == State.ON
        assert (
            c_ofrep.get_boolean_value("HOS-1001", False, HOSScope(tenant_id="tnt_acmecorp"))
            is True
        )
        assert (
            c_ofrep.get_boolean_value("MISSING-999", False, HOSScope(tenant_id="tnt_acmecorp"))
            is False
        )
        shutdown()
    finally:
        server.shutdown()
        server.server_close()


def test_pytest_fixture_toggle_flags_override(
    toggle_flags_override: FlagOverrideController,
) -> None:
    toggle_flags_override.set("HOS-9999", True)
    toggle_flags_override.set("ADDI-PROMPT", "concise-v2")
    client = init_flags("py-fixture-check", endpoint="")
    try:
        override = FlagOverrideController(client)
        try:
            override.update({"HOS-9999": True, "ADDI-PROMPT": "concise-v2"})
            scope = HOSScope(tenant_id="tnt_qa")
            assert client.get_boolean_value("HOS-9999", False, scope) is True
            assert client.get_string_value("ADDI-PROMPT", "control", scope) == "concise-v2"
            assert len(override.history) == 2
        finally:
            override.restore()
        assert client.state == State.OFF
    finally:
        shutdown()


def test_cloud_logging_formatter() -> None:
    formatter = CloudLoggingFormatter()
    record = logging.LogRecord(
        name="ttec_toggle",
        level=logging.WARNING,
        pathname=__file__,
        lineno=1,
        msg="relay degraded",
        args=(),
        exc_info=None,
    )
    record.playwright_run_id = "run-1"
    record.playwright_test_id = "test-2"
    parsed = json.loads(formatter.format(record))
    assert parsed["severity"] == "WARNING"
    assert parsed["message"] == "relay degraded"
    assert parsed["logging.googleapis.com/labels"]["version"] == VERSION
    assert parsed["logging.googleapis.com/labels"]["playwright_run_id"] == "run-1"
    assert parsed["logging.googleapis.com/labels"]["playwright_test_id"] == "test-2"


def test_unprovisioned_env_aliases_and_bootstrap_timeout(monkeypatch: Any) -> None:
    hits = {"count": 0}
    release = threading.Event()

    class SlowHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            hits["count"] += 1
            release.wait(timeout=3.0)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            try:
                self.wfile.write(json.dumps(SAMPLE_FLAGS).encode("utf-8"))
            except BrokenPipeError:
                pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1. TOGGLE_ENABLED=false short-circuits before any network request.
        monkeypatch.setenv("TOGGLE_ENABLED", "false")
        monkeypatch.setenv("TOGGLE_RELAY_URL", f"http://127.0.0.1:{port}/flags.json")
        monkeypatch.setenv("TOGGLE_SERVER_SDK_KEY", "tgl_sdk_dev_key")
        c_off = init_flags("py-env-off")
        assert c_off.state == State.OFF
        assert hits["count"] == 0
        assert c_off.get_boolean_value("demo.api.toggle-live-check", False, HOSScope(tenant_id="t1")) is False
        shutdown()

        # 2. Slow relay respects TOGGLE_BOOTSTRAP_TIMEOUT_MS and degrades without blocking.
        monkeypatch.setenv("TOGGLE_ENABLED", "true")
        monkeypatch.setenv("TOGGLE_BOOTSTRAP_TIMEOUT_MS", "50")
        started = time.monotonic()
        c_slow = init_flags("py-timeout", retry_initial_seconds=10.0, retry_max_seconds=30.0)
        elapsed = time.monotonic() - started
        assert c_slow.state == State.DEGRADED
        assert elapsed < 1.0
        assert c_slow.get_boolean_value("demo.api.toggle-live-check", False, HOSScope(tenant_id="t1")) is False
        shutdown()
    finally:
        release.set()
        server.shutdown()
        server.server_close()


def test_resolve_otel_flush_interval_ms_parsing(monkeypatch: Any) -> None:
    for key in ("TOGGLE_OTEL_FLUSH_INTERVAL_MS", "TOGGLE_OTEL_FLUSH_INTERVAL", "OTEL_METRIC_EXPORT_INTERVAL"):
        monkeypatch.delenv(key, raising=False)
    assert resolve_otel_flush_interval_ms() == 5000
    monkeypatch.setenv("TOGGLE_OTEL_FLUSH_INTERVAL_MS", "2500")
    assert resolve_otel_flush_interval_ms() == 2500
    monkeypatch.setenv("TOGGLE_OTEL_FLUSH_INTERVAL_MS", "")
    monkeypatch.setenv("TOGGLE_OTEL_FLUSH_INTERVAL", "5s")
    assert resolve_otel_flush_interval_ms() == 5000
    monkeypatch.setenv("TOGGLE_OTEL_FLUSH_INTERVAL", "1m")
    assert resolve_otel_flush_interval_ms() == 60000
    monkeypatch.setenv("TOGGLE_OTEL_FLUSH_INTERVAL", "invalid")
    assert resolve_otel_flush_interval_ms() == 5000
