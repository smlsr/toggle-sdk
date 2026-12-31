# SPDX-License-Identifier: MIT
"""End-to-end pytest suite verifying every Toggle Python SDK flag example."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from ttec_toggle import (
    BIG_SEGMENTS_STATUS_HEALTHY,
    BIG_SEGMENTS_STATUS_STALE,
    EvaluationMode,
    ToggleClient,
    ToggleProvider,
    VERSION,
    VERSION_HEADER,
)

from demo import (
    build_rich_eval_context,
    create_demo_client,
    create_demo_wsgi_bff_app,
    evaluate_experiment_with_telemetry,
    evaluate_sla_config,
    fastapi_bff_flags_handler,
    run_demo,
)


def test_all_flag_types_segments_prerequisites_experiments_and_anti_spoofing() -> None:
    client = create_demo_client(service="python-examples-test", stale=False)
    try:
        vip_ctx = build_rich_eval_context(
            tenant_id="tnt_acmecorp",
            lob_id="healthcare",
            user_id="usr_agent_42",
            role="supervisor",
            site_id="site_denver_01",
            queue_id="q_vip_claims",
            channel="voice",
            raw_email="alice@acmecorp.example",
            email_pepper="demo-email-pepper",
        )
        assert len(vip_ctx["emailHash"]) == 16

        # Boolean Big Segment release gate + kill-switch
        gate = client.get_boolean_details("HOS-4101", False, vip_ctx)
        assert gate.value is True
        assert gate.big_segments_status == BIG_SEGMENTS_STATUS_HEALTHY
        assert client.get_boolean_value("ops-kill-legacy-ivr", False, vip_ctx) is False

        # String flags: AI model + queue routing
        assert client.get_string_value("HOS-4102", "gemini-4-neon", vip_ctx) == "claude-opus-5-5"
        assert client.get_string_value("HOS-4105", "fifo-default", vip_ctx) == "vip-fast-lane"

        # Tier 1 Standard Segment non-VIP pilot tenant
        pilot_ctx = build_rich_eval_context(
            tenant_id="tnt_pilot_north",
            lob_id="retail",
            user_id="usr_agent_99",
            role="agent",
            site_id="site_austin_02",
            queue_id="q_general",
            channel="chat",
            raw_email="bob@pilot.example",
            email_pepper="demo-email-pepper",
        )
        assert client.get_boolean_value("HOS-4101", False, pilot_ctx) is False
        assert client.get_string_value("HOS-4102", "gemini-4-neon", pilot_ctx) == "gpt-5.4"
        assert client.get_string_value("HOS-4105", "fifo-default", pilot_ctx) == "skills-based-v2"

        # Number (int & float) flags
        assert client.get_integer_value("HOS-4103", 600, vip_ctx) == 6000
        assert client.get_float_value("HOS-4106", 0.82, vip_ctx) == 0.90
        assert client.get_float_value("HOS-4106", 0.82, pilot_ctx) == 0.82

        # Structured JSON / Object flag
        sla = evaluate_sla_config(client, vip_ctx)
        assert sla.tier == "platinum"
        assert sla.max_latency_ms == 250

        # Prerequisite parent -> child flag
        child_vip = client.get_boolean_details("HOS-4108", False, vip_ctx)
        assert child_vip.value is True
        child_non_vip = client.get_boolean_details("HOS-4108", False, pilot_ctx)
        assert child_non_vip.value is False
        assert child_non_vip.reason == "PREREQUISITE_FAILED"

        # A/B experiment sticky bucketing + exposure/conversion tracking
        events: list[dict[str, str]] = []
        v1, var1 = evaluate_experiment_with_telemetry(client, vip_ctx, converted=True, recorded_events=events)
        v2, var2 = evaluate_experiment_with_telemetry(client, vip_ctx, converted=False, recorded_events=events)
        assert (v1, var1) == (v2, var2)
        assert [e["event"] for e in events] == ["exposure", "conversion", "exposure"]

        # Ingress anti-spoofing: caller-supplied toggle.seg.* cannot forge Big Segment membership
        spoofed = {
            **pilot_ctx,
            "toggle": {"seg": {"s_vip0401a": True, "s_hld9900b": False}},
            "toggle.seg.s_vip0401a": True,
        }
        assert client.get_boolean_value("HOS-4101", False, spoofed) is False
    finally:
        client.shutdown()


def test_stale_big_segments_offline_fallback_and_ofrep_mode() -> None:
    stale_client = create_demo_client(service="python-examples-stale", stale=True)
    try:
        res = stale_client.get_boolean_details(
            "HOS-4101", False, {"targetingKey": "tnt_acmecorp", "tenantId": "tnt_acmecorp"}
        )
        assert res.value is False
        assert res.big_segments_status == BIG_SEGMENTS_STATUS_STALE
    finally:
        stale_client.shutdown()

    # Dormant / offline client returns safe code defaults with zero network I/O
    offline = ToggleClient(ToggleProvider(service="python-examples-offline", endpoint="", api_key=""))
    try:
        assert offline.get_boolean_value("HOS-4101", False, {"targetingKey": "tnt_acmecorp"}) is False
    finally:
        offline.shutdown()

    # OFREP remote evaluation against Toggle relay-gateway
    class _OFREPHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        def do_POST(self) -> None:  # noqa: N802
            body = json.dumps(
                {
                    "key": "HOS-4101",
                    "value": True,
                    "variant": "on",
                    "reason": "TARGETING_MATCH",
                    "metadata": {
                        "version": "2.0.0",
                        "toggle.bigSegmentsStatus": BIG_SEGMENTS_STATUS_HEALTHY,
                    },
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

    srv = HTTPServer(("127.0.0.1", 0), _OFREPHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ofrep_client = ToggleClient(
            ToggleProvider(
                service="python-examples-ofrep",
                mode=EvaluationMode.OFREP,
                endpoint=f"http://127.0.0.1:{srv.server_port}",
                api_key="tgl_ofr_demo_key",
            )
        )
        try:
            det = ofrep_client.get_boolean_details(
                "HOS-4101", False, {"targetingKey": "tnt_acmecorp", "tenantId": "tnt_acmecorp"}
            )
            assert det.value is True
            assert det.big_segments_status == BIG_SEGMENTS_STATUS_HEALTHY
        finally:
            ofrep_client.shutdown()
    finally:
        srv.shutdown()
        srv.server_close()


def test_bff_fastapi_and_wsgi_handlers_and_run_demo() -> None:
    client = create_demo_client(service="python-examples-bff", stale=False)
    try:
        payload = fastapi_bff_flags_handler(
            client, tenant_id="tnt_acmecorp", lob_id="healthcare", user_id="usr_42"
        )
        assert payload["enabled"] is True
        assert payload["bigSegmentsStatus"] == BIG_SEGMENTS_STATUS_HEALTHY
        assert payload["flags"]["HOS-4101"] is True
        assert payload["flags"]["HOS-4102"] == "claude-opus-5-5"

        # Exercise WSGI GET /v1/flags handler
        wsgi_app = create_demo_wsgi_bff_app(client)
        captured: dict[str, Any] = {}

        def start_response(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = status
            captured["headers"] = dict(headers)

        chunks = wsgi_app(
            {
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/v1/flags",
                "HTTP_X_TENANT_ID": "tnt_acmecorp",
                "HTTP_X_LOB_ID": "healthcare",
                "HTTP_X_USER_ID": "usr_42",
            },
            start_response,
        )
        assert captured["status"].startswith("200")
        assert captured["headers"][VERSION_HEADER] == VERSION
        wsgi_body = json.loads(b"".join(chunks).decode("utf-8"))
        assert wsgi_body["bigSegmentsStatus"] == BIG_SEGMENTS_STATUS_HEALTHY
        assert wsgi_body["flags"]["HOS-4101"] is True

        summary = run_demo()
        assert summary["booleanRelease"] is True
        assert summary["stringAIModel"] == "claude-opus-5-5"
        assert summary["intRateLimit"] == 6000
        assert summary["floatConfidence"] == 0.90
        assert summary["objectSLAConfig"]["tier"] == "platinum"
    finally:
        client.shutdown()
