"""Tests for Toggle Python SDK Flag Query Watcher telemetry."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from ttec_toggle import (
    EvaluationMode,
    State,
    ToggleClient,
    ToggleProvider,
    WATCHER_OVERFLOW_FLAG_KEY,
    WatcherTelemetry,
)


def _start_mock_server() -> tuple[HTTPServer, str, list[dict[str, Any]], list[dict[str, str]]]:
    batches: list[dict[str, Any]] = []
    ofrep_headers: list[dict[str, str]] = []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
                return
            if self.path == "/v1/flags":
                body = json.dumps(
                    {
                        "existing-bool": {
                            "variations": {"on": True, "off": False},
                            "defaultRule": {"variation": "on"},
                        }
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if self.path == "/ingest/v1/watcher":
                with lock:
                    batches.append(json.loads(raw.decode("utf-8")))
                self.send_response(202)
                self.end_headers()
                self.wfile.write(b'{"accepted":true}')
                return
            if self.path.startswith("/ofrep/v1/evaluate/flags/"):
                with lock:
                    ofrep_headers.append(
                        {
                            "sdk": self.headers.get("X-Toggle-SDK", ""),
                            "service": self.headers.get("X-Toggle-Service", ""),
                            "value_kind": self.headers.get("X-Toggle-Value-Kind", ""),
                        }
                    )
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    b'{"key":"missing-str","errorCode":"FLAG_NOT_FOUND","errorDetails":"missing"}'
                )
                return
            self.send_response(404)
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}", batches, ofrep_headers


def test_watcher_cardinality_cap_and_flush() -> None:
    server, base_url, batches, _ = _start_mock_server()
    try:
        wt = WatcherTelemetry(
            endpoint=f"{base_url}/ingest/v1/watcher",
            api_key="tgl_ing_py_test",
            service_name="ml-worker",
            max_unknown=4,
        )
        for i in range(7):
            wt.record(f"unknown-key-{i}", "boolean", "miss", "FLAG_NOT_FOUND")
        wt.record("known-flag", "string", "hit")
        wt.flush()

        assert len(batches) == 1
        events = batches[0]["events"]
        overflow = [e for e in events if e["flag_key"] == WATCHER_OVERFLOW_FLAG_KEY]
        assert len(overflow) == 1
        assert overflow[0]["count"] == 3
        normal_misses = [
            e
            for e in events
            if e["outcome"] == "miss" and e["flag_key"] != WATCHER_OVERFLOW_FLAG_KEY
        ]
        assert len(normal_misses) == 4
    finally:
        server.shutdown()


def test_watcher_offline_zero_network() -> None:
    server, base_url, batches, ofrep_headers = _start_mock_server()
    try:
        provider = ToggleProvider(
            service="offline-py",
            endpoint=f"{base_url}/v1/flags",
            api_key="tgl_sdk_py",
            watcher_endpoint=f"{base_url}/ingest/v1/watcher",
            offline=True,
        )
        client = ToggleClient(provider)
        assert client.state == State.OFF
        assert client.get_boolean_value("missing-bool", False, {"targetingKey": "u1"}) is False
        client.flush_watcher()
        client.shutdown()
        assert len(batches) == 0
        assert len(ofrep_headers) == 0
    finally:
        server.shutdown()


def test_local_mode_captures_all_four_types_and_flushes() -> None:
    server, base_url, batches, _ = _start_mock_server()
    try:
        provider = ToggleProvider(
            service="py-inference",
            endpoint=f"{base_url}/v1/flags",
            api_key="tgl_sdk_py_local",
            mode=EvaluationMode.LOCAL,
            watcher_flush_interval_seconds=3600.0,
        )
        client = ToggleClient(provider)
        assert client.state == State.ON
        ctx = {"targetingKey": "u1"}
        assert client.get_boolean_value("existing-bool", False, ctx) is True
        assert client.get_boolean_value("miss-bool", False, ctx) is False
        assert client.get_string_value("miss-str", "fb", ctx) == "fb"
        assert client.get_float_value("miss-num", 2.5, ctx) == 2.5
        assert client.get_object_value("miss-obj", {"k": 1}, ctx) == {"k": 1}
        assert client.get_string_value("existing-bool", "fb", ctx) == "fb"  # type mismatch

        client.flush_watcher()
        client.shutdown()

        assert len(batches) == 1
        by_key = {f"{e['flag_key']}:{e['value_kind']}": e["outcome"] for e in batches[0]["events"]}
        assert by_key["existing-bool:boolean"] == "hit"
        assert by_key["miss-bool:boolean"] == "miss"
        assert by_key["miss-str:string"] == "miss"
        assert by_key["miss-num:number"] == "miss"
        assert by_key["miss-obj:object"] == "miss"
        assert by_key["existing-bool:string"] == "type_mismatch"
    finally:
        server.shutdown()


def test_ofrep_mode_sends_watcher_headers() -> None:
    server, base_url, _, ofrep_headers = _start_mock_server()
    try:
        provider = ToggleProvider(
            service="py-edge",
            endpoint=base_url,
            api_key="tgl_ofr_py",
            mode=EvaluationMode.OFREP,
        )
        client = ToggleClient(provider)
        assert client.state == State.ON
        assert client.get_string_value("missing-str", "fb", {"targetingKey": "u1"}) == "fb"
        client.shutdown()

        assert len(ofrep_headers) == 1
        assert ofrep_headers[0]["sdk"].startswith("toggle-python/")
        assert ofrep_headers[0]["service"] == "py-edge"
        assert ofrep_headers[0]["value_kind"] == "string"
    finally:
        server.shutdown()
