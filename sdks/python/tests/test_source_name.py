# SPDX-License-Identifier: MIT
from __future__ import annotations

import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from ttec_toggle.client import EvaluationMode, ToggleClient, ToggleProvider
from ttec_toggle.watcher import WatcherTelemetry


class _CaptureHandler(BaseHTTPRequestHandler):
    requests_log: list[dict[str, Any]] = []

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _record(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length).decode("utf-8") if length > 0 else ""
        entry = {
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        }
        self.requests_log.append(entry)
        return entry

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        if self.path == "/health":
            payload = json.dumps({"status": "ok"}).encode("utf-8")
        else:
            payload = json.dumps(
                {"demo": {"variations": {"on": True, "off": False}, "defaultRule": {"variation": "on"}}}
            ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self) -> None:  # noqa: N802
        self._record()
        if self.path.startswith("/ingest/v1/watcher"):
            self.send_response(202)
            self.end_headers()
            self.wfile.write(b"{}")
            return
        payload = json.dumps(
            {"key": "demo", "value": True, "variant": "on", "reason": "STATIC"}
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)


class SourceNameAttributionTest(unittest.TestCase):
    def setUp(self) -> None:
        _CaptureHandler.requests_log = []
        self._server = HTTPServer(("127.0.0.1", 0), _CaptureHandler)
        self._port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self._old_env = os.environ.get("TOGGLE_SOURCE_NAME")

    def tearDown(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._old_env is None:
            os.environ.pop("TOGGLE_SOURCE_NAME", None)
        else:
            os.environ["TOGGLE_SOURCE_NAME"] = self._old_env

    def test_env_and_explicit_source_name_headers(self) -> None:
        os.environ["TOGGLE_SOURCE_NAME"] = "env-billing-python"
        local_provider = ToggleProvider(
            service="legacy-svc",
            endpoint=f"http://127.0.0.1:{self._port}/relay/v1/flagsets/hos/flags",
            api_key="tgl_sdk_dev_test",
            mode=EvaluationMode.LOCAL,
            watcher_enabled=False,
        )
        self.assertEqual(local_provider.source_name, "env-billing-python")
        local_provider.shutdown()

        ofrep_provider = ToggleProvider(
            service="legacy-svc",
            source_name="explicit-orders-python",
            endpoint=f"http://127.0.0.1:{self._port}",
            api_key="tgl_ofr_dev_test",
            mode=EvaluationMode.OFREP,
            watcher_enabled=False,
        )
        self.assertEqual(ofrep_provider.source_name, "explicit-orders-python")
        ToggleClient(ofrep_provider).get_boolean_details("demo", False, {"targetingKey": "u1"})
        ofrep_provider.shutdown()

        flagset_req = next(
            r for r in _CaptureHandler.requests_log if "/flagsets/hos/flags" in r["path"]
        )
        self.assertEqual(flagset_req["headers"].get("x-toggle-source-name"), "env-billing-python")
        self.assertEqual(flagset_req["headers"].get("x-toggle-service"), "env-billing-python")
        self.assertTrue(flagset_req["headers"].get("x-toggle-sdk", "").startswith("toggle-python/"))

        ofrep_req = next(
            r for r in _CaptureHandler.requests_log if "/ofrep/v1/evaluate/flags/demo" in r["path"]
        )
        self.assertEqual(ofrep_req["headers"].get("x-toggle-source-name"), "explicit-orders-python")
        self.assertEqual(ofrep_req["headers"].get("x-toggle-service"), "explicit-orders-python")

    def test_watcher_transmits_source_name_headers_and_json(self) -> None:
        wt = WatcherTelemetry(
            endpoint=f"http://127.0.0.1:{self._port}/ingest/v1/watcher",
            api_key="tgl_sdk_dev_test",
            source_name="python-watcher-svc",
        )
        wt.record("demo", "boolean", "hit")
        wt.flush()
        watcher_req = next(
            r for r in _CaptureHandler.requests_log if r["path"] == "/ingest/v1/watcher"
        )
        self.assertEqual(watcher_req["headers"].get("x-toggle-source-name"), "python-watcher-svc")
        self.assertEqual(watcher_req["headers"].get("x-toggle-service"), "python-watcher-svc")
        parsed = json.loads(watcher_req["body"])
        self.assertEqual(parsed["source_name"], "python-watcher-svc")
        self.assertEqual(parsed["service_name"], "python-watcher-svc")


if __name__ == "__main__":
    unittest.main()
