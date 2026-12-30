"""Tests for live Toggle API adapter, local YAML/JSON manifest mode, and Jira retries."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import threading

from flag_guard.jira import Jira
from flag_guard.manifest import load_manifest_file
from flag_guard.models import CodeReference, Finding, GuardResult
from flag_guard.toggle_api import ToggleApiClient


def _start_server(handler_cls):
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def test_toggle_api_fetch_paginated_flags_and_upload_report():
    uploaded = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            assert self.headers.get("Authorization") == "Bearer tgl_svc_test"
            if self.path == "/api/v1/projects/hos/flags":
                body = {
                    "items": [
                        {
                            "key": "HOS-1",
                            "kind": "release",
                            "lifecycleState": "created",
                            "flagSets": ["hos-admin"],
                            "removalDueDate": "2027-03-01",
                            "links": [
                                {"purpose": "enablement", "provider": "github", "ref": "PR#1"},
                                {"purpose": "removal", "provider": "jira", "ref": "HOS-2"},
                            ],
                        }
                    ],
                    "nextCursor": "page2",
                }
            elif self.path == "/api/v1/projects/hos/flags?cursor=page2":
                body = {
                    "items": [
                        {
                            "key": "ops-kill",
                            "kind": "ops",
                            "permanent": True,
                            "lifecycleState": "created",
                            "reviewDueDate": "2027-03-30",
                        }
                    ]
                }
            else:
                self.send_response(404)
                self.end_headers()
                return
            data = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            assert self.path == "/api/v1/projects/hos/flag-guard/report"
            length = int(self.headers.get("Content-Length", "0"))
            uploaded.append(json.loads(self.rfile.read(length).decode("utf-8")))
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"id":"rpt_123"}')

    server, base_url = _start_server(Handler)
    try:
        client = ToggleApiClient(base_url=base_url, token="tgl_svc_test", project="hos", version="1.0.0.1.abcdef1")
        catalog = client.fetch_flags()
        assert set(catalog.keys()) == {"HOS-1", "ops-kill"}
        assert catalog["ops-kill"].permanent is True

        res = GuardResult(
            mode="pr",
            source="toggle",
            version="1.0.0.1.abcdef1",
            findings=[Finding(rule_id="undeclared-flag", severity="error", message="missing", flag_key="HOS-9")],
            references={"HOS-1": [CodeReference(key="HOS-1", path="a.go", line=5, language="go")]},
            scanned_files=1,
            checked_keys=["HOS-1"],
        )
        ack = client.upload_report(res, repo="TTEC/hos", commit_sha="abc1234", pr_number="42")
        assert ack["id"] == "rpt_123"
        assert len(uploaded) == 1
        assert uploaded[0]["version"] == "1.0.0.1.abcdef1"
        assert uploaded[0]["prNumber"] == "42"
        assert uploaded[0]["errorCount"] == 1
    finally:
        server.shutdown()


def test_local_yaml_and_json_manifests(tmp_path: Path):
    yaml_path = tmp_path / "flags.yaml"
    yaml_path.write_text(
        """
flags:
  - key: HOS-10
    kind: release
    flagSets: [hos-admin]
    removalDueDate: "2027-03-01"
    enablementLink: "https://github.com/TTEC/hos/pull/10"
    removalLink: "HOS-11"
""",
        encoding="utf-8",
    )
    ymap = load_manifest_file(yaml_path)
    assert "HOS-10" in ymap
    assert len(ymap["HOS-10"].links) == 2

    json_path = tmp_path / "flags.json"
    json_path.write_text(
        json.dumps(
            {
                "flags": {
                    "ADDI-20": {
                        "kind": "release",
                        "flagSets": ["addi"],
                        "removalDueDate": "2027-03-01",
                        "links": {"enablement": "https://bitbucket.org/ttec/addi/pull-requests/5", "removal": "ADDI-21"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    jmap = load_manifest_file(json_path)
    assert "ADDI-20" in jmap
    assert any(l.provider == "bitbucket" for l in jmap["ADDI-20"].links)


def test_jira_retries_on_429():
    attempts = {"count": 0}

    class RetryHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            attempts["count"] += 1
            if attempts["count"] == 1:
                self.send_response(429)
                self.send_header("Retry-After", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"key": "HOS-1", "fields": {"subtasks": [], "issuelinks": []}}).encode())

    server, base_url = _start_server(RetryHandler)
    try:
        j = Jira(base_url=base_url, user="bot", token="secret", backoff_base=0.01)
        issue = j.issue("HOS-1")
        assert issue is not None and issue["key"] == "HOS-1"
        assert attempts["count"] == 2
    finally:
        server.shutdown()
