"""Tests for OTel OTLP metrics export, 5-component --version, and CLI exit codes 0/1/2."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import subprocess
import threading

from flag_guard.cli import main
from flag_guard.models import Finding, GuardResult
from flag_guard.telemetry import build_otlp_metrics_payload, export_otlp_metrics
from flag_guard.version import VERSION_PATTERN, get_version


def _expected_base_version() -> str:
    return (Path(__file__).resolve().parents[3] / "VERSION").read_text(encoding="utf-8").strip()


def test_version_matches_five_component_standard():
    ver = get_version()
    assert VERSION_PATTERN.match(ver), f"unexpected version format: {ver}"
    assert ver.startswith(f"{_expected_base_version()}.")


def test_version_prefers_baked_release_version_when_present(monkeypatch):
    import flag_guard.version as version_mod

    monkeypatch.delenv("TOGGLE_VERSION", raising=False)
    monkeypatch.delenv("TOGGLE_GIT_SHA", raising=False)
    monkeypatch.setattr(version_mod, "_load_baked_version", lambda: "1.0.0.7.deadbee")
    assert version_mod.get_version() == "1.0.0.7.deadbee"

    monkeypatch.setenv("TOGGLE_VERSION", "1.0.0.9.abcdef0")
    assert version_mod.get_version() == "1.0.0.9.abcdef0"


def test_cli_version_flag(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    out = capsys.readouterr().out.strip()
    expected_base = re.escape(_expected_base_version())
    assert re.match(rf"^{expected_base}\.[0-9a-f]{{7}}$", out)


def test_otlp_metrics_payload_and_http_export():
    received = []

    class OtlpHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            assert self.path == "/v1/metrics"
            length = int(self.headers.get("Content-Length", "0"))
            received.append(json.loads(self.rfile.read(length).decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    server = HTTPServer(("127.0.0.1", 0), OtlpHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        res = GuardResult(
            mode="audit",
            source="manifest",
            version="1.0.0.1.a5e509b",
            findings=[
                Finding(rule_id="orphaned-flag", severity="error", message="orphaned", flag_key="HOS-1"),
            ],
            references={},
            scanned_files=4,
            scanned_files_by_language={"go": 2, "python": 2},
            checked_keys=[],
            duration_ms=15.0,
        )
        payload = build_otlp_metrics_payload(res)
        res_attrs = {
            a["key"]: a["value"]["stringValue"]
            for a in payload["resourceMetrics"][0]["resource"]["attributes"]
        }
        assert res_attrs["service.name"] == "flag-guard"
        assert res_attrs["service.version"] == "1.0.0.1.a5e509b"

        metric_names = {
            m["name"] for m in payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        }
        assert "toggle.flag_guard.findings" in metric_names
        assert "toggle.flag_guard.scanned_files" in metric_names

        ok = export_otlp_metrics(res, endpoint=f"http://127.0.0.1:{server.server_port}")
        assert ok is True
        assert len(received) == 1
        assert received[0]["resourceMetrics"][0]["resource"]["attributes"][1]["value"]["stringValue"] == "1.0.0.1.a5e509b"
    finally:
        server.shutdown()


def test_cli_exit_codes_with_manifest_and_gomod(tmp_path: Path, capsys):
    (tmp_path / "app.py").write_text('client.get_boolean_value("HOS-1", False)\n', encoding="utf-8")
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        """
flags:
  - key: HOS-1
    kind: release
    lifecycleState: created
    safeVariationValue: false
    removalDueDate: "2027-03-01"
    links:
      - purpose: enablement
        provider: github
        ref: "PR#1"
      - purpose: removal
        provider: jira
        ref: "HOS-2"
""",
        encoding="utf-8",
    )

    # Exit 0: clean manifest + code
    code = main(
        [
            "audit",
            "--root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--today",
            "2026-12-30",
            "--format",
            "json",
        ]
    )
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["passed"] is True

    # Exit 1: add broken go.mod importing go-feature-flag without replace directive
    (tmp_path / "go.mod").write_text(
        "module example.com/bad\ngo 1.26\nrequire github.com/thomaspoignant/go-feature-flag v1.60.0\n",
        encoding="utf-8",
    )
    code_fail = main(
        [
            "audit",
            "--root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--today",
            "2026-12-30",
            "--format",
            "json",
        ]
    )
    assert code_fail == 1
    out_fail = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "go-mod-rules-replace" for f in out_fail["findings"])

    # Exit 2: missing manifest file
    code_err = main(["audit", "--root", str(tmp_path), "--manifest", str(tmp_path / "does-not-exist.yaml")])
    assert code_err == 2


def test_cli_pr_mode_git_diff_and_github_step_summary(tmp_path: Path, monkeypatch, capsys):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True, text=True)

    git("init", "-b", "main")
    git("config", "user.email", "test@ttec.com")
    git("config", "user.name", "Test")

    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        """
flags:
  - key: HOS-77
    kind: release
    lifecycleState: created
    safeVariationValue: false
    removalDueDate: "2027-03-01"
    links:
      - purpose: enablement
        provider: github
        ref: "PR#77"
      - purpose: removal
        provider: jira
        ref: "HOS-78"
""",
        encoding="utf-8",
    )
    (tmp_path / "base.go").write_text("package app\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "base")

    git("checkout", "-b", "feature")
    (tmp_path / "base.go").write_text(
        'package app\nfunc f(c any) { c.BooleanValue(r.Context(), "HOS-77", false, ec) }\n',
        encoding="utf-8",
    )
    git("add", "base.go")
    git("commit", "-m", "add flag")

    summary_file = tmp_path / "step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    code = main(
        [
            "pr",
            "--base",
            "main",
            "--root",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--today",
            "2026-12-30",
            "--format",
            "markdown",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "PASSED" in out
    assert "PASSED" in summary_file.read_text(encoding="utf-8")

