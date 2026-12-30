"""Tests for SARIF 2.1.0, GitHub Actions annotations, Bitbucket Code Insights, Markdown, JSON, and text outputs."""

import json

from flag_guard.formats import build_bitbucket_payload, render_output
from flag_guard.models import CodeReference, Finding, GuardResult


def _sample_result() -> GuardResult:
    return GuardResult(
        mode="pr",
        source="toggle",
        version="1.0.0.1.a5e509b",
        findings=[
            Finding(
                rule_id="undeclared-flag",
                severity="error",
                message="HOS-999: referenced in code but undeclared in Toggle",
                flag_key="HOS-999",
                path="src/server.go",
                line=27,
                remediation="Create HOS-999 in Toggle.",
            ),
            Finding(
                rule_id="default-value-drift",
                severity="warning",
                message="HOS-100: code default True differs from Toggle safe variation False",
                flag_key="HOS-100",
                path="web/App.tsx",
                line=14,
                remediation="Change default to false.",
            ),
        ],
        references={
            "HOS-999": [CodeReference(key="HOS-999", path="src/server.go", line=27, language="go")],
            "HOS-100": [CodeReference(key="HOS-100", path="web/App.tsx", line=14, language="typescript")],
        },
        scanned_files=2,
        scanned_files_by_language={"go": 1, "typescript": 1},
        checked_keys=["HOS-100", "HOS-999"],
        duration_ms=12.4,
    )


def test_sarif_2_1_0_format():
    raw = render_output(_sample_result(), "sarif")
    doc = json.loads(raw)
    assert doc["version"] == "2.1.0"
    assert "sarif-2.1.0" in doc["$schema"]
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "flag-guard"
    assert run["tool"]["driver"]["version"] == "1.0.0.1.a5e509b"
    assert len(run["results"]) == 2
    assert run["results"][0]["ruleId"] == "undeclared-flag"
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/server.go"
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 27


def test_github_actions_annotations_format():
    raw = render_output(_sample_result(), "github")
    lines = raw.splitlines()
    assert lines[0].startswith("::error title=undeclared-flag,file=src/server.go,line=27::")
    assert lines[1].startswith("::warning title=default-value-drift,file=web/App.tsx,line=14::")


def test_bitbucket_code_insights_json_format():
    payload = build_bitbucket_payload(_sample_result())
    assert payload["report"]["result"] == "FAILED"
    assert payload["report"]["reporter"] == "toggle-flag-guard/1.0.0.1.a5e509b"
    assert len(payload["annotations"]) == 2
    assert payload["annotations"][0]["severity"] == "HIGH"
    assert payload["annotations"][0]["path"] == "src/server.go"
    assert payload["annotations"][0]["line"] == 27

    parsed = json.loads(render_output(_sample_result(), "bitbucket"))
    assert parsed["report"]["result"] == "FAILED"


def test_markdown_and_json_and_text_formats():
    md = render_output(_sample_result(), "markdown")
    assert "## Toggle `flag-guard` (pr) — FAILED" in md
    assert "`1.0.0.1.a5e509b`" in md
    assert "`undeclared-flag`" in md

    js = json.loads(render_output(_sample_result(), "json"))
    assert js["version"] == "1.0.0.1.a5e509b"
    assert js["passed"] is False
    assert js["summary"]["errors"] == 1
    assert js["summary"]["warnings"] == 1

    txt = render_output(_sample_result(), "text")
    assert "## flag-guard (pr): 2 flag key(s) checked" in txt
    assert "- FAIL HOS-999" in txt
