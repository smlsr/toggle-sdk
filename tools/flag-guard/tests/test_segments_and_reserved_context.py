# SPDX-License-Identifier: MIT
"""Tests for ADR-0030 reserved context key anti-spoofing and segment validation in flag-guard."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading

from flag_guard.checks import check_reserved_context_violations, check_segment_references
from flag_guard.cli import main
from flag_guard.config import ToggleRepoConfig
from flag_guard.manifest import load_manifest_file, load_manifest_segments
from flag_guard.models import CodeReference, FlagRecord, SegmentRecord
from flag_guard.scanner import scan_reserved_context_keys
from flag_guard.toggle_api import ToggleApiClient


def test_scanner_detects_reserved_context_keys_across_go_ts_and_python() -> None:
    go_code = '''package app
func eval() {
    attrs := map[string]any{
        "tenantId": "tnt_1",
        "toggle": map[string]any{"seg": map[string]any{"s_vip": true}},
        "gofeatureflag.currentDateTime": "2099-01-01T00:00:00Z",
    }
    attrs["toggle.seg.s_vip"] = true
    // "toggle": "comment should be ignored"
}
'''
    go_v = scan_reserved_context_keys(go_code, "app.go", "go")
    assert [v.key for v in go_v] == [
        "toggle",
        "gofeatureflag.currentDateTime",
        "toggle.seg.s_vip",
    ]

    ts_code = """
const evalCtx = {
  targetingKey: "tnt_1",
  toggle: { seg: { s_vip: true } },
  "toggle.st": "ok",
};
const uiProps = { toggle: () => setOpen((o) => !o) }; // benign UI callback must NOT trigger
"""
    ts_v = scan_reserved_context_keys(ts_code, "app.ts", "typescript")
    assert [v.key for v in ts_v] == ["toggle", "toggle.st"]

    py_code = """
ctx = {
    "targetingKey": "tnt_1",
    "toggle.seg.s_vip": True,
}
ctx["gofeatureflag.currentDateTime"] = "2099-01-01T00:00:00Z"
# ctx["toggle"] = {}  # comment ignored
"""
    py_v = scan_reserved_context_keys(py_code, "app.py", "python")
    assert [v.key for v in py_v] == ["toggle.seg.s_vip", "gofeatureflag.currentDateTime"]

    findings = check_reserved_context_violations(go_v)
    assert len(findings) == 3
    assert all(f.rule_id == "reserved-context-key" and f.severity == "error" for f in findings)


def test_segment_reference_validation_and_cli_manifest_audit(tmp_path: Path) -> None:
    manifest = tmp_path / "flags.yaml"
    manifest.write_text(
        """
segments:
  - key: vip-enterprise-tenants
    tier: big
    slot: s_vip0401a
    subjectAttributes: [tenantId]
    status: active
  - key: old-archived-cohort
    tier: standard
    status: archived
flags:
  - key: HOS-4001
    kind: release
    lifecycleState: created
    flagSets: [hos-api]
    valueType: boolean
    safeVariationValue: false
    removalDueDate: "2027-06-01"
    segments: [vip-enterprise-tenants]
    links:
      enablement: HOS-4001
      removal: HOS-4099
""",
        encoding="utf-8",
    )

    toggle_yaml = tmp_path / ".toggle.yaml"
    toggle_yaml.write_text(
        """
project: hos
flagSets: [hos-api]
segments: [vip-enterprise-tenants]
manifest: flags.yaml
policy:
  checkGoMod: false
""",
        encoding="utf-8",
    )

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    app_file = src_dir / "service.py"
    app_file.write_text(
        'enabled = client.get_boolean_value("HOS-4001", False, {"targetingKey": "tnt_1", "tenantId": "tnt_1"})\n',
        encoding="utf-8",
    )

    # Clean audit passes with exit 0 using .toggle.yaml manifest auto-discovery.
    rc = main(["audit", "--root", str(tmp_path), "--today", "2026-12-30"])
    assert rc == 0

    # Adding a reserved context key fails audit with exit 1.
    app_file.write_text(
        'ctx = {"targetingKey": "tnt_1", "toggle.seg.s_vip0401a": True}\n'
        'enabled = client.get_boolean_value("HOS-4001", False, ctx)\n',
        encoding="utf-8",
    )
    rc_bad = main(["audit", "--root", str(tmp_path), "--today", "2026-12-30"])
    assert rc_bad == 1

    # Direct segment validation rejects undeclared, archived, and disallowed segments.
    catalog = load_manifest_file(manifest)
    segs = load_manifest_segments(manifest)
    bad_cfg = ToggleRepoConfig(
        project="hos",
        flag_sets=["hos-api"],
        segments=["vip-enterprise-tenants", "old-archived-cohort", "missing-seg", "BAD KEY!"],
    )
    seg_findings = check_segment_references(
        config=bad_cfg,
        catalog=catalog,
        manifest_segments=segs,
    )
    rule_ids = {f.rule_id for f in seg_findings}
    assert "archived-segment" in rule_ids
    assert "undeclared-segment" in rule_ids
    assert "invalid-segment-key" in rule_ids

    # Even with an empty manifest_segments catalog (`{}`), undeclared segments and
    # disallowed segments on catalog flags are still flagged (no silent bypass).
    empty_cat_findings = check_segment_references(
        config=ToggleRepoConfig(
            project="hos",
            flag_sets=["hos-api"],
            segments=["only-allowed-seg"],
        ),
        catalog=catalog,
        references={},
        manifest_segments={},
    )
    empty_rules = {f.rule_id for f in empty_cat_findings}
    assert "undeclared-segment" in empty_rules
    assert "segment-not-allowed" in empty_rules


def test_scanner_catches_multiline_addcustom_dot_assign_backtick_and_hash_in_string() -> None:
    go_code = """
builder := ffcontext.NewEvaluationContextBuilder("u1")
builder.AddCustom("toggle.seg.s_vip", true)
spec := ffcontext.GoffContextSpecifics{
    CurrentDateTime: &now,
}
ctx := map[string]any{
    "gofeatureflag": map[string]any{
        "currentDateTime": "2099-01-01T00:00:00Z",
    },
}
"""
    go_v = scan_reserved_context_keys(go_code, "service.go", "go")
    assert len(go_v) == 3

    ts_code = """
const a = { `toggle.seg.s_vip`: true };
ctx.toggle = { seg: { s_vip: true } };
const b = {
  gofeatureflag: {
    currentDateTime: "2099-01-01T00:00:00Z",
  },
};
"""
    ts_v = scan_reserved_context_keys(ts_code, "app.ts", "typescript")
    assert len(ts_v) >= 3

    py_code = """
ctx = {"note": "ticket #123", "toggle.seg.s_vip": True}
nested = {
    "gofeatureflag": {
        "currentDateTime": "2099-01-01T00:00:00Z",
    }
}
"""
    py_v = scan_reserved_context_keys(py_code, "app.py", "python")
    assert len(py_v) == 2


def test_scanner_avoids_ui_toggle_false_positives_and_handles_nested_braces_and_api_segments() -> None:
    # 1. Ordinary UI `.toggle =` method assignments must NOT false-positive
    ui_ts = """
class Drawer {
  constructor() {
    this.toggle = this.toggle.bind(this);
    menu.toggle = () => { setOpen(!open); };
  }
}
"""
    assert scan_reserved_context_keys(ui_ts, "drawer.tsx", "typescript") == []

    # 2. Nested braces inside GoffContextSpecifics and map[string]interface{} still detect reserved fields
    nested_go = """package main
func f() {
    spec := ffcontext.GoffContextSpecifics{
        ExporterMetadata: map[string]any{"env": "prod"},
        CurrentDateTime: &now,
    }
    raw := map[string]interface{}{
        "gofeatureflag": map[string]interface{}{
            "currentDateTime": "2099-01-01T00:00:00Z",
        },
    }
}
"""
    go_v = scan_reserved_context_keys(nested_go, "svc.go", "go")
    assert len(go_v) == 2
    assert go_v[0].line == 5
    assert go_v[0].block_start_line == 3
    assert go_v[0].key == "gofeatureflag.currentDateTime"
    assert go_v[1].line == 9
    assert go_v[1].key == "gofeatureflag.currentDateTime"

    # Python equality check & allowed gofeatureflag subfields must NOT false-positive
    safe_py = 'ctx = dict(is_on=toggle == True, gofeatureflag={"exporter": "prod"})\n'
    assert scan_reserved_context_keys(safe_py, "safe.py", "python") == []
    bad_py = 'ctx = dict(toggle={"seg": {"vip": True}})\n'
    assert len(scan_reserved_context_keys(bad_py, "bad.py", "python")) >= 1

    # 3. Multi-repo scoping: flags not referenced by this repo & outside flag_sets are ignored
    other_repo_flag = FlagRecord(
        key="OTHER-999",
        flag_sets=("other-service",),
        segments=("other-repo-seg",),
    )
    my_flag = FlagRecord(
        key="HOS-100",
        flag_sets=("hos-api",),
        segments=("vip-tenants",),
    )
    scoped_findings = check_segment_references(
        config=ToggleRepoConfig(project="hos", flag_sets=["hos-api"], segments=["vip-tenants"]),
        catalog={"HOS-100": my_flag, "OTHER-999": other_repo_flag},
        references={"HOS-100": [CodeReference(key="HOS-100", path="app.py", line=10, language="python")]},
        manifest_segments={
            "vip-tenants": SegmentRecord(key="vip-tenants", tier="big", slot="s_vip"),
            "other-repo-seg": SegmentRecord(key="other-repo-seg", tier="standard"),
        },
    )
    assert scoped_findings == []

    # 4. ToggleApiClient.fetch_segments constructs SegmentRecord with `tier=` cleanly
    class _SegAPI(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps(
                {
                    "segments": [
                        {
                            "key": "vip-enterprise-tenants",
                            "tier": "big",
                            "slot": "s_vip0401a",
                            "status": "active",
                            "subjectAttributes": [{"name": "tenantId"}],
                        }
                    ]
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _SegAPI)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        api = ToggleApiClient(base_url=f"http://127.0.0.1:{port}", token="k", project="hos")
        segs = api.fetch_segments()
        assert "vip-enterprise-tenants" in segs
        assert segs["vip-enterprise-tenants"].tier == "big"
        assert segs["vip-enterprise-tenants"].slot == "s_vip0401a"
        assert segs["vip-enterprise-tenants"].subject_attributes == ("tenantId",)
    finally:
        srv.shutdown()
        srv.server_close()

