"""Tests for multi-language AST/regex flag reference scanner (Go, Python, TS/React, YAML/Helm)."""

from pathlib import Path

from flag_guard.scanner import (
    is_test_file,
    scan_go_source,
    scan_python_source,
    scan_repository,
    scan_ts_source,
    scan_yaml_source,
)


def test_go_scanner_handles_nested_ctx_defaults_and_allow_list():
    src = """
package handler

var browserFlags = []string{"HOS-100", "HOS-101"}

func Serve(r *http.Request) {
    // c.BooleanValue(ctx, "HOS-999", false, ec)
    enabled, _ := c.BooleanValue(r.Context(), "HOS-200", false, ec)
    label, _ := c.StringValueDetails(context.Background(), "HOS-201", "legacy", ec)
    dynamicVal, _ := c.BooleanValue(r.Context(), dynamicFlagName, true, ec)
    _ = enabled; _ = label; _ = dynamicVal
}
"""
    refs, unscannable = scan_go_source(src, "handler.go")
    by_key = {r.key: r for r in refs}
    assert "HOS-999" not in by_key
    assert by_key["HOS-200"].has_default and by_key["HOS-200"].default_value is False
    assert by_key["HOS-201"].has_default and by_key["HOS-201"].default_value == "legacy"
    assert by_key["HOS-100"].is_allow_list
    assert by_key["HOS-101"].is_allow_list
    assert len(unscannable) == 1
    assert unscannable[0].language == "go"


def test_python_ast_scanner_extracts_calls_defaults_allow_list_and_dynamic():
    src = """
BROWSER_FLAGS = ["ADDI-10", "ADDI-11"]

def handle(client, key_var):
    a = client.get_boolean_value("ADDI-12", False)
    b = client.get_integer_details(flag_key="ADDI-13", default_value=42)
    c = client.get_string_value(key_var, "fallback")
    return a, b, c
"""
    refs, unscannable = scan_python_source(src, "service.py")
    by_key = {r.key: r for r in refs}
    assert by_key["ADDI-10"].is_allow_list
    assert by_key["ADDI-11"].is_allow_list
    assert by_key["ADDI-12"].default_value is False
    assert by_key["ADDI-13"].default_value == 42
    assert len(unscannable) == 1
    assert unscannable[0].language == "python"


def test_ts_react_scanner_handles_hooks_client_and_allow_list():
    src = """
export const browserFlags = {
  "HOS-301": false,
  "HOS-302": true,
};
export const allowList: string[] = ["HOS-306"];

export function Panel({ dyn }: { dyn: string }) {
  const f1 = useFlag("HOS-303", false);
  const f2 = useSuspenseFlag("HOS-304", "v1");
  const f3 = client.getBooleanValue("HOS-305", true);
  const f4 = useBooleanFlagValue(dyn, false);
  return { f1, f2, f3, f4 };
}
"""
    refs, unscannable = scan_ts_source(src, "Panel.tsx")
    by_key = {r.key: r for r in refs}
    assert by_key["HOS-301"].is_allow_list and by_key["HOS-301"].default_value is False
    assert by_key["HOS-302"].is_allow_list and by_key["HOS-302"].default_value is True
    assert by_key["HOS-303"].default_value is False
    assert by_key["HOS-304"].default_value == "v1"
    assert by_key["HOS-305"].default_value is True
    assert by_key["HOS-306"].is_allow_list
    assert len(unscannable) == 1


def test_yaml_and_helm_scanner():
    values_yaml = """
toggle:
  flags:
    HOS-401: false
    HOS-402: "safe"
featureFlags:
  - key: ADDI-403
    default: false
browserFlags:
  - HOS-404
"""
    refs, _ = scan_yaml_source(values_yaml, "charts/app/values.yaml")
    by_key = {r.key: r for r in refs}
    assert by_key["HOS-401"].default_value is False
    assert by_key["HOS-402"].default_value == "safe"
    assert by_key["ADDI-403"].default_value is False
    assert by_key["HOS-404"].is_allow_list

    helm_tpl = """
data:
  enabled: {{ .Values.featureFlags.HOS-405 | default false }}
"""
    tpl_refs, _ = scan_yaml_source(helm_tpl, "charts/app/templates/cm.yaml")
    assert any(r.key == "HOS-405" for r in tpl_refs)


def test_skips_test_files_and_collects_go_mod(tmp_path: Path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.ts").write_text('useFlag("HOS-501", false)\n', encoding="utf-8")
    (tmp_path / "src" / "app.spec.ts").write_text('useFlag("HOS-999", false)\n', encoding="utf-8")
    (tmp_path / "src" / "app_test.py").write_text('c.get_boolean_value("HOS-998", False)\n', encoding="utf-8")
    (tmp_path / "src" / "__tests__").mkdir()
    (tmp_path / "src" / "__tests__" / "helper.ts").write_text('useFlag("HOS-997", false)\n', encoding="utf-8")
    (tmp_path / "go.mod").write_text("module example.com/app\ngo 1.26\n", encoding="utf-8")

    summary = scan_repository(tmp_path)
    assert set(summary.references.keys()) == {"HOS-501"}
    assert summary.scanned_files == 1
    assert len(summary.go_mod_files) == 1
    assert is_test_file("pkg/foo_test.go")
    assert is_test_file("web/foo.spec.tsx")
    assert is_test_file("web/__tests__/mock.js")
    assert is_test_file("py/foo_test.py")
