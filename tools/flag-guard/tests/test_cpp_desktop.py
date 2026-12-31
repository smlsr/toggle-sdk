# SPDX-License-Identifier: MIT
"""Tests for C++ desktop SDK flag scanning and ADR-0031 client-key leak guardrail."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

from flag_guard.checks import check_client_key_leaks
from flag_guard.cli import main
from flag_guard.scanner import (
    scan_cpp_client_key_leaks,
    scan_cpp_source,
    scan_repository,
)


def test_scan_cpp_source_extracts_toggle_and_openfeature_calls_and_defaults() -> None:
    cpp_code = """
    // SPDX-License-Identifier: MIT
    #include <toggle/client.hpp>

    class Demo {
      bool BooleanValue(const std::string& key, bool fallback);
    };

    void run(toggle::ToggleDesktopClient& flags) {
      bool dark = flags.BooleanValue("HOS-101", false);
      auto theme = flags.StringValue("HOS-102", "slate");
      auto retries = flags.IntValue("HOS-103", 3);
      auto details = flags.DoubleDetails("HOS-104", 0.75);
      auto dyn = flags.BooleanValue(dynamic_key, true);
      // flags.BooleanValue("HOS-999", false);
    }
    """
    refs, unsc = scan_cpp_source(cpp_code, "app/main.cpp")
    by_key = {r.key: r for r in refs}
    assert set(by_key.keys()) == {"HOS-101", "HOS-102", "HOS-103", "HOS-104"}
    assert by_key["HOS-101"].default_value is False
    assert by_key["HOS-102"].default_value == "slate"
    assert by_key["HOS-103"].default_value == 3
    assert by_key["HOS-104"].default_value == 0.75
    assert all(r.language == "cpp" for r in refs)
    assert len(unsc) == 1
    assert "dynamic_key" in unsc[0].expression


def test_scan_cpp_client_key_leaks_allows_tgl_client_and_blocks_privileged_keys() -> None:
    cpp_code = """
    const char* ok_key = "tgl_client_prod_publishable12345678";
    const char* leaked_sdk = "tgl_sdk_prod_secretkey999999";
    const char* leaked_svc = "tgl_svc_prod_servicekey88888";
    const char* leaked_adm = "tgl_adm_prod_adminkey7777777";
    // tgl_sdk_commented_out_ignored_12345
    const char* explicitly_ignored = "tgl_sdk_doc_example_12345"; // flag-guard:ignore-client-key-leak
    """
    leaks = scan_cpp_client_key_leaks(cpp_code, "src/config.hpp")
    prefixes = [v.key_prefix for v in leaks]
    assert prefixes == ["tgl_sdk_", "tgl_svc_", "tgl_adm_"]
    assert all("<REDACTED>" in v.expression for v in leaks)
    assert all("secretkey999999" not in v.expression for v in leaks)

    findings = check_client_key_leaks(leaks)
    assert len(findings) == 3
    assert all(f.rule_id == "desktop-client-key-leak" and f.severity == "error" for f in findings)


def test_flag_guard_cli_audit_and_pr_block_cpp_privileged_key_leak(tmp_path: Path) -> None:
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "flags": [
                    {
                        "key": "ops-desktop-ribbon",
                        "kind": "ops",
                        "permanent": True,
                        "lifecycleState": "created",
                        "valueType": "boolean",
                        "safeVariationValue": False,
                        "reviewDueDate": "2027-06-01",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    good_cpp = src_dir / "desktop.cpp"
    good_cpp.write_text(
        'const char* k = "tgl_client_prod_publishable_123456";\n'
        'bool ok = client.BooleanValue("ops-desktop-ribbon", false);\n',
        encoding="utf-8",
    )

    rc_clean = main(
        [
            "audit",
            "--root",
            str(tmp_path),
            "--source",
            "manifest",
            "--manifest",
            str(tmp_path / "manifest.json"),
            "--today",
            "2026-12-31",
            "--no-gomod-check",
        ]
    )
    assert rc_clean == 0

    summary = scan_repository(tmp_path, include_yaml=False)
    assert summary.scanned_files_by_language.get("cpp") == 1
    assert "ops-desktop-ribbon" in summary.references
    assert summary.client_key_leak_violations == []

    # Introduce a leaked server SDK key in C++ and verify audit fails with exit code 1.
    bad_cpp = src_dir / "bad.hpp"
    bad_cpp.write_text(
        'static constexpr const char* KEY = "tgl_sdk_prod_never_embed_me_12345";\n',
        encoding="utf-8",
    )
    out_json = tmp_path / "report.json"
    rc_bad = main(
        [
            "audit",
            "--root",
            str(tmp_path),
            "--source",
            "manifest",
            "--manifest",
            str(tmp_path / "manifest.json"),
            "--today",
            "2026-12-31",
            "--no-gomod-check",
            "--format",
            "json",
            "--output",
            str(out_json),
        ]
    )
    assert rc_bad == 1
    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert any(f["rule_id"] == "desktop-client-key-leak" for f in report["findings"])

    # Also verify PR diff mode catches a newly added privileged key in C++.
    repo = tmp_path / "git-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "manifest.json").write_text((tmp_path / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8")
    (repo / "app.cpp").write_text('bool ok = client.BooleanValue("ops-desktop-ribbon", false);\n', encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    subprocess.run(["git", "checkout", "-b", "feat"], cwd=repo, check=True, capture_output=True)
    (repo / "app.cpp").write_text(
        'const char* bad = "tgl_svc_prod_leaked_in_pr_99999";\n'
        'bool ok = client.BooleanValue("ops-desktop-ribbon", false);\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "leak key"], cwd=repo, check=True, capture_output=True)

    rc_pr = main(
        [
            "pr",
            "--base",
            "main",
            "--root",
            str(repo),
            "--source",
            "manifest",
            "--manifest",
            str(repo / "manifest.json"),
            "--today",
            "2026-12-31",
            "--no-gomod-check",
        ]
    )
    assert rc_pr == 1
