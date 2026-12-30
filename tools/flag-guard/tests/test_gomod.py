"""Tests for consumer go.mod GOFF rules-fork replace directive hygiene check."""

from pathlib import Path
import shutil
import subprocess

import pytest

from flag_guard.gomod import REQUIRED_REPLACE_DIRECTIVE, check_go_mod_file, check_go_mod_files

REPO_ROOT = Path(__file__).resolve().parents[3]


def _write_file(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _seed_toggle_repo(base: Path, *, local_goff: bool) -> list[str]:
    """Build a minimal 4-module Toggle tree in upstream or local third_party/go-feature-flag mode."""
    paths: list[Path] = []
    module_specs = [
        ("go.mod", "github.com/TTEC-Digital-Humanify/toggle", "./third_party/go-feature-flag/modules/core"),
        (
            "sdks/go/go.mod",
            "github.com/TTEC-Digital-Humanify/toggle/sdks/go",
            "../../third_party/go-feature-flag/modules/core",
        ),
        (
            "integrations/hos/go/go.mod",
            "github.com/TTEC-Digital-Humanify/toggle/integrations/hos/go",
            "../../../third_party/go-feature-flag/modules/core",
        ),
        (
            "integrations/addi/go/go.mod",
            "github.com/TTEC-Digital-Humanify/toggle/integrations/addi/go",
            "../../../third_party/go-feature-flag/modules/core",
        ),
    ]

    for rel_mod, mod_path, local_core_rel in module_specs:
        local_replace_line = (
            f"\nreplace github.com/thomaspoignant/go-feature-flag/modules/core => {local_core_rel}\n"
            if local_goff
            else ""
        )
        paths.append(
            _write_file(
                base / rel_mod,
                f"""module {mod_path}

go 1.26.0

{REQUIRED_REPLACE_DIRECTIVE}
{local_replace_line}
require (
\tgithub.com/thomaspoignant/go-feature-flag/modules/core v0.9.1
)
""",
            )
        )

    if local_goff:
        paths.append(
            _write_file(
                base / "third_party/go-feature-flag/go.mod",
                f"""module github.com/thomaspoignant/go-feature-flag

go 1.26.0

require (
\tgithub.com/nikunjy/rules v1.5.0 // indirect
\tgithub.com/thomaspoignant/go-feature-flag/modules/core v0.8.5
)

{REQUIRED_REPLACE_DIRECTIVE}
replace github.com/thomaspoignant/go-feature-flag/modules/core => ./modules/core
""",
            )
        )
        paths.append(
            _write_file(
                base / "third_party/go-feature-flag/modules/core/go.mod",
                f"""module github.com/thomaspoignant/go-feature-flag/modules/core

go 1.26.0

require (
\tgithub.com/nikunjy/rules v1.5.0
)

{REQUIRED_REPLACE_DIRECTIVE}
""",
            )
        )
        # Upstream GOFF contains non-shipped example/integration-test go.mod files
        # without the rules replace directive; both gomod.py and Makefile must ignore them.
        paths.append(
            _write_file(
                base / "third_party/go-feature-flag/examples/lint_flag_programmatically/go.mod",
                """module github.com/thomaspoignant/go-feature-flag/examples/lint_flag_programmatically

go 1.26.0

require github.com/thomaspoignant/go-feature-flag/modules/core v0.1.4
""",
            )
        )
        paths.append(
            _write_file(
                base / "third_party/go-feature-flag/openfeature/provider_tests/go-integration-tests/go.mod",
                """module github.com/thomaspoignant/go-feature-flag/openfeature/provider_tests/go-integration-tests

go 1.26.0

require github.com/thomaspoignant/go-feature-flag/modules/core v0.8.4
""",
            )
        )

    return [str(p) for p in paths]


def test_go_mod_without_goff_passes(tmp_path: Path):
    gomod = tmp_path / "go.mod"
    gomod.write_text(
        """module example.com/plain

go 1.26

require github.com/go-chi/chi/v5 v5.2.0
""",
        encoding="utf-8",
    )
    assert check_go_mod_file(gomod) == []


def test_go_mod_with_goff_and_single_line_replace_passes(tmp_path: Path):
    gomod = tmp_path / "go.mod"
    gomod.write_text(
        f"""module example.com/consumer

go 1.26

require (
    github.com/thomaspoignant/go-feature-flag v1.60.0
)

{REQUIRED_REPLACE_DIRECTIVE}
""",
        encoding="utf-8",
    )
    assert check_go_mod_file(gomod) == []


def test_go_mod_with_goff_submodule_and_block_replace_passes(tmp_path: Path):
    gomod = tmp_path / "go.mod"
    gomod.write_text(
        """module example.com/consumer

go 1.26

require github.com/thomaspoignant/go-feature-flag/modules/core v0.3.0

replace (
    github.com/nikunjy/rules => github.com/go-feature-flag/rules v0.0.0-20261213172105-a3e13064ce93 // pinned fork
)
""",
        encoding="utf-8",
    )
    assert check_go_mod_file(gomod) == []


def test_go_mod_with_goff_missing_replace_fails(tmp_path: Path):
    gomod = tmp_path / "go.mod"
    gomod.write_text(
        """module example.com/broken

go 1.26

require (
    github.com/thomaspoignant/go-feature-flag v1.60.0
)
""",
        encoding="utf-8",
    )
    findings = check_go_mod_file(gomod)
    assert len(findings) == 1
    assert findings[0].rule_id == "go-mod-rules-replace"
    assert findings[0].severity == "error"
    assert "v0.0.0-20261213172105-a3e13064ce93" in findings[0].message


def test_go_mod_with_wrong_rules_version_fails(tmp_path: Path):
    gomod = tmp_path / "go.mod"
    gomod.write_text(
        """module example.com/wrongver

go 1.26

require github.com/thomaspoignant/go-feature-flag v1.60.0

replace github.com/nikunjy/rules => github.com/go-feature-flag/rules v0.0.0-20250101000000-000000000000
""",
        encoding="utf-8",
    )
    findings = check_go_mod_file(gomod)
    assert len(findings) == 1
    assert findings[0].rule_id == "go-mod-rules-replace"
    assert "wrong rules replace" in findings[0].message


def test_gomod_passes_in_upstream_and_local_goff_modes(tmp_path: Path):
    upstream_root = tmp_path / "upstream"
    upstream_paths = _seed_toggle_repo(upstream_root, local_goff=False)
    assert check_go_mod_files(upstream_paths) == []

    local_root = tmp_path / "local"
    local_paths = _seed_toggle_repo(local_root, local_goff=True)
    assert check_go_mod_files(local_paths) == []


def test_gomod_fails_when_local_goff_core_missing_rules_replace(tmp_path: Path):
    local_paths = _seed_toggle_repo(tmp_path, local_goff=True)
    _write_file(
        tmp_path / "third_party/go-feature-flag/modules/core/go.mod",
        """module github.com/thomaspoignant/go-feature-flag/modules/core

go 1.26.0

require github.com/nikunjy/rules v1.5.0
""",
    )
    findings = check_go_mod_files(local_paths)
    assert len(findings) == 1
    assert findings[0].rule_id == "go-mod-rules-replace"
    assert "modules/core/go.mod" in findings[0].path


def test_gomod_fails_when_local_goff_replace_target_missing(tmp_path: Path):
    local_paths = _seed_toggle_repo(tmp_path, local_goff=True)
    shutil.rmtree(tmp_path / "third_party/go-feature-flag")
    remaining = [p for p in local_paths if Path(p).is_file()]
    findings = check_go_mod_files(remaining)
    assert len(findings) == 4
    assert all(f.rule_id == "go-mod-local-goff-missing" for f in findings)


@pytest.mark.skipif(
    shutil.which("go") is None or shutil.which("make") is None,
    reason="requires go and make binaries",
)
def test_makefile_check_go_replace_passes_in_upstream_and_local_goff_modes(tmp_path: Path):
    makefile = REPO_ROOT / "Makefile"

    upstream_root = tmp_path / "upstream"
    _seed_toggle_repo(upstream_root, local_goff=False)
    res_up = subprocess.run(
        ["make", "-f", str(makefile), "check-go-replace"],
        cwd=upstream_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_up.returncode == 0, res_up.stderr + res_up.stdout
    assert "Checked 4 GOFF-importing go.mod file(s)." in res_up.stdout

    local_root = tmp_path / "local"
    _seed_toggle_repo(local_root, local_goff=True)
    res_loc = subprocess.run(
        ["make", "-f", str(makefile), "check-go-replace"],
        cwd=local_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_loc.returncode == 0, res_loc.stderr + res_loc.stdout
    assert "Checked 6 GOFF-importing go.mod file(s)." in res_loc.stdout
    assert "third_party/go-feature-flag/go.mod" in res_loc.stdout
    assert "third_party/go-feature-flag/modules/core/go.mod" in res_loc.stdout

    # Negative check 1: removing rules replace from local modules/core must fail
    _write_file(
        local_root / "third_party/go-feature-flag/modules/core/go.mod",
        """module github.com/thomaspoignant/go-feature-flag/modules/core

go 1.26.0

require github.com/nikunjy/rules v1.5.0
""",
    )
    res_bad_core = subprocess.run(
        ["make", "-f", str(makefile), "check-go-replace"],
        cwd=local_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_bad_core.returncode != 0
    assert "modules/core/go.mod" in res_bad_core.stderr

    # Negative check 2: dangling local GOFF replace when third_party/go-feature-flag is removed must fail
    shutil.rmtree(local_root / "third_party/go-feature-flag")
    res_dangling = subprocess.run(
        ["make", "-f", str(makefile), "check-go-replace"],
        cwd=local_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_dangling.returncode != 0
    assert "does not exist" in res_dangling.stderr
