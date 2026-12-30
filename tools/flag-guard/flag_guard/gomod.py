"""Consumer go.mod hygiene check for GOFF rules fork replace directive."""

from __future__ import annotations

from pathlib import Path
import re

from .models import Finding

GOFF_MODULE_PREFIX = "github.com/thomaspoignant/go-feature-flag"
RULES_OLD_MODULE = "github.com/nikunjy/rules"
RULES_NEW_MODULE = "github.com/go-feature-flag/rules"
RULES_PINNED_VERSION = "v0.0.0-20261213172105-a3e13064ce93"
REQUIRED_REPLACE_DIRECTIVE = (
    f"replace {RULES_OLD_MODULE} => {RULES_NEW_MODULE} {RULES_PINNED_VERSION}"
)

_NON_RUNTIME_LOCAL_GOFF_SUBDIRS = frozenset({"examples", "openfeature", "website", ".github"})

_MODULE_RE = re.compile(r"^\s*module\s+(\S+)")
_REQUIRE_SINGLE_RE = re.compile(r"^\s*require\s+(\S+)\s+(\S+)")
_REQUIRE_ENTRY_RE = re.compile(r"^\s*(\S+)\s+(\S+)")
_REPLACE_SINGLE_RE = re.compile(
    r"^\s*replace\s+(\S+)(?:\s+(\S+))?\s*=>\s*(\S+)(?:\s+(\S+))?"
)
_REPLACE_ENTRY_RE = re.compile(
    r"^\s*(\S+)(?:\s+(\S+))?\s*=>\s*(\S+)(?:\s+(\S+))?"
)


def _strip_go_comment(line: str) -> str:
    idx = line.find("//")
    return line[:idx] if idx != -1 else line


def _is_goff_path(module_path: str) -> bool:
    return module_path == GOFF_MODULE_PREFIX or module_path.startswith(GOFF_MODULE_PREFIX + "/")


def _is_non_runtime_local_goff_gomod(file_path: Path) -> bool:
    """Return True for upstream example/test go.mod files inside a staged third_party/go-feature-flag."""
    parts = file_path.parts
    for idx in range(len(parts) - 2):
        if parts[idx] == "third_party" and parts[idx + 1] == "go-feature-flag":
            if parts[idx + 2] in _NON_RUNTIME_LOCAL_GOFF_SUBDIRS:
                return True
    return False


def _is_local_replace_target(target_mod: str, target_ver: str) -> bool:
    if target_ver:
        return False
    return target_mod.startswith(("./", "../", "/")) or target_mod in (".", "..")


def check_go_mod_file(path: str | Path) -> list[Finding]:
    """Verify a go.mod importing or vendoring GOFF includes the pinned nikunjy/rules replace."""
    file_path = Path(path)
    if not file_path.is_file():
        return []
    if _is_non_runtime_local_goff_gomod(file_path):
        return []

    content = file_path.read_text(encoding="utf-8", errors="ignore")
    lines = content.splitlines()

    is_goff_module = False
    imports_goff = False
    requires_rules = False
    goff_line = 1
    rules_line = 1
    in_require_block = False
    in_replace_block = False
    matched_replace = False
    mismatched_replace_line: int | None = None
    mismatched_target: str = ""
    local_goff_replaces: list[tuple[int, str, str]] = []

    def record_replace(line_no: int, old_mod: str, old_ver: str, target_mod: str, target_ver: str) -> None:
        nonlocal matched_replace, mismatched_replace_line, mismatched_target
        if old_mod == RULES_OLD_MODULE:
            if not old_ver and target_mod == RULES_NEW_MODULE and target_ver == RULES_PINNED_VERSION:
                matched_replace = True
            else:
                mismatched_replace_line = line_no
                old_desc = f"{old_mod} {old_ver}".strip()
                new_desc = f"{target_mod} {target_ver}".strip()
                mismatched_target = f"{old_desc} => {new_desc}" if old_ver else new_desc
        elif _is_goff_path(old_mod) and _is_local_replace_target(target_mod, target_ver):
            local_goff_replaces.append((line_no, old_mod, target_mod))

    for line_no, raw_line in enumerate(lines, 1):
        line = _strip_go_comment(raw_line).strip()
        if not line:
            continue

        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            rm = _REQUIRE_ENTRY_RE.match(line)
            if rm:
                req_mod = rm.group(1)
                if _is_goff_path(req_mod):
                    imports_goff = True
                    goff_line = line_no
                elif req_mod == RULES_OLD_MODULE:
                    requires_rules = True
                    rules_line = line_no
            continue

        if in_replace_block:
            if line == ")":
                in_replace_block = False
                continue
            rpm = _REPLACE_ENTRY_RE.match(line)
            if rpm:
                record_replace(
                    line_no,
                    rpm.group(1),
                    rpm.group(2) or "",
                    rpm.group(3),
                    rpm.group(4) or "",
                )
            continue

        mm = _MODULE_RE.match(line)
        if mm:
            if _is_goff_path(mm.group(1)):
                is_goff_module = True
            continue

        if re.match(r"^require\s*\($", line):
            in_require_block = True
            continue
        if re.match(r"^replace\s*\($", line):
            in_replace_block = True
            continue

        if line.startswith("require "):
            rm = _REQUIRE_SINGLE_RE.match(line)
            if rm:
                req_mod = rm.group(1)
                if _is_goff_path(req_mod):
                    imports_goff = True
                    goff_line = line_no
                elif req_mod == RULES_OLD_MODULE:
                    requires_rules = True
                    rules_line = line_no
            continue

        if line.startswith("replace "):
            rpm = _REPLACE_SINGLE_RE.match(line)
            if rpm:
                record_replace(
                    line_no,
                    rpm.group(1),
                    rpm.group(2) or "",
                    rpm.group(3),
                    rpm.group(4) or "",
                )

    needs_rules_replace = imports_goff or (is_goff_module and requires_rules)
    findings: list[Finding] = []

    for rep_line, old_mod, target_mod in local_goff_replaces:
        target_dir = (file_path.parent / target_mod).resolve()
        if not (target_dir / "go.mod").is_file():
            findings.append(
                Finding(
                    rule_id="go-mod-local-goff-missing",
                    severity="error",
                    message=(
                        f"{file_path}: local GOFF replace '{old_mod} => {target_mod}' "
                        f"points to missing go.mod at {target_dir / 'go.mod'}"
                    ),
                    path=str(file_path),
                    line=rep_line,
                    remediation=(
                        "Stage third_party/go-feature-flag via "
                        "'./scripts/goff/stage-local-goff.sh --version v1.60.0 --wire-replace' "
                        "or restore upstream pins via './scripts/goff/stage-local-goff.sh --unstage'."
                    ),
                )
            )

    if not needs_rules_replace or matched_replace:
        return findings

    if mismatched_replace_line is not None:
        findings.append(
            Finding(
                rule_id="go-mod-rules-replace",
                severity="error",
                message=(
                    f"{file_path}: imports {GOFF_MODULE_PREFIX} with wrong rules replace "
                    f"({mismatched_target}); required: {REQUIRED_REPLACE_DIRECTIVE}"
                ),
                path=str(file_path),
                line=mismatched_replace_line,
                remediation=f"Update the replace directive in {file_path} to:\n{REQUIRED_REPLACE_DIRECTIVE}",
            )
        )
        return findings

    findings.append(
        Finding(
            rule_id="go-mod-rules-replace",
            severity="error",
            message=(
                f"{file_path}: imports {GOFF_MODULE_PREFIX} without required rules-fork replace "
                f"directive ({REQUIRED_REPLACE_DIRECTIVE})"
            ),
            path=str(file_path),
            line=goff_line if imports_goff else rules_line,
            remediation=f"Add the following directive to {file_path}:\n{REQUIRED_REPLACE_DIRECTIVE}",
        )
    )
    return findings


def check_go_mod_files(go_mod_paths: list[str]) -> list[Finding]:
    """Check all discovered go.mod files in a repository."""
    findings: list[Finding] = []
    for path in sorted(go_mod_paths):
        findings.extend(check_go_mod_file(path))
    return findings
