"""Git diff scanner for PR mode."""

from __future__ import annotations

import os
import re
import subprocess

from .models import (
    ClientKeyLeakViolation,
    CodeReference,
    ReservedContextViolation,
    UnscannableCall,
)
from .scanner import (
    ALL_EXTS,
    CODE_EXTS,
    CPP_EXTS,
    _matches_exclude,
    is_test_file,
    keys_in,
    scan_cpp_client_key_leaks,
    scan_cpp_source,
    scan_go_source,
    scan_reserved_context_keys,
    scan_ts_source,
    scan_yaml_source,
    _scan_python_regex,
)

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def added_references(
    base: str,
    cwd: str | None = None,
    include_yaml: bool = True,
    exclude_patterns: list[str] | None = None,
    extra_call_patterns: list[str] | None = None,
) -> tuple[dict[str, list[CodeReference]], list[UnscannableCall], int]:
    """Return added CodeReferences, unscannable calls, and touched file count for base...HEAD."""
    proc = subprocess.run(
        ["git", "diff", "--unified=0", f"{base}...HEAD"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        msg = proc.stderr.strip().splitlines()[0] if proc.stderr.strip() else "git diff failed"
        raise RuntimeError(msg)

    exts = ALL_EXTS if include_yaml else CODE_EXTS
    excludes = exclude_patterns or []
    compiled_extras = [re.compile(p) for p in (extra_call_patterns or [])]
    refs: dict[str, list[CodeReference]] = {}
    unscannable: list[UnscannableCall] = []
    touched_files: set[str] = set()

    current_path = ""
    current_line = 0

    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_path = line[6:]
            continue
        if line.startswith("@@ "):
            hm = HUNK_RE.match(line)
            if hm:
                current_line = int(hm.group(1))
            continue
        if line.startswith("+") and not line.startswith("+++"):
            line_no = max(current_line, 1)
            current_line += 1
            if not current_path or not current_path.endswith(exts):
                continue
            if is_test_file(current_path) or _matches_exclude(current_path, excludes):
                continue
            touched_files.add(current_path)
            content = line[1:]
            lower = current_path.lower()
            if lower.endswith(".go"):
                lang = "go"
                found, unsc = scan_go_source(content, current_path)
            elif lower.endswith(".py"):
                lang = "python"
                found, unsc = _scan_python_regex(content, current_path)
            elif lower.endswith((".ts", ".tsx", ".js", ".jsx")):
                lang = "typescript"
                found, unsc = scan_ts_source(content, current_path)
            elif lower.endswith(CPP_EXTS):
                lang = "cpp"
                found, unsc = scan_cpp_source(content, current_path)
            elif lower.endswith((".yaml", ".yml")):
                lang = "yaml"
                found, unsc = scan_yaml_source(content, current_path)
            else:
                lang = "other"
                found, unsc = [], []

            if compiled_extras:
                for pattern in compiled_extras:
                    for m in pattern.finditer(content):
                        if m.groups():
                            found.append(
                                CodeReference(
                                    key=m.group(1),
                                    path=current_path,
                                    line=line_no,
                                    language=lang,
                                    call_expression="extra_pattern",
                                )
                            )

            for ref in found:
                fixed = CodeReference(
                    key=ref.key,
                    path=current_path,
                    line=line_no,
                    language=ref.language,
                    call_expression=ref.call_expression,
                    default_value=ref.default_value,
                    has_default=ref.has_default,
                    is_allow_list=ref.is_allow_list,
                )
                refs.setdefault(fixed.key, []).append(fixed)
            for u in unsc:
                unscannable.append(
                    UnscannableCall(
                        path=current_path,
                        line=line_no,
                        language=u.language,
                        expression=u.expression,
                    )
                )

    return refs, unscannable, len(touched_files)


def added_keys(base: str, cwd: str | None = None) -> dict[str, list[str]]:
    """Sample-compatible helper returning {flag_key: [path, ...]} for added lines in base...HEAD."""
    proc = subprocess.run(
        ["git", "diff", "--unified=0", f"{base}...HEAD"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        msg = proc.stderr.strip().splitlines()[0] if proc.stderr.strip() else "git diff failed"
        raise RuntimeError(msg)

    keys: dict[str, list[str]] = {}
    path = ""
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            path = line[6:]
        elif line.startswith("+") and not line.startswith("+++") and path.endswith(CODE_EXTS):
            base_name = os.path.basename(path)
            if base_name.endswith(("_test.go", ".test.ts", ".test.tsx")) or base_name.startswith("test_") or is_test_file(path):
                continue
            for key in keys_in(line[1:]):
                keys.setdefault(key, []).append(path)
    return keys


def added_reserved_context_violations(
    base: str,
    cwd: str | None = None,
    exclude_patterns: list[str] | None = None,
) -> list[ReservedContextViolation]:
    """Return ADR-0030 reserved context key violations introduced in added lines of base...HEAD."""
    proc = subprocess.run(
        ["git", "diff", "--unified=0", f"{base}...HEAD"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        msg = proc.stderr.strip().splitlines()[0] if proc.stderr.strip() else "git diff failed"
        raise RuntimeError(msg)

    excludes = exclude_patterns or []
    added_by_file: dict[str, tuple[str, dict[int, str]]] = {}
    current_path = ""
    current_line = 0

    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_path = line[6:]
            continue
        if line.startswith("@@ "):
            hm = HUNK_RE.match(line)
            if hm:
                current_line = int(hm.group(1))
            continue
        if line.startswith("+") and not line.startswith("+++"):
            line_no = max(current_line, 1)
            current_line += 1
            if not current_path or not current_path.endswith(CODE_EXTS):
                continue
            if is_test_file(current_path) or _matches_exclude(current_path, excludes):
                continue
            lower = current_path.lower()
            if lower.endswith(".go"):
                lang = "go"
            elif lower.endswith(".py"):
                lang = "python"
            elif lower.endswith(CPP_EXTS):
                lang = "cpp"
            else:
                lang = "typescript"
            entry = added_by_file.setdefault(current_path, (lang, {}))
            entry[1][line_no] = line[1:]

    violations: list[ReservedContextViolation] = []
    base_dir = cwd or os.getcwd()
    for rel_path, (lang, added_lines) in added_by_file.items():
        full_text: str | None = None
        # Prefer committed HEAD blob so subdirectory cwd or uncommitted edits never shift lines.
        show_proc = subprocess.run(
            ["git", "show", f"HEAD:{rel_path}"],
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            check=False,
        )
        if show_proc.returncode == 0:
            full_text = show_proc.stdout
        else:
            abs_path = os.path.join(base_dir, rel_path)
            if os.path.isfile(abs_path):
                try:
                    with open(abs_path, "r", encoding="utf-8", errors="ignore") as fh:
                        full_text = fh.read()
                except OSError:
                    full_text = None
        if full_text is not None:
            for v in scan_reserved_context_keys(full_text, rel_path, lang):
                if v.line in added_lines or (
                    v.block_start_line is not None and v.block_start_line in added_lines
                ):
                    violations.append(v)
        else:
            for line_no, text_line in sorted(added_lines.items()):
                for v in scan_reserved_context_keys(text_line, rel_path, lang):
                    violations.append(
                        ReservedContextViolation(
                            path=rel_path,
                            line=line_no,
                            language=lang,
                            key=v.key,
                            expression=v.expression,
                        )
                    )

    return violations


def added_client_key_leaks(
    base: str,
    cwd: str | None = None,
    exclude_patterns: list[str] | None = None,
) -> list[ClientKeyLeakViolation]:
    """Return ADR-0031 non-client Toggle key leaks introduced in C++ files of base...HEAD."""
    proc = subprocess.run(
        ["git", "diff", "--unified=0", f"{base}...HEAD"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        msg = proc.stderr.strip().splitlines()[0] if proc.stderr.strip() else "git diff failed"
        raise RuntimeError(msg)

    excludes = exclude_patterns or []
    violations: list[ClientKeyLeakViolation] = []
    current_path = ""
    current_line = 0

    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_path = line[6:]
            continue
        if line.startswith("@@ "):
            hm = HUNK_RE.match(line)
            if hm:
                current_line = int(hm.group(1))
            continue
        if line.startswith("+") and not line.startswith("+++"):
            line_no = max(current_line, 1)
            current_line += 1
            if not current_path or not current_path.lower().endswith(CPP_EXTS):
                continue
            if is_test_file(current_path) or _matches_exclude(current_path, excludes):
                continue
            for v in scan_cpp_client_key_leaks(line[1:], current_path):
                violations.append(
                    ClientKeyLeakViolation(
                        path=current_path,
                        line=line_no,
                        language=v.language,
                        key_prefix=v.key_prefix,
                        expression=v.expression,
                    )
                )

    return violations
