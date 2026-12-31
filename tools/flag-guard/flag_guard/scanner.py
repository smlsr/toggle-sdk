"""Multi-language AST and regex feature-flag reference scanner (Go, Python, TS/React, YAML/Helm)."""

from __future__ import annotations

import ast
import fnmatch
import os
from pathlib import Path
import re
from typing import Any
import yaml

from .models import (
    ClientKeyLeakViolation,
    CodeReference,
    ReservedContextViolation,
    ScanSummary,
    UnscannableCall,
)

CPP_EXTS = (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".h")
CODE_EXTS = (".go", ".py", ".ts", ".tsx", ".js", ".jsx") + CPP_EXTS
YAML_EXTS = (".yaml", ".yml")
ALL_EXTS = CODE_EXTS + YAML_EXTS

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "upstream",
    "__pycache__",
    ".venv",
    ".pytest_cache",
    "__tests__",
    "testdata",
}

SKIP_YAML_BASENAMES = {
    "registry.yaml",
    "registry.yml",
    ".toggle.yaml",
    ".toggle.yml",
    "pnpm-lock.yaml",
    "docker-compose.yaml",
    "docker-compose.yml",
    "bitbucket-pipelines.yml",
}

# Compatible with the original sample CALLS while handling nested first args like r.Context()
GO_CALL_HEAD = re.compile(
    r"\b(?:Boolean|String|Int|Float|Object)Value(?:Details)?\s*\("
)
PY_CALL_RE = re.compile(
    r"\bget_(?:boolean|string|integer|float|object)_(?:value|details)\s*\(\s*([^,)\n]+)(?:\s*,\s*([^,)\n]+))?"
)
TS_CALL_RE = re.compile(
    r"\b(?:use(?:Suspense)?Flag|(?:use|get)(?:Boolean|String|Number|Object)(?:Flag)?(?:Value|Details))\s*\(\s*([^,)\n]+)(?:\s*,\s*([^,)\n]+))?"
)
CPP_CALL_HEAD = re.compile(
    r"\b(?:(?:Get)?(?:Boolean|String|Int|Integer|Double|Float|Object)(?:Value|Details|Evaluation)|WatchFlag|SubscribeFlag)\s*\("
)
# ADR-0031 guardrail: C++ desktop binaries must ONLY ever embed tgl_client_* keys.
# Any non-client Toggle key prefix (tgl_sdk_, tgl_svc_, tgl_adm_, tgl_relay_, tgl_scim_, tgl_pat_)
# embedded in C++ source/headers is a critical secret leak.
CPP_FORBIDDEN_KEY_RE = re.compile(
    r"""(?<![A-Za-z0-9_])(tgl_(?:sdk|svc|adm|relay|scim|pat)_)[A-Za-z0-9_-]{6,}"""
)
CPP_KEY_IGNORE_MARKER = "flag-guard:ignore-client-key-leak"

ALLOW_LIST_HEADER_RE = re.compile(
    r"(?:browserFlags|BROWSER_FLAGS|browser_flags|BrowserFlags|allowList|ALLOW_LIST|allow_list)\b[^=\n]*[:=]"
)
QUOTED_STRING_RE = re.compile(r"""(['"])([^'"\n]+)\1""")

# Legacy sample regexes kept for backward-compatible exports
CALLS = [
    re.compile(r'(?:Boolean|String|Int|Float|Object)Value(?:Details)?\(\s*[^,]+,\s*"([^"]+)"'),
    re.compile(r'get_(?:boolean|string|integer|float|object)_(?:value|details)\(\s*["\']([^"\']+)["\']'),
    re.compile(
        r'(?:use(?:Suspense)?Flag|(?:use|get)(?:Boolean|String|Number|Object)(?:Flag)?(?:Value|Details))\(\s*["\']([^"\']+)["\']'
    ),
]
EXTS = CODE_EXTS

PY_FLAG_METHODS = {
    "get_boolean_value",
    "get_boolean_details",
    "get_string_value",
    "get_string_details",
    "get_integer_value",
    "get_integer_details",
    "get_float_value",
    "get_float_details",
    "get_object_value",
    "get_object_details",
}

YAML_FLAG_CONTAINER_KEYS = {
    "featureflags",
    "feature_flags",
    "flagkeys",
    "flag_keys",
    "browserflags",
    "browser_flags",
    "allowlist",
    "allow_list",
}

HELM_FLAG_RE = re.compile(
    r"""(?:featureFlags|feature_flags|toggle\.flags)\s*[:.]\s*["']?([A-Za-z][A-Za-z0-9_-]{1,120})["']?"""
)

# ADR-0030 reserved evaluation context keys that application code must never set.
RESERVED_KEY_MAP_RE = re.compile(
    r"""(?i)(['"`])(toggle(?:\.[A-Za-z0-9_.-]+)?|gofeatureflag\.currentdatetime)\1\s*:"""
)
RESERVED_KEY_SUBSCRIPT_RE = re.compile(
    r"""(?i)\[\s*(['"`])(toggle(?:\.[A-Za-z0-9_.-]+)?|gofeatureflag\.currentdatetime)\1\s*\]\s*="""
)
RESERVED_KEY_ADDCUSTOM_RE = re.compile(
    r"""(?i)\.\s*AddCustom\s*\(\s*(['"`])(toggle(?:\.[A-Za-z0-9_.-]+)?|gofeatureflag\.currentdatetime|gofeatureflag)\1\s*,"""
)
RESERVED_KEY_DOT_ASSIGN_RE = re.compile(
    r"""(?i)\.\s*(toggle\s*\.\s*(?:seg(?:\s*\.\s*[A-Za-z0-9_-]+)?|st|epoch)|gofeatureflag\s*\.\s*currentdatetime)\s*=(?!=)"""
)
RESERVED_KEY_PY_KWARG_RE = re.compile(
    r"""(?i)\b(?:dict|EvaluationContext)\s*\(\s*(?:[^)]*,\s*)?(?:(toggle)\s*=(?!=)|(gofeatureflag)\s*=\s*dict\s*\([^)]*\bcurrentDateTime\s*=(?!=))"""
)
RESERVED_KEY_UNQUOTED_OBJ_RE = re.compile(
    r"""(?i)\b(toggle)\s*:\s*\{\s*['"`]?(?:seg|st|epoch)['"`]?\s*:|\b(gofeatureflag)\s*:\s*\{\s*['"`]?currentDateTime['"`]?\s*:"""
)
RESERVED_KEY_BLOCK_OPEN_RE = re.compile(
    r"""(?i)(?:(?:['"`](toggle)['"`]|\b(toggle)\b)\s*(?::|=(?!=))\s*(?:map\[[^\]]+\](?:interface\s*\{\}|\*?[\w.]+)\s*)?\{|(?:['"`](gofeatureflag)['"`]|\b(gofeatureflag)\b)\s*(?::|=(?!=))\s*(?:map\[[^\]]+\](?:interface\s*\{\}|\*?[\w.]+)\s*)?\{|\b(GoffContextSpecifics)\s*\{)"""
)
RESERVED_KEY_TOGGLE_FIELD_RE = re.compile(r"""(?i)(?:['"`](seg|st|epoch)['"`]|\b(seg|st|epoch)\b)\s*:""")
RESERVED_KEY_GOFF_FIELD_RE = re.compile(r"""(?i)(?:['"`](currentDateTime)['"`]|\b(currentDateTime)\b)\s*:""")
RESERVED_KEY_IGNORE_MARKER = "flag-guard:ignore-reserved-context"


def _find_matching_brace(text: str, open_brace_idx: int) -> int:
    """Return index of matching `}` for `{` at `open_brace_idx`, ignoring string literals."""
    depth = 0
    in_quote: str | None = None
    escaped = False
    n = len(text)
    for idx in range(open_brace_idx, n):
        ch = text[idx]
        if in_quote is not None:
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_quote != "`":
                escaped = True
                continue
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx
    return n - 1


def _top_level_spans_in_block(text: str, block_start: int, block_end: int) -> list[tuple[int, int]]:
    """Return character ranges at brace depth 1 inside `{ ... }` so nested maps don't obscure fields."""
    spans: list[tuple[int, int]] = []
    depth = 1
    seg_start = block_start + 1
    in_quote: str | None = None
    escaped = False
    for idx in range(block_start + 1, block_end):
        ch = text[idx]
        if in_quote is not None:
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_quote != "`":
                escaped = True
                continue
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "{":
            if depth == 1 and idx > seg_start:
                spans.append((seg_start, idx))
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 1:
                seg_start = idx + 1
    if depth == 1 and block_end > seg_start:
        spans.append((seg_start, block_end))
    return spans


def _strip_python_comment(line: str) -> str:
    """Strip `# ...` comments in Python without truncating `#` inside string literals."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and (in_single or in_double):
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def scan_reserved_context_keys(
    text: str,
    path: str,
    language: str,
) -> list[ReservedContextViolation]:
    """Detect application code attempting to set ADR-0030 reserved evaluation context keys.

    Flags caller-supplied `toggle`, `toggle.*`, and `gofeatureflag.currentDateTime`
    assignments in Go, TypeScript/JavaScript, and Python code (both single-line and
    multi-line object/map/struct literals, Go AddCustom calls, and JS/TS dot-assignments).
    """
    if language not in ("go", "python", "typescript", "cpp"):
        return []

    raw_lines = text.splitlines()
    stripped_lines: list[str] = []
    ignored_lines: set[int] = set()
    for line_no, raw_line in enumerate(raw_lines, 1):
        if RESERVED_KEY_IGNORE_MARKER in raw_line:
            ignored_lines.add(line_no)
            stripped_lines.append("")
            continue
        if language == "python":
            stripped_lines.append(_strip_python_comment(raw_line))
        else:
            stripped_lines.append(_strip_comments_go_ts(raw_line))

    violations: list[ReservedContextViolation] = []
    seen_line_key: set[tuple[int, str]] = set()

    def _record(
        line_no: int,
        key: str,
        expr: str,
        *,
        block_start_line: int | None = None,
    ) -> None:
        if line_no in ignored_lines:
            return
        low = key.lower()
        if (line_no, low) in seen_line_key:
            return
        seen_line_key.add((line_no, low))
        violations.append(
            ReservedContextViolation(
                path=path,
                line=line_no,
                language=language,
                key=key,
                expression=expr.strip(),
                block_start_line=block_start_line,
            )
        )

    for line_no, line in enumerate(stripped_lines, 1):
        if not line.strip():
            continue
        for rx in (RESERVED_KEY_MAP_RE, RESERVED_KEY_SUBSCRIPT_RE, RESERVED_KEY_ADDCUSTOM_RE):
            for m in rx.finditer(line):
                _record(line_no, m.group(2), line)
        if language == "typescript":
            for m in RESERVED_KEY_DOT_ASSIGN_RE.finditer(line):
                _record(line_no, re.sub(r"\s+", "", m.group(1)), line)
        if language == "python":
            for m in RESERVED_KEY_PY_KWARG_RE.finditer(line):
                key = "gofeatureflag.currentDateTime" if m.group(2) else (m.group(1) or "toggle")
                _record(line_no, key, line)
        for m in RESERVED_KEY_UNQUOTED_OBJ_RE.finditer(line):
            key = m.group(1) or m.group(2) or "toggle"
            _record(line_no, key, line)

    # Brace-balanced nested object/map/struct literal detection across comment-stripped lines.
    # Handles arbitrary nested braces/maps and records violations on the exact nested field line.
    joined = "\n".join(stripped_lines)
    for m in RESERVED_KEY_BLOCK_OPEN_RE.finditer(joined):
        open_brace = m.end() - 1
        close_brace = _find_matching_brace(joined, open_brace)
        start_line = joined.count("\n", 0, m.start()) + 1
        if start_line in ignored_lines:
            continue
        is_toggle = bool(m.group(1) or m.group(2))
        field_rx = RESERVED_KEY_TOGGLE_FIELD_RE if is_toggle else RESERVED_KEY_GOFF_FIELD_RE
        for span_start, span_end in _top_level_spans_in_block(joined, open_brace, close_brace):
            segment = joined[span_start:span_end]
            for fm in field_rx.finditer(segment):
                abs_pos = span_start + fm.start()
                field_line = joined.count("\n", 0, abs_pos) + 1
                if field_line in ignored_lines:
                    continue
                if is_toggle:
                    sub = (fm.group(1) or fm.group(2) or "").lower()
                    key = f"toggle.{sub}" if sub else "toggle"
                else:
                    key = "gofeatureflag.currentDateTime"
                # Avoid duplicating an identical root-key violation already recorded on the same line.
                if any(
                    ln == field_line
                    and (
                        k == key.lower()
                        or (is_toggle and (k == "toggle" or k.startswith("toggle.")))
                        or (not is_toggle and k.startswith("gofeatureflag"))
                    )
                    for ln, k in seen_line_key
                ):
                    continue
                expr = (
                    stripped_lines[field_line - 1]
                    if field_line - 1 < len(stripped_lines)
                    else fm.group(0)
                )
                _record(field_line, key, expr, block_start_line=start_line)

    violations.sort(key=lambda v: (v.line, v.key.lower()))
    return violations


def is_test_file(path: str) -> bool:
    """Return True if the file path belongs to a unit/spec test."""
    norm = path.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if any(p in {"__tests__", "testdata"} for p in parts[:-1]):
        return True
    name = os.path.basename(norm)
    if name.startswith("test_") and name.endswith((".py", ".cpp", ".cc", ".cxx", ".hpp", ".h")):
        return True
    if name.endswith(
        (
            "_test.go",
            "_test.py",
            "_test.cpp",
            "_test.cc",
            "_test.cxx",
            ".test.ts",
            ".test.tsx",
            ".spec.ts",
            ".spec.tsx",
            ".test.js",
            ".test.jsx",
            ".spec.js",
            ".spec.jsx",
        )
    ):
        return True
    return False


def _matches_exclude(rel_path: str, exclude_patterns: list[str]) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    for pattern in exclude_patterns:
        pat = pattern.strip()
        if not pat:
            continue
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(os.path.basename(norm), pat):
            return True
    return False


def _parse_literal(token: str) -> tuple[bool, Any]:
    raw = token.strip()
    if not raw:
        return False, None
    if raw in ("true", "True"):
        return True, True
    if raw in ("false", "False"):
        return True, False
    if raw in ("null", "nil", "None", "undefined"):
        return True, None
    if (raw.startswith('"') and raw.endswith('"')) or (raw.startswith("'") and raw.endswith("'")):
        if len(raw) >= 2:
            return True, raw[1:-1]
    if raw.startswith("`") and raw.endswith("`") and "${" not in raw:
        return True, raw[1:-1]
    if re.fullmatch(r"-?\d+", raw):
        return True, int(raw)
    if re.fullmatch(r"-?\d+\.\d+", raw):
        return True, float(raw)
    return False, None


def _extract_string_literal(token: str) -> str | None:
    raw = token.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ('"', "'"):
        return raw[1:-1]
    if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`" and "${" not in raw:
        return raw[1:-1]
    return None


def _split_call_args(text: str, open_paren_idx: int) -> list[str] | None:
    """Split balanced argument list starting at open_paren_idx (pointing to '(')."""
    depth = 0
    in_quote: str | None = None
    escaped = False
    args: list[str] = []
    start = open_paren_idx + 1
    i = open_paren_idx
    length = len(text)
    while i < length:
        ch = text[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\" and in_quote != "`":
                escaped = True
            elif ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'", "`"):
                in_quote = ch
            elif ch in "([{":
                if ch == "(" and depth == 0:
                    start = i + 1
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    args.append(text[start:i].strip())
                    return args
            elif ch == "," and depth == 1:
                args.append(text[start:i].strip())
                start = i + 1
        i += 1
    return None


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _strip_comments_go_ts(line: str) -> str:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'", "`"):
                in_quote = ch
            elif ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
                return line[:idx]
    return line


def scan_go_source(text: str, path: str) -> tuple[list[CodeReference], list[UnscannableCall]]:
    refs: list[CodeReference] = []
    unscannable: list[UnscannableCall] = []

    # Strip line comments while preserving line count
    cleaned_lines = [_strip_comments_go_ts(line) for line in text.splitlines()]
    cleaned = "\n".join(cleaned_lines)

    for match in GO_CALL_HEAD.finditer(cleaned):
        paren_idx = match.end() - 1
        args = _split_call_args(cleaned, paren_idx)
        if not args or len(args) < 2:
            continue
        line_no = _line_number_at(cleaned, match.start())
        key_expr = args[1]
        key = _extract_string_literal(key_expr)
        if key is None:
            unscannable.append(
                UnscannableCall(
                    path=path,
                    line=line_no,
                    language="go",
                    expression=match.group(0) + ", ".join(args[:2]) + ")",
                )
            )
            continue
        has_default = False
        default_val: Any = None
        if len(args) >= 3:
            has_default, default_val = _parse_literal(args[2])
        refs.append(
            CodeReference(
                key=key,
                path=path,
                line=line_no,
                language="go",
                call_expression=match.group(0).rstrip("("),
                default_value=default_val,
                has_default=has_default,
            )
        )

    refs.extend(_scan_allow_list_blocks(cleaned, path, "go"))
    return refs, unscannable


def scan_python_source(text: str, path: str) -> tuple[list[CodeReference], list[UnscannableCall]]:
    refs: list[CodeReference] = []
    unscannable: list[UnscannableCall] = []

    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError:
        return _scan_python_regex(text, path)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                func_name = node.func.id

            if func_name not in PY_FLAG_METHODS:
                continue

            key_node: ast.expr | None = None
            default_node: ast.expr | None = None
            if node.args:
                key_node = node.args[0]
            if len(node.args) >= 2:
                default_node = node.args[1]
            for kw in node.keywords:
                if kw.arg in ("flag_key", "key"):
                    key_node = kw.value
                elif kw.arg == "default_value":
                    default_node = kw.value

            if key_node is None:
                continue

            line_no = getattr(node, "lineno", 1)
            if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
                has_default = False
                default_val: Any = None
                if isinstance(default_node, ast.Constant):
                    has_default = True
                    default_val = default_node.value
                refs.append(
                    CodeReference(
                        key=key_node.value,
                        path=path,
                        line=line_no,
                        language="python",
                        call_expression=func_name,
                        default_value=default_val,
                        has_default=has_default,
                    )
                )
            else:
                unscannable.append(
                    UnscannableCall(
                        path=path,
                        line=line_no,
                        language="python",
                        expression=ast.unparse(node) if hasattr(ast, "unparse") else func_name,
                    )
                )
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            if value is None:
                continue
            target_names = [t.id for t in targets if isinstance(t, ast.Name)]
            if any(
                name.lower() in {"browser_flags", "browserflags", "allow_list", "allowlist"}
                for name in target_names
            ):
                refs.extend(_extract_python_allow_list(value, path))

    return refs, unscannable


def _extract_python_allow_list(value: ast.expr, path: str) -> list[CodeReference]:
    out: list[CodeReference] = []
    if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        for elt in value.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                out.append(
                    CodeReference(
                        key=elt.value,
                        path=path,
                        line=getattr(elt, "lineno", 1),
                        language="python",
                        call_expression="allow_list",
                        is_allow_list=True,
                    )
                )
    elif isinstance(value, ast.Dict):
        for k_node, v_node in zip(value.keys, value.values):
            if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                has_default = isinstance(v_node, ast.Constant)
                default_val = v_node.value if isinstance(v_node, ast.Constant) else None
                out.append(
                    CodeReference(
                        key=k_node.value,
                        path=path,
                        line=getattr(k_node, "lineno", 1),
                        language="python",
                        call_expression="allow_list",
                        default_value=default_val,
                        has_default=has_default,
                        is_allow_list=True,
                    )
                )
    return out


def _scan_python_regex(text: str, path: str) -> tuple[list[CodeReference], list[UnscannableCall]]:
    refs: list[CodeReference] = []
    unscannable: list[UnscannableCall] = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("#", 1)[0]
        for match in PY_CALL_RE.finditer(line):
            key = _extract_string_literal(match.group(1))
            if key is None:
                unscannable.append(
                    UnscannableCall(path=path, line=line_no, language="python", expression=match.group(0))
                )
                continue
            has_default, default_val = _parse_literal(match.group(2) or "")
            refs.append(
                CodeReference(
                    key=key,
                    path=path,
                    line=line_no,
                    language="python",
                    call_expression=match.group(0).split("(", 1)[0].strip(),
                    default_value=default_val,
                    has_default=has_default,
                )
            )
    return refs, unscannable


def scan_ts_source(text: str, path: str) -> tuple[list[CodeReference], list[UnscannableCall]]:
    refs: list[CodeReference] = []
    unscannable: list[UnscannableCall] = []
    cleaned_lines = [_strip_comments_go_ts(line) for line in text.splitlines()]
    cleaned = "\n".join(cleaned_lines)

    for match in TS_CALL_RE.finditer(cleaned):
        line_no = _line_number_at(cleaned, match.start())
        key_expr = match.group(1).strip()
        key = _extract_string_literal(key_expr)
        if key is None:
            unscannable.append(
                UnscannableCall(path=path, line=line_no, language="typescript", expression=match.group(0))
            )
            continue
        has_default = False
        default_val: Any = None
        if match.group(2) is not None:
            has_default, default_val = _parse_literal(match.group(2))
        refs.append(
            CodeReference(
                key=key,
                path=path,
                line=line_no,
                language="typescript",
                call_expression=match.group(0).split("(", 1)[0].strip(),
                default_value=default_val,
                has_default=has_default,
            )
        )

    refs.extend(_scan_allow_list_blocks(cleaned, path, "typescript"))
    return refs, unscannable


def scan_cpp_source(text: str, path: str) -> tuple[list[CodeReference], list[UnscannableCall]]:
    """Scan C++ (.cpp/.cc/.cxx/.hpp/.h) source for Toggle Desktop SDK & OpenFeature C++ flag calls."""
    refs: list[CodeReference] = []
    unscannable: list[UnscannableCall] = []

    cleaned_lines = [_strip_comments_go_ts(line) for line in text.splitlines()]
    cleaned = "\n".join(cleaned_lines)

    for match in CPP_CALL_HEAD.finditer(cleaned):
        paren_idx = match.end() - 1
        args = _split_call_args(cleaned, paren_idx)
        if not args or len(args) < 1:
            continue
        # Skip C++ member function definitions/declarations (e.g., `bool BooleanValue(const std::string& key, ...)`).
        first_arg = args[0].strip()
        if not first_arg:
            continue
        if re.search(r"\b(?:const\s+)?(?:std::)?(?:string|string_view|char\s*\*|auto)\b", first_arg):
            continue
        # Skip method declarations inside classes/headers that follow a return type or `::`.
        before = cleaned[max(0, match.start() - 40) : match.start()]
        if re.search(r"(?:virtual|override|bool|int64_t|double|std::string|EvaluationDetails|nlohmann::json)\s+(?:\w+::)?$", before):
            continue

        line_no = _line_number_at(cleaned, match.start())
        key = _extract_string_literal(first_arg)
        if key is None:
            unscannable.append(
                UnscannableCall(
                    path=path,
                    line=line_no,
                    language="cpp",
                    expression=match.group(0) + first_arg + ")",
                )
            )
            continue
        has_default = False
        default_val: Any = None
        if len(args) >= 2:
            has_default, default_val = _parse_literal(args[1])
        refs.append(
            CodeReference(
                key=key,
                path=path,
                line=line_no,
                language="cpp",
                call_expression=match.group(0).rstrip("("),
                default_value=default_val,
                has_default=has_default,
            )
        )

    return refs, unscannable


def scan_cpp_client_key_leaks(text: str, path: str) -> list[ClientKeyLeakViolation]:
    """Detect non-client Toggle API keys embedded in C++ desktop source/header files (ADR-0031)."""
    violations: list[ClientKeyLeakViolation] = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        if CPP_KEY_IGNORE_MARKER in raw_line:
            continue
        stripped = _strip_comments_go_ts(raw_line)
        if not stripped.strip():
            continue
        for match in CPP_FORBIDDEN_KEY_RE.finditer(stripped):
            prefix = match.group(1)
            redacted = stripped.replace(match.group(0), f"{prefix}<REDACTED>")
            violations.append(
                ClientKeyLeakViolation(
                    path=path,
                    line=line_no,
                    language="cpp",
                    key_prefix=prefix,
                    expression=redacted.strip(),
                )
            )
    return violations


def _scan_allow_list_blocks(cleaned: str, path: str, language: str) -> list[CodeReference]:
    refs: list[CodeReference] = []
    for match in ALLOW_LIST_HEADER_RE.finditer(cleaned):
        rest = cleaned[match.end() :]
        # Skip TypeScript type annotations like `: string[] = [...]` and Go type prefixes like `[]string{...}`
        search_offset = 0
        if language == "go":
            brace_match = re.search(r"\{", rest)
        else:
            eq_idx = rest.find("=")
            if 0 <= eq_idx < 60:
                search_offset = eq_idx + 1
            brace_match = re.search(r"[\[{]", rest[search_offset:])
        if not brace_match or (search_offset + brace_match.start()) > 80:
            continue
        open_ch = brace_match.group(0)
        close_ch = "]" if open_ch == "[" else "}"
        block_start = match.end() + search_offset + brace_match.start()
        depth = 0
        block_end = -1
        for idx in range(block_start, min(len(cleaned), block_start + 8000)):
            ch = cleaned[idx]
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    block_end = idx
                    break
        if block_end == -1:
            continue
        block = cleaned[block_start : block_end + 1]
        for qm in QUOTED_STRING_RE.finditer(block):
            key = qm.group(2).strip()
            if not key or " " in key:
                continue
            abs_offset = block_start + qm.start()
            line_no = _line_number_at(cleaned, abs_offset)
            # Check optional boolean default after ':' in map syntax
            after = block[qm.end() : qm.end() + 20]
            has_default = False
            default_val: Any = None
            val_m = re.match(r"\s*:\s*(true|false|True|False|\d+)", after)
            if val_m:
                has_default, default_val = _parse_literal(val_m.group(1))
            refs.append(
                CodeReference(
                    key=key,
                    path=path,
                    line=line_no,
                    language=language,
                    call_expression="allow_list",
                    default_value=default_val,
                    has_default=has_default,
                    is_allow_list=True,
                )
            )
    return refs


def scan_yaml_source(text: str, path: str) -> tuple[list[CodeReference], list[UnscannableCall]]:
    """Scan YAML / Helm values & templates for declared feature flag keys."""
    refs: list[CodeReference] = []
    unscannable: list[UnscannableCall] = []

    base_name = os.path.basename(path).lower()
    if base_name in SKIP_YAML_BASENAMES:
        return refs, unscannable

    # Skip GitHub workflow files unless explicitly referencing featureFlags
    norm = path.replace("\\", "/")
    if "/.github/workflows/" in norm or norm.startswith(".github/workflows/"):
        return refs, unscannable

    lines = text.splitlines()
    # Helm template detection: fall back to regex if Go template braces appear
    if "{{" in text and "}}" in text:
        for line_no, line in enumerate(lines, 1):
            for match in HELM_FLAG_RE.finditer(line):
                refs.append(
                    CodeReference(
                        key=match.group(1),
                        path=path,
                        line=line_no,
                        language="yaml",
                        call_expression="helm_template",
                    )
                )
        return refs, unscannable

    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return refs, unscannable

    def find_line(token: str) -> int:
        for idx, line in enumerate(lines, 1):
            if token in line:
                return idx
        return 1

    def walk_yaml(obj: Any, parent_key: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                k_str = str(k)
                k_norm = k_str.lower()
                is_browser = k_norm in {"browserflags", "browser_flags", "allowlist", "allow_list"}
                is_toggle_flags = parent_key.lower() == "toggle" and k_norm == "flags"
                if k_norm in YAML_FLAG_CONTAINER_KEYS or is_toggle_flags:
                    if isinstance(v, list):
                        for item in v:
                            if isinstance(item, str) and item.strip():
                                refs.append(
                                    CodeReference(
                                        key=item.strip(),
                                        path=path,
                                        line=find_line(item.strip()),
                                        language="yaml",
                                        call_expression=f"yaml:{k_str}",
                                        is_allow_list=is_browser,
                                    )
                                )
                            elif isinstance(item, dict) and isinstance(item.get("key"), str):
                                key_val = item["key"].strip()
                                has_def = "default" in item
                                refs.append(
                                    CodeReference(
                                        key=key_val,
                                        path=path,
                                        line=find_line(key_val),
                                        language="yaml",
                                        call_expression=f"yaml:{k_str}",
                                        default_value=item.get("default"),
                                        has_default=has_def,
                                        is_allow_list=is_browser,
                                    )
                                )
                    elif isinstance(v, dict):
                        for fk, fv in v.items():
                            if not isinstance(fk, str) or not fk.strip():
                                continue
                            has_def = isinstance(fv, (bool, int, float, str))
                            refs.append(
                                CodeReference(
                                    key=fk.strip(),
                                    path=path,
                                    line=find_line(fk.strip()),
                                    language="yaml",
                                    call_expression=f"yaml:{k_str}",
                                    default_value=fv if has_def else None,
                                    has_default=has_def,
                                    is_allow_list=is_browser,
                                )
                            )
                else:
                    walk_yaml(v, parent_key=k_str)
        elif isinstance(obj, list):
            for item in obj:
                walk_yaml(item, parent_key=parent_key)

    for doc in docs:
        walk_yaml(doc)

    return refs, unscannable


def scan_file(
    path: str,
    extra_patterns: list[re.Pattern[str]] | None = None,
) -> tuple[str, list[CodeReference], list[UnscannableCall]]:
    """Scan a single file and return (language, references, unscannable_calls)."""
    lower = path.lower()
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        text = fh.read()

    if lower.endswith(".go"):
        lang = "go"
        refs, unscannable = scan_go_source(text, path)
    elif lower.endswith(".py"):
        lang = "python"
        refs, unscannable = scan_python_source(text, path)
    elif lower.endswith((".ts", ".tsx", ".js", ".jsx")):
        lang = "typescript"
        refs, unscannable = scan_ts_source(text, path)
    elif lower.endswith(CPP_EXTS):
        lang = "cpp"
        refs, unscannable = scan_cpp_source(text, path)
    elif lower.endswith(YAML_EXTS):
        lang = "yaml"
        refs, unscannable = scan_yaml_source(text, path)
    else:
        return "other", [], []

    if extra_patterns:
        for line_no, line in enumerate(text.splitlines(), 1):
            for pattern in extra_patterns:
                for match in pattern.finditer(line):
                    if match.groups():
                        refs.append(
                            CodeReference(
                                key=match.group(1),
                                path=path,
                                line=line_no,
                                language=lang,
                                call_expression="extra_pattern",
                            )
                        )

    return lang, refs, unscannable


def keys_in(text: str) -> set[str]:
    """Return flag keys referenced in a snippet of Go, Python, or TS/React code."""
    keys: set[str] = set()
    for rx in CALLS:
        for m in rx.finditer(text):
            keys.add(m.group(1))
    go_refs, _ = scan_go_source(text, "<snippet>")
    for r in go_refs:
        keys.add(r.key)
    py_refs, _ = _scan_python_regex(text, "<snippet>")
    for r in py_refs:
        keys.add(r.key)
    ts_refs, _ = scan_ts_source(text, "<snippet>")
    for r in ts_refs:
        keys.add(r.key)
    cpp_refs, _ = scan_cpp_source(text, "<snippet>")
    for r in cpp_refs:
        keys.add(r.key)
    return keys


def scan_repository(
    root: str | Path = ".",
    exclude_patterns: list[str] | None = None,
    extra_call_patterns: list[str] | None = None,
    include_yaml: bool = True,
) -> ScanSummary:
    """Walk the repository tree and collect all code references, unscannable calls, and go.mod files."""
    summary = ScanSummary()
    root_path = Path(root)
    excludes = exclude_patterns or []
    compiled_extras = [re.compile(p) for p in (extra_call_patterns or [])]
    exts = ALL_EXTS if include_yaml else CODE_EXTS

    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            full_path = os.path.join(dirpath, filename)
            rel_path = os.path.relpath(full_path, root_path)
            if _matches_exclude(rel_path, excludes):
                continue

            if filename == "go.mod":
                summary.go_mod_files.append(full_path)
                continue

            if not filename.endswith(exts):
                continue
            if is_test_file(rel_path):
                continue

            lang, refs, unscannable = scan_file(full_path, extra_patterns=compiled_extras)
            summary.scanned_files += 1
            summary.scanned_files_by_language[lang] = summary.scanned_files_by_language.get(lang, 0) + 1
            for ref in refs:
                summary.references.setdefault(ref.key, []).append(ref)
            summary.unscannable_calls.extend(unscannable)
            if lang in ("go", "python", "typescript", "cpp"):
                with open(full_path, "r", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
                summary.reserved_context_violations.extend(
                    scan_reserved_context_keys(text, full_path, lang)
                )
                if lang == "cpp":
                    summary.client_key_leak_violations.extend(
                        scan_cpp_client_key_leaks(text, full_path)
                    )

    return summary


def scan_tree(root: str = ".") -> dict[str, list[str]]:
    """Sample-compatible helper returning {flag_key: ['path:line', ...]}."""
    summary = scan_repository(root=root, include_yaml=False)
    out: dict[str, list[str]] = {}
    for key, refs in summary.references.items():
        out[key] = [f"{r.path}:{r.line}" for r in refs]
    return out
