#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Verifies that Toggle::toggle_qt performs ZERO filesystem writes, creates, or
# QSettings/QStandardPaths/SQLite disk accesses throughout a full lifecycle.
# Uses `%file` syscall class so both x86_64 and ARM64 Linux kernels work cleanly.
set -euo pipefail

PROBE_BIN="${1:?usage: check_zero_disk_strace.sh <path-to-toggle_qt_zero_disk_probe>}"
TRACE_FILE="$(mktemp)"
trap 'rm -f "$TRACE_FILE"' EXIT

strace -f -e trace=%file,ftruncate,fchmod,fsetxattr,fremovexattr -o "$TRACE_FILE" "$PROBE_BIN"

# Fail if any mutating filesystem syscall or write open occurs, or if any
# user config/cache/data/QSettings/SQLite path is accessed.
python3 - "$TRACE_FILE" <<'PY'
import re
import sys

trace_path = sys.argv[1]
open_call_re = re.compile(r"\b(open|openat|openat2)\(")
mutating_call_re = re.compile(
    r"\b(creat|mkdir|mkdirat|rmdir|mknod|mknodat|rename|renameat|renameat2|unlink|unlinkat|"
    r"link|linkat|symlink|symlinkat|truncate|ftruncate|chmod|fchmod|fchmodat|fchmodat2|"
    r"utime|utimes|futimesat|utimensat|setxattr|lsetxattr|fsetxattr|"
    r"removexattr|lremovexattr|fremovexattr)\("
)
write_flags = re.compile(r"\b(O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)\b")
forbidden_paths = re.compile(
    r"(\.config/|\.local/|\.cache/|QSettings|\.sqlite|\.db|toggle.*cache)",
    re.IGNORECASE,
)
# Ignore pseudo-devices and kernel procfs if any read/write appears from libc/Qt runtime.
allowed_dev = re.compile(r'"(/dev/null|/dev/urandom|/dev/random|/proc/[^"]+)"')

violations = []
with open(trace_path, "r", encoding="utf-8", errors="replace") as fh:
    for lineno, line in enumerate(fh, 1):
        if mutating_call_re.search(line):
            violations.append(f"L{lineno}: forbidden mutating syscall: {line.strip()}")
            continue
        if open_call_re.search(line) and write_flags.search(line):
            if allowed_dev.search(line):
                continue
            violations.append(f"L{lineno}: forbidden write open: {line.strip()}")
            continue
        if open_call_re.search(line) and forbidden_paths.search(line):
            violations.append(f"L{lineno}: forbidden config/cache path access: {line.strip()}")

if violations:
    print("ZERO-DISK INVARIANT VIOLATION DETECTED:", file=sys.stderr)
    for v in violations[:20]:
        print("  " + v, file=sys.stderr)
    sys.exit(1)

print("PASS: Toggle::toggle_qt zero-disk strace verification succeeded (0 file writes, 0 config/cache touches).")
PY
