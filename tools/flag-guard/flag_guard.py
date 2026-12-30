#!/usr/bin/env python3
"""Backward-compatible script & module shim for Toggle flag-guard v2.

Keeps 100% compatibility with the original flag-guard sample CLI and imports
(`sys.path.insert(0, "tools/flag-guard"); import flag_guard as g`).
"""

from __future__ import annotations

import sys

from flag_guard.checks import JIRA_KEY, OPS_KEY, PR_KEY, _d, check_key
from flag_guard.cli import main
from flag_guard.diff import added_keys
from flag_guard.jira import Jira, find
from flag_guard.scanner import CALLS, EXTS, SKIP_DIRS, keys_in, scan_tree
from flag_guard.version import get_version

__all__ = [
    "CALLS",
    "EXTS",
    "JIRA_KEY",
    "Jira",
    "OPS_KEY",
    "PR_KEY",
    "SKIP_DIRS",
    "_d",
    "added_keys",
    "check_key",
    "find",
    "get_version",
    "keys_in",
    "main",
    "scan_tree",
]

if __name__ == "__main__":
    sys.exit(main())
