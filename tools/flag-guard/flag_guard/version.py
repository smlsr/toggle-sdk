"""5-component Toggle versioning: <c1>.<c2>.<c3>.<c4>.<7-char-git-hash>."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

BASE_VERSION_DEFAULT = "1.0.0.1"
VERSION_PATTERN = re.compile(r"^\d+\.\d+\.\d+\.\d+\.[0-9a-f]{7}$")
BASE_PATTERN = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
HASH_PATTERN = re.compile(r"^[0-9a-f]{7}$")


def _find_repo_version_file(start: Path) -> str | None:
    current = start.resolve()
    for candidate_dir in (current, *current.parents):
        version_file = candidate_dir / "VERSION"
        if version_file.is_file():
            raw = version_file.read_text(encoding="utf-8").strip()
            if BASE_PATTERN.match(raw):
                return raw
    return None


def _load_baked_version() -> str | None:
    """Return release version baked into _build_version.py during wheel builds, if present."""
    try:
        from . import _build_version  # type: ignore[attr-defined]
    except ImportError:
        return None
    candidate = str(getattr(_build_version, "BAKED_VERSION", "")).strip().lower()
    if candidate and VERSION_PATTERN.match(candidate):
        return candidate
    return None


def _resolve_git_hash(cwd: Path) -> str:
    env_sha = os.environ.get("TOGGLE_GIT_SHA", "").strip().lower()
    if len(env_sha) >= 7 and HASH_PATTERN.match(env_sha[:7]):
        return env_sha[:7]
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short=7", "HEAD"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            sha = proc.stdout.strip().lower()[:7]
            if HASH_PATTERN.match(sha):
                return sha
    except (OSError, subprocess.SubprocessError):
        pass
    return "0000000"


def get_version(cwd: str | Path | None = None) -> str:
    """Return the canonical 5-component Toggle version string (e.g. 1.0.0.1.a5e509b)."""
    override = os.environ.get("TOGGLE_VERSION", "").strip().lower()
    if override and VERSION_PATTERN.match(override):
        return override

    env_sha = os.environ.get("TOGGLE_GIT_SHA", "").strip().lower()
    if len(env_sha) >= 7 and HASH_PATTERN.match(env_sha[:7]):
        base_path = Path(cwd) if cwd is not None else Path(__file__).resolve().parent
        base_version = _find_repo_version_file(base_path) or BASE_VERSION_DEFAULT
        return f"{base_version}.{env_sha[:7]}"

    if cwd is None:
        baked = _load_baked_version()
        if baked is not None:
            return baked

    base_path = Path(cwd) if cwd is not None else Path(__file__).resolve().parent
    base_version = _find_repo_version_file(base_path) or BASE_VERSION_DEFAULT
    git_hash = _resolve_git_hash(base_path)
    return f"{base_version}.{git_hash}"
