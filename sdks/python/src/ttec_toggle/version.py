"""Toggle Python SDK 5-component versioning utilities."""

from __future__ import annotations

import os
import re

_DEFAULT_VERSION = "1.0.0.1.a5e509b"
VERSION_HEADER = "X-Toggle-Version"
INSTRUMENTATION_SCOPE_NAME = "ttec_toggle"

_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+\.[0-9a-f]{7}$")


def _resolve_version() -> str:
    env_ver = os.environ.get("TOGGLE_VERSION", "").strip().lower()
    if env_ver and _VERSION_RE.match(env_ver):
        return env_ver
    try:
        from . import _build_version  # type: ignore[attr-defined]
    except ImportError:
        return _DEFAULT_VERSION
    baked = str(getattr(_build_version, "BAKED_VERSION", "")).strip().lower()
    if baked and _VERSION_RE.match(baked):
        return baked
    return _DEFAULT_VERSION


VERSION = _resolve_version()


def validate_version(version: str) -> bool:
    """Return True if version conforms to Toggle's 5-component standard."""
    return bool(_VERSION_RE.match(version))


def user_agent() -> str:
    """Return the standard Toggle Python SDK User-Agent header value."""
    return f"toggle-python/{VERSION}"
