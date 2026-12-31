# SPDX-License-Identifier: MIT
"""Ingress anti-spoofing context sanitization (ADR-0030)."""

from __future__ import annotations

from typing import Any, Mapping

RESERVED_TOGGLE_KEY = "toggle"
RESERVED_TOGGLE_PREFIX = "toggle."
RESERVED_CURRENT_DATETIME = "gofeatureflag.currentdatetime"


def is_reserved_context_key(key: str) -> bool:
    """Return True if key is reserved for Toggle/GOFF runtime internals."""
    lower = key.strip().lower()
    return (
        lower == RESERVED_TOGGLE_KEY
        or lower.startswith(RESERVED_TOGGLE_PREFIX)
        or lower == RESERVED_CURRENT_DATETIME
    )


def sanitize_evaluation_context(
    context: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], int]:
    """Return a shallow copy of context with reserved keys removed and stripped count.

    Never mutates the caller's mapping. Strips `toggle`, any `toggle.*` key,
    `gofeatureflag.currentDateTime`, and nested `gofeatureflag.currentDateTime`.
    """
    if not context:
        return {}, 0

    clean: dict[str, Any] = {}
    stripped = 0

    for k, v in context.items():
        ks = str(k)
        if is_reserved_context_key(ks):
            stripped += 1
            continue
        if ks.strip().lower() == "gofeatureflag" and isinstance(v, Mapping):
            nested: dict[str, Any] = {}
            for nk, nv in v.items():
                if str(nk).strip().lower() == "currentdatetime":
                    stripped += 1
                    continue
                nested[str(nk)] = nv
            if nested:
                clean[ks] = nested
            continue
        clean[ks] = v

    return clean, stripped
