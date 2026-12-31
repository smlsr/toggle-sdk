# SPDX-License-Identifier: MIT
"""Clean application sample verified by flag-guard (no spoofed toggle.* keys, all flags declared)."""

from __future__ import annotations

from typing import Any


def select_routing_profile(client: Any, tenant_id: str, lob_id: str) -> dict[str, Any]:
    """Evaluate Toggle flags using verified application attributes only (never toggle.*)."""
    eval_ctx = {
        "targetingKey": tenant_id,
        "tenantId": tenant_id,
        "lobId": lob_id,
    }
    vip_enabled = client.get_boolean_value("HOS-4101", False, eval_ctx)
    ai_model = client.get_string_value("HOS-4102", "gemini-4-neon", eval_ctx)
    kill_legacy = client.get_boolean_value("ops-kill-legacy-ivr", False, eval_ctx)
    return {
        "vip_enabled": vip_enabled,
        "ai_model": ai_model,
        "kill_legacy": kill_legacy,
    }
