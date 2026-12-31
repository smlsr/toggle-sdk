# SPDX-License-Identifier: MIT
"""Comprehensive runnable examples for the Toggle Python SDK (ttec-toggle).

Demonstrates:
  - All 4 value types (bool, str, int/float, dict/object) + kill-switches
  - Multi-dimensional evaluation context with HMAC-hashed PII
  - Tier 1 Standard Segments & Tier 2 Big Segments (LOCAL replica + OFREP + BIG_SEGMENT_STALE)
  - A/B multivariate experiments with sticky bucketing + OTel exposure/conversion correlation
  - Feature-graph prerequisite parent -> child flags (PREREQUISITE_FAILED)
  - ADR-0013 BFF /v1/flags handler (WSGI + FastAPI-compatible dictionary helper)
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Mapping

from ttec_toggle import (
    BIG_SEGMENTS_STATUS_HEALTHY,
    EvaluationMode,
    HOSScope,
    SegmentReplica,
    ToggleClient,
    ToggleProvider,
    VERSION,
    bff_snapshot,
    canonicalize_subject_tuple,
    compute_big_segment_digest,
    create_wsgi_bff_snapshot_app,
    hash_sensitive_value,
)


@dataclass(frozen=True)
class SLAConfig:
    tier: str
    max_latency_ms: int
    fallback_model: str
    primary_accent_hex: str
    confidence_floor: float


DEFAULT_SLA_CONFIG = SLAConfig(
    tier="standard",
    max_latency_ms=1200,
    fallback_model="gemini-4-neon",
    primary_accent_hex="#4F46E5",
    confidence_floor=0.80,
)

BFF_ALLOW_LIST: dict[str, Any] = {
    "HOS-4101": False,
    "HOS-4102": "gemini-4-neon",
    "HOS-4103": 600,
    "HOS-4104": {
        "tier": DEFAULT_SLA_CONFIG.tier,
        "maxLatencyMs": DEFAULT_SLA_CONFIG.max_latency_ms,
        "fallbackModel": DEFAULT_SLA_CONFIG.fallback_model,
        "primaryAccentHex": DEFAULT_SLA_CONFIG.primary_accent_hex,
        "confidenceFloor": DEFAULT_SLA_CONFIG.confidence_floor,
    },
    "HOS-4107": "classic-composer",
}


def build_rich_eval_context(
    *,
    tenant_id: str,
    lob_id: str,
    user_id: str,
    role: str,
    site_id: str,
    queue_id: str,
    channel: str,
    raw_email: str,
    email_pepper: str,
) -> dict[str, Any]:
    """Build a multi-dimensional Toggle evaluation context with HMAC-hashed PII."""
    ctx: dict[str, Any] = {
        "targetingKey": tenant_id,
        "tenantId": tenant_id,
        "lobId": lob_id,
        "userId": user_id,
        "role": role,
        "siteId": site_id,
        "queueId": queue_id,
        "channel": channel,
    }
    email_hash = hash_sensitive_value(raw_email, email_pepper)
    if email_hash:
        ctx["emailHash"] = email_hash
    return ctx


def demo_flags_document() -> dict[str, Any]:
    """Complete GOFF flag document exercising all 4 value types, segments, experiments, and prerequisites."""
    return {
        # 1. Boolean release gate using Tier 2 Big Segment membership + exclusion
        "HOS-4101": {
            "variations": {"off": False, "on": True},
            "targeting": [
                {
                    "name": "vip-cohort-not-holdout",
                    "query": "(toggle.seg.s_vip0401a eq true) and (toggle.seg.s_hld9900b eq false)",
                    "variation": "on",
                }
            ],
            "defaultRule": {"variation": "off"},
            "version": "2.0.0",
        },
        # 2. Boolean instant kill-switch
        "ops-kill-legacy-ivr": {
            "variations": {"allow": False, "kill": True},
            "defaultRule": {"variation": "allow"},
            "version": "1.0.0",
        },
        # 3. String flag: AI model routing (Big Segment + Tier 1 Standard Segment)
        "HOS-4102": {
            "variations": {
                "flagship": "claude-opus-5-5",
                "balanced": "gpt-5.4",
                "fast": "gemini-4-neon",
            },
            "targeting": [
                {
                    "name": "vip-healthcare-flagship",
                    "query": '(toggle.seg.s_vip0401a eq true) and (lobId eq "healthcare")',
                    "variation": "flagship",
                },
                {
                    "name": "tier1-standard-segment-voice-pilot",
                    "query": (
                        '((tenantId in ["tnt_pilot_north", "tnt_pilot_west"] or '
                        '(channel eq "voice" and role eq "supervisor")) and '
                        'not (tenantId in ["tnt_blocked"]))'
                    ),
                    "variation": "balanced",
                },
            ],
            "defaultRule": {"variation": "fast"},
            "version": "2.1.0",
        },
        # 4. String flag: queue routing strategy
        "HOS-4105": {
            "variations": {
                "skills": "skills-based-v2",
                "priority": "vip-fast-lane",
                "fifo": "fifo-default",
            },
            "targeting": [
                {
                    "name": "vip-voice-queue",
                    "query": '(toggle.seg.s_vip0401a eq true) and (queueId sw "q_vip_")',
                    "variation": "priority",
                },
                {
                    "name": "chat-skills-routing",
                    "query": 'channel eq "chat"',
                    "variation": "skills",
                },
            ],
            "defaultRule": {"variation": "fifo"},
            "version": "1.3.0",
        },
        # 5. Number (int) flag: dynamic per-tenant rate limit
        "HOS-4103": {
            "variations": {"standard": 600, "vip": 6000},
            "targeting": [
                {
                    "name": "vip-rate-limit",
                    "query": "(toggle.seg.s_vip0401a eq true)",
                    "variation": "vip",
                }
            ],
            "defaultRule": {"variation": "standard"},
            "version": "1.1.0",
        },
        # 6. Number (float) flag: NLU confidence threshold
        "HOS-4106": {
            "variations": {"strict": 0.90, "calibrated": 0.82},
            "targeting": [
                {
                    "name": "healthcare-strict-confidence",
                    "query": 'lobId eq "healthcare"',
                    "variation": "strict",
                }
            ],
            "defaultRule": {"variation": "calibrated"},
            "version": "1.0.0",
        },
        # 7. Structured JSON / Object flag: multi-field SLA & UI theme config
        "HOS-4104": {
            "variations": {
                "standard": {
                    "tier": "standard",
                    "maxLatencyMs": 1000,
                    "fallbackModel": "gemini-4-neon",
                    "primaryAccentHex": "#4F46E5",
                    "confidenceFloor": 0.82,
                },
                "platinum": {
                    "tier": "platinum",
                    "maxLatencyMs": 250,
                    "fallbackModel": "claude-opus-5-5",
                    "primaryAccentHex": "#10B981",
                    "confidenceFloor": 0.90,
                },
            },
            "targeting": [
                {
                    "name": "vip-platinum-sla",
                    "query": "(toggle.seg.s_vip0401a eq true)",
                    "variation": "platinum",
                }
            ],
            "defaultRule": {"variation": "standard"},
            "version": "3.0.0",
        },
        # 8. A/B/C multivariate experiment with deterministic sticky bucketing by userId
        "HOS-4107": {
            "variations": {
                "control": "classic-composer",
                "variant_a": "copilot-inline",
                "variant_b": "copilot-dock",
            },
            "bucketingKey": "userId",
            "defaultRule": {
                "percentage": {
                    "control": 34,
                    "variant_a": 33,
                    "variant_b": 33,
                }
            },
            "version": "1.0.0",
        },
        # 9. Feature-graph prerequisite child flag (depends on master gate HOS-4101 == True)
        "HOS-4108": {
            "variations": {"off": False, "on": True},
            "defaultRule": {"variation": "on"},
            "metadata": {"dependsOn": {"HOS-4101": True}},
            "version": "1.0.0",
        },
    }


def demo_segment_replica(*, stale: bool = False) -> SegmentReplica:
    """Build an in-memory Big Segment replica populated with VIP and holdout cohorts."""
    project_key = "hos"
    env_key = "PROD"
    pepper = "demo-pepper-v1"
    now_s = time.time()
    synced_at = now_s - 600.0 if stale else now_s

    vip_tuple, ok1 = canonicalize_subject_tuple(
        [{"name": "tenantId", "normalizer": "exact"}],
        {"tenantId": "tnt_acmecorp"},
    )
    holdout_tuple, ok2 = canonicalize_subject_tuple(
        [{"name": "tenantId", "normalizer": "exact"}],
        {"tenantId": "tnt_sanctioned"},
    )
    assert ok1 and vip_tuple
    assert ok2 and holdout_tuple

    vip_digest = compute_big_segment_digest(
        pepper, project_key, env_key, "vip-enterprise-tenants", vip_tuple
    )
    holdout_digest = compute_big_segment_digest(
        pepper, project_key, env_key, "sanctioned-holdout", holdout_tuple
    )

    manifest = {
        "projectKey": project_key,
        "envKey": env_key,
        "epoch": 42,
        "segments": [
            {
                "segmentKey": "vip-enterprise-tenants",
                "slot": "s_vip0401a",
                "generationId": "gen_vip_42",
                "mode": "replicated",
                "staleBehavior": "fail_closed",
                "maxStalenessSeconds": 120,
                "subjectAttributes": ["tenantId"],
                "normalizers": {"tenantId": "exact"},
                "pepperKey": pepper,
            },
            {
                "segmentKey": "sanctioned-holdout",
                "slot": "s_hld9900b",
                "generationId": "gen_hld_42",
                "mode": "replicated",
                "staleBehavior": "fail_closed",
                "maxStalenessSeconds": 120,
                "subjectAttributes": ["tenantId"],
                "normalizers": {"tenantId": "exact"},
                "pepperKey": pepper,
            },
        ],
    }

    replica = SegmentReplica(now_fn=lambda: now_s)
    replica.set_static_snapshot(
        manifest,
        {
            "vip-enterprise-tenants": [vip_digest],
            "sanctioned-holdout": [holdout_digest],
        },
        synced_at=synced_at,
    )
    return replica


def create_demo_client(*, service: str = "toggle-python-examples", stale: bool = False) -> ToggleClient:
    """Create a ToggleClient wired with static flags and an in-memory Big Segment replica."""
    provider = ToggleProvider(
        service=service,
        mode=EvaluationMode.LOCAL,
        static_flags=demo_flags_document(),
        segment_replica=demo_segment_replica(stale=stale),
    )
    return ToggleClient(provider)


def evaluate_sla_config(client: ToggleClient, eval_ctx: Mapping[str, Any]) -> SLAConfig:
    """Evaluate structured JSON/Object flag HOS-4104 with safe schema validation."""
    raw = client.get_object_value("HOS-4104", {}, eval_ctx)
    if not isinstance(raw, dict):
        return DEFAULT_SLA_CONFIG
    tier = raw.get("tier") if isinstance(raw.get("tier"), str) and raw.get("tier") else DEFAULT_SLA_CONFIG.tier
    max_latency = (
        int(raw["maxLatencyMs"])
        if isinstance(raw.get("maxLatencyMs"), (int, float)) and raw["maxLatencyMs"] > 0
        else DEFAULT_SLA_CONFIG.max_latency_ms
    )
    fallback_model = (
        raw.get("fallbackModel")
        if isinstance(raw.get("fallbackModel"), str) and raw.get("fallbackModel")
        else DEFAULT_SLA_CONFIG.fallback_model
    )
    accent = (
        raw.get("primaryAccentHex")
        if isinstance(raw.get("primaryAccentHex"), str) and raw["primaryAccentHex"].startswith("#")
        else DEFAULT_SLA_CONFIG.primary_accent_hex
    )
    floor = (
        float(raw["confidenceFloor"])
        if isinstance(raw.get("confidenceFloor"), (int, float)) and raw["confidenceFloor"] > 0
        else DEFAULT_SLA_CONFIG.confidence_floor
    )
    return SLAConfig(
        tier=tier,
        max_latency_ms=max_latency,
        fallback_model=fallback_model,
        primary_accent_hex=accent,
        confidence_floor=floor,
    )


def evaluate_experiment_with_telemetry(
    client: ToggleClient,
    eval_ctx: Mapping[str, Any],
    *,
    converted: bool,
    recorded_events: list[dict[str, str]] | None = None,
) -> tuple[str, str]:
    """Evaluate A/B/C experiment HOS-4107 and record low-cardinality OTel exposure + conversion metrics."""
    detail = client.get_string_details("HOS-4107", "classic-composer", eval_ctx)
    variant = detail.variant or "default"

    # Optional OpenTelemetry meter recording with strictly low-cardinality attributes (no userId/tenantId).
    try:
        from opentelemetry import metrics as otel_metrics

        meter = otel_metrics.get_meter("toggle-python-examples")
        attrs = {"flag_key": "HOS-4107", "variant": variant}
        meter.create_counter("demo.experiment.exposures").add(1, attrs)
        if converted:
            meter.create_counter("demo.experiment.conversions").add(1, attrs)
    except ImportError:
        pass

    if recorded_events is not None:
        recorded_events.append({"event": "exposure", "flag_key": "HOS-4107", "variant": variant})
        if converted:
            recorded_events.append({"event": "conversion", "flag_key": "HOS-4107", "variant": variant})

    return str(detail.value), variant


def fastapi_bff_flags_handler(
    client: ToggleClient, *, tenant_id: str, lob_id: str, user_id: str
) -> dict[str, Any]:
    """FastAPI-compatible route handler returning an ADR-0013 /v1/flags JSON payload for @ttec/toggle-web."""
    scope = HOSScope(tenant_id=tenant_id, lob_id=lob_id, user_id=user_id)
    body, _etag, _headers = bff_snapshot(
        scope,
        BFF_ALLOW_LIST,
        client=client,
        poll_after_seconds=30,
    )
    return body


def create_demo_wsgi_bff_app(client: ToggleClient):
    """Create a standard WSGI GET /v1/flags app for Flask/Django/Gunicorn BFF services."""

    def get_scope(environ: Mapping[str, Any]) -> HOSScope | None:
        tenant_id = str(environ.get("HTTP_X_TENANT_ID", "")).strip()
        if not tenant_id:
            return None
        return HOSScope(
            tenant_id=tenant_id,
            lob_id=str(environ.get("HTTP_X_LOB_ID", "")).strip(),
            user_id=str(environ.get("HTTP_X_USER_ID", "")).strip(),
        )

    return create_wsgi_bff_snapshot_app(
        allow_list=BFF_ALLOW_LIST,
        get_scope=get_scope,
        client=client,
        poll_after_seconds=30,
    )


def run_demo() -> dict[str, Any]:
    """Run all Python SDK flag examples end-to-end and return a structured summary."""
    client = create_demo_client(service="toggle-python-examples", stale=False)
    try:
        eval_ctx = build_rich_eval_context(
            tenant_id="tnt_acmecorp",
            lob_id="healthcare",
            user_id="usr_agent_42",
            role="supervisor",
            site_id="site_denver_01",
            queue_id="q_vip_claims",
            channel="voice",
            raw_email="alice@acmecorp.example",
            email_pepper="demo-email-pepper",
        )
        gate = client.get_boolean_details("HOS-4101", False, eval_ctx)
        kill_switch = client.get_boolean_value("ops-kill-legacy-ivr", False, eval_ctx)
        ai_model = client.get_string_value("HOS-4102", "gemini-4-neon", eval_ctx)
        queue_strategy = client.get_string_value("HOS-4105", "fifo-default", eval_ctx)
        rate_limit = client.get_integer_value("HOS-4103", 600, eval_ctx)
        confidence = client.get_float_value("HOS-4106", 0.82, eval_ctx)
        sla_cfg = evaluate_sla_config(client, eval_ctx)
        exp_val, exp_var = evaluate_experiment_with_telemetry(client, eval_ctx, converted=True)
        prereq = client.get_boolean_details("HOS-4108", False, eval_ctx)
        bff_payload = fastapi_bff_flags_handler(
            client,
            tenant_id="tnt_acmecorp",
            lob_id="healthcare",
            user_id="usr_agent_42",
        )
        return {
            "sdkVersion": VERSION,
            "bigSegmentsStatus": gate.big_segments_status or BIG_SEGMENTS_STATUS_HEALTHY,
            "booleanRelease": gate.value,
            "booleanKillSwitch": kill_switch,
            "stringAIModel": ai_model,
            "stringQueue": queue_strategy,
            "intRateLimit": rate_limit,
            "floatConfidence": confidence,
            "objectSLAConfig": {
                "tier": sla_cfg.tier,
                "maxLatencyMs": sla_cfg.max_latency_ms,
                "fallbackModel": sla_cfg.fallback_model,
                "primaryAccentHex": sla_cfg.primary_accent_hex,
                "confidenceFloor": sla_cfg.confidence_floor,
            },
            "experiment": {"variant": exp_var, "value": exp_val},
            "prerequisiteChild": {"value": prereq.value, "reason": prereq.reason},
            "bffSnapshot": bff_payload,
        }
    finally:
        client.shutdown()


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
