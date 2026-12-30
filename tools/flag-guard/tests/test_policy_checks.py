"""Tests for v2 catalog policy rules (undeclared, stale/expired, misclassified permanent, orphaned, links)."""

import datetime as dt

from flag_guard.checks import evaluate_catalog_policy
from flag_guard.config import ToggleRepoConfig
from flag_guard.models import CodeReference, FlagLink, FlagRecord, UnscannableCall

TODAY = dt.date(2026, 12, 30)


def _ref(key: str, *, default=False, has_default=True, is_allow_list=False) -> CodeReference:
    return CodeReference(
        key=key,
        path="src/app.go",
        line=42,
        language="go",
        call_expression="BooleanValue",
        default_value=default,
        has_default=has_default,
        is_allow_list=is_allow_list,
    )


def _valid_flag(key: str = "HOS-100") -> FlagRecord:
    return FlagRecord(
        key=key,
        kind="release",
        permanent=False,
        lifecycle_state="created",
        flag_sets=("hos-admin",),
        browser_visible=True,
        value_type="boolean",
        safe_variation_value=False,
        has_safe_variation=True,
        created_at="2026-12-01",
        removal_due_date="2027-03-01",
        last_evaluated_at="2026-12-29",
        telemetry_coverage="connected",
        links=(
            FlagLink(purpose="enablement", provider="github", ref="PR#12", url="https://github.com/org/repo/pull/12"),
            FlagLink(purpose="removal", provider="jira", ref="HOS-101"),
        ),
    )


def test_clean_flag_passes_all_v2_checks():
    cfg = ToggleRepoConfig(flag_sets=["hos-admin"])
    findings = evaluate_catalog_policy(
        mode="audit",
        references={"HOS-100": [_ref("HOS-100", default=False, is_allow_list=True)]},
        unscannable_calls=[],
        catalog={"HOS-100": _valid_flag("HOS-100")},
        config=cfg,
        today=TODAY,
    )
    assert findings == []


def test_detects_undeclared_flag_and_orphaned_flag():
    cfg = ToggleRepoConfig(flag_sets=["hos-admin"])
    catalog = {
        "HOS-100": _valid_flag("HOS-100"),  # orphaned (zero code refs)
    }
    findings = evaluate_catalog_policy(
        mode="audit",
        references={"HOS-200": [_ref("HOS-200")]},  # undeclared
        unscannable_calls=[],
        catalog=catalog,
        config=cfg,
        today=TODAY,
    )
    rule_ids = {f.rule_id for f in findings}
    assert "undeclared-flag" in rule_ids
    assert "orphaned-flag" in rule_ids


def test_detects_permanent_flag_misclassified_as_release():
    cfg = ToggleRepoConfig()
    misclassified = FlagRecord(
        key="ops-kill-vendor",
        kind="release",
        permanent=False,
        lifecycle_state="created",
        removal_due_date="2027-03-01",
        links=(
            FlagLink(purpose="enablement", provider="jira", ref="HOS-1"),
            FlagLink(purpose="removal", provider="jira", ref="HOS-2"),
        ),
    )
    findings = evaluate_catalog_policy(
        mode="audit",
        references={"ops-kill-vendor": [_ref("ops-kill-vendor")]},
        unscannable_calls=[],
        catalog={"ops-kill-vendor": misclassified},
        config=cfg,
        today=TODAY,
    )
    assert any(f.rule_id == "permanent-misclassified-as-release" for f in findings)


def test_detects_stale_and_expired_flags_respecting_telemetry_coverage():
    cfg = ToggleRepoConfig(stale_days=30)
    stale_connected = FlagRecord(
        key="HOS-301",
        kind="release",
        lifecycle_state="rolling_out",
        removal_due_date="2027-03-01",
        last_evaluated_at="2026-10-01",
        telemetry_coverage="connected",
        links=(
            FlagLink(purpose="enablement", provider="bitbucket", ref="PR#9"),
            FlagLink(purpose="removal", provider="github", ref="PR#10"),
        ),
    )
    partial_telemetry = FlagRecord(
        key="HOS-302",
        kind="release",
        lifecycle_state="rolling_out",
        removal_due_date="2027-03-01",
        last_evaluated_at="2026-10-01",
        telemetry_coverage="partial",
        links=(
            FlagLink(purpose="enablement", provider="jira", ref="HOS-302"),
            FlagLink(purpose="removal", provider="jira", ref="HOS-303"),
        ),
    )
    expired_pr = FlagRecord(
        key="PR-42",
        kind="exception",
        lifecycle_state="created",
        created_at="2026-12-01",
        expires_at="2026-12-10",
        links=(
            FlagLink(purpose="enablement", provider="github", ref="PR#42"),
            FlagLink(purpose="removal", provider="jira", ref="HOS-43"),
        ),
    )
    findings = evaluate_catalog_policy(
        mode="audit",
        references={
            "HOS-301": [_ref("HOS-301")],
            "HOS-302": [_ref("HOS-302")],
            "PR-42": [_ref("PR-42")],
        },
        unscannable_calls=[],
        catalog={"HOS-301": stale_connected, "HOS-302": partial_telemetry, "PR-42": expired_pr},
        config=cfg,
        today=TODAY,
    )
    stale_keys = {f.flag_key for f in findings if f.rule_id == "stale-or-expired-flag"}
    assert "HOS-301" in stale_keys
    assert "PR-42" in stale_keys
    assert "HOS-302" not in stale_keys  # partial coverage never flagged stale


def test_detects_missing_links_flag_set_mismatch_browser_policy_and_default_drift():
    cfg = ToggleRepoConfig(flag_sets=["addi"])
    bad_flag = FlagRecord(
        key="HOS-500",
        kind="release",
        lifecycle_state="created",
        flag_sets=("hos-admin",),
        browser_visible=False,
        value_type="string",
        safe_variation_value="off",
        has_safe_variation=True,
        removal_due_date="2027-03-01",
        links=(),
    )
    findings = evaluate_catalog_policy(
        mode="pr",
        references={"HOS-500": [_ref("HOS-500", default="on", has_default=True, is_allow_list=True)]},
        unscannable_calls=[UnscannableCall(path="src/app.go", line=9, language="go", expression="BooleanValue(ctx, k)")],
        catalog={"HOS-500": bad_flag},
        config=cfg,
        today=TODAY,
    )
    rule_ids = {f.rule_id for f in findings}
    assert "missing-enablement-link" in rule_ids
    assert "missing-removal-link" in rule_ids
    assert "flag-set-mismatch" in rule_ids
    assert "browser-flag-policy" in rule_ids
    assert "default-value-drift" in rule_ids
    assert "unscannable-key" in rule_ids


def test_empty_flag_sets_fails_when_repo_declares_flag_sets():
    cfg = ToggleRepoConfig(flag_sets=["hos-admin"])
    flag_without_sets = FlagRecord(
        key="HOS-501",
        kind="release",
        lifecycle_state="created",
        flag_sets=(),
        removal_due_date="2027-03-01",
        links=(
            FlagLink(purpose="enablement", provider="jira", ref="HOS-501"),
            FlagLink(purpose="removal", provider="jira", ref="HOS-502"),
        ),
    )
    findings = evaluate_catalog_policy(
        mode="pr",
        references={"HOS-501": [_ref("HOS-501")]},
        unscannable_calls=[],
        catalog={"HOS-501": flag_without_sets},
        config=cfg,
        today=TODAY,
    )
    assert any(f.rule_id == "flag-set-mismatch" for f in findings)
