"""Policy evaluation engine for flag-guard v2 (and 100% sample check_key compatibility)."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

from .config import ToggleRepoConfig
from .jira import find
from .models import (
    ClientKeyLeakViolation,
    CodeReference,
    Finding,
    FlagRecord,
    ReservedContextViolation,
    SegmentRecord,
    UnscannableCall,
)

JIRA_KEY = re.compile(r"^([A-Z][A-Z0-9]+-\d+)(?:-[a-z])?$")  # HOS-1234 or HOS-1234-a
PR_KEY = re.compile(r"^PR-\d+$")  # hotfix or one-off, needs a registry entry
OPS_KEY = re.compile(r"^ops-[a-z0-9]+(?:-[a-z0-9]+)*$")  # permanent operational switch
SLUG_KEY = re.compile(r"^[a-z][a-z0-9-]{1,199}$")
SEGMENT_KEY = re.compile(r"^[a-z][a-z0-9_-]{1,127}$")

PERMANENT_NAME_HINTS = ("ops-", "kill-", "perm-", "entitlement-")
PERMANENT_TAG_HINTS = {"permanent", "ops", "kill-switch", "killswitch", "entitlement"}
VALID_LINK_PROVIDERS = {"jira", "github", "bitbucket"}


def _d(x: Any) -> dt.date:
    if isinstance(x, dt.datetime):
        return x.date()
    if isinstance(x, dt.date):
        return x
    text = str(x).strip()
    if "T" in text:
        text = text.split("T", 1)[0]
    return dt.date.fromisoformat(text)


def _is_valid_key(key: str, schemes: list[str] | None = None) -> bool:
    active = schemes or ["jira", "pr", "ops"]
    if "pr" in active and PR_KEY.match(key):
        return True
    if "ops" in active and OPS_KEY.match(key):
        return True
    if "jira" in active and JIRA_KEY.match(key):
        return True
    if "slug" in active and SLUG_KEY.match(key):
        return True
    return False


def check_key(key: str, mode: str, jira: Any, reg: dict[str, Any], today: dt.date) -> list[str]:
    """Sample-compatible check for a single flag key against Jira and flags/registry.yaml."""
    v: list[str] = []
    pol = reg.get("policy", {})
    if PR_KEY.match(key):
        e = next((x for x in reg.get("exceptions", []) if x.get("key") == key), None)
        if not e:
            return [
                f"{key}: PR- flags need an entry under 'exceptions' in flags/registry.yaml (management approves that file)"
            ]
        for field_name in ("approvedBy", "approved", "expires", "removalTicket", "reason"):
            if not e.get(field_name):
                v.append(f"{key}: registry entry is missing '{field_name}'")
        if e.get("approved") and e.get("expires"):
            a, x = _d(e["approved"]), _d(e["expires"])
            max_days = pol.get("exceptionMaxDays", 14)
            if (x - a).days > max_days:
                v.append(f"{key}: expiry is more than {max_days} days after approval")
            if x < today:
                v.append(f"{key}: exception expired on {x} and the flag is still in code")
    elif OPS_KEY.match(key):
        e = next((x for x in reg.get("ops", []) if x.get("key") == key), None)
        if not e:
            return [
                f"{key}: ops- flags need an entry under 'ops' in flags/registry.yaml (management approves that file)"
            ]
        for field_name in ("owner", "reason", "review"):
            if not e.get(field_name):
                v.append(f"{key}: registry entry is missing '{field_name}'")
        if e.get("review"):
            review_date = _d(e["review"])
            if review_date < today:
                v.append(f"{key}: quarterly review was due {review_date}")
            ops_months = pol.get("opsReviewMonths", 3)
            max_review_horizon = today + dt.timedelta(days=int(ops_months) * 31 + 365)
            # Only flag absurdly distant review dates (> opsReviewMonths + 1yr) if explicitly invalid
            if review_date > max_review_horizon and pol.get("enforceOpsReviewWindow"):
                v.append(f"{key}: review date {review_date} exceeds {ops_months}-month review cadence")
    elif m := JIRA_KEY.match(key):
        base = m.group(1)
        if not jira:
            return v
        issue = jira.issue(base)
        if not issue:
            return [f"{key}: Jira issue {base} does not exist"]
        rel = jira.related(issue)
        create, remove = find(rel, "Create", base), find(rel, "Remove", base)
        if not create:
            v.append(
                f"{key}: {base} has no linked ticket named 'Create flag {base} ...' (flag creation in Toggle, all environments)"
            )
        elif mode == "pr" and not create[1]:
            v.append(
                f"{key}: ticket {create[0]} (create the flag in all environments) is not Done, so this change cannot merge yet"
            )
        if not remove:
            v.append(f"{key}: {base} has no linked follow-up ticket named 'Remove flag {base} ...'")
        else:
            rissue = jira.issue(remove[0])
            due = rissue and rissue["fields"].get("duedate")
            if not due:
                v.append(f"{key}: removal ticket {remove[0]} has no due date")
            elif mode == "audit":
                if remove[1]:
                    v.append(f"{key}: removal ticket {remove[0]} is Done but the code still uses the flag")
                elif _d(due) < today:
                    v.append(
                        f"{key}: removal ticket {remove[0]} is overdue (due {due}) and the code still uses the flag"
                    )
    else:
        v.append(
            f"{key}: not a valid flag key. Use the Jira key (HOS-1234, HOS-1234-a), PR-123 or ops-<name>"
        )
    return v


def _has_valid_link(record: FlagRecord, purpose: str) -> bool:
    for link in record.links:
        if link.purpose == purpose and link.provider in VALID_LINK_PROVIDERS and (link.ref or link.url):
            return True
    return False


def _is_permanent_misclassified_as_release(
    record: FlagRecord,
    config: ToggleRepoConfig,
    today: dt.date,
) -> str | None:
    if record.kind != "release":
        return None
    if record.permanent:
        return (
            f"{record.key}: marked permanent=true but kind is 'release'; reclassify as 'permanent' or 'ops'"
        )
    if record.never_expires:
        return (
            f"{record.key}: marked neverExpires=true but kind is 'release'; reclassify as 'permanent' or 'ops'"
        )
    key_lower = record.key.lower()
    if any(key_lower.startswith(prefix) for prefix in PERMANENT_NAME_HINTS):
        return (
            f"{record.key}: permanent/operational key prefix is misclassified as kind='release'; "
            "reclassify as 'ops' or 'permanent'"
        )
    if any(tag in PERMANENT_TAG_HINTS for tag in record.tags):
        return (
            f"{record.key}: tagged as permanent/kill-switch ({', '.join(sorted(record.tags))}) "
            "but kind is 'release'; reclassify as 'permanent' or 'ops'"
        )
    if record.created_at and not record.removal_due_date:
        age_days = (today - _d(record.created_at)).days
        if age_days > config.permanent_age_threshold_days:
            return (
                f"{record.key}: release flag is {age_days} days old with no removal due date "
                f"(threshold {config.permanent_age_threshold_days}d); reclassify as permanent or schedule removal"
            )
    return None


def evaluate_catalog_policy(
    *,
    mode: str,
    references: dict[str, list[CodeReference]],
    unscannable_calls: list[UnscannableCall],
    catalog: dict[str, FlagRecord],
    config: ToggleRepoConfig,
    today: dt.date,
) -> list[Finding]:
    """Evaluate full v2 policy rules against a normalized Toggle API or manifest catalog."""
    findings: list[Finding] = []

    # 1. Dynamic / unscannable call expressions (warnings)
    for call in unscannable_calls:
        findings.append(
            Finding(
                rule_id="unscannable-key",
                severity="warning",
                message=f"Dynamic or non-literal flag key expression cannot be statically verified: {call.expression}",
                path=call.path,
                line=call.line,
                remediation="Pass a string literal flag key so flag-guard can verify lifecycle and safe defaults.",
            )
        )

    # 2. Check every referenced key in code / YAML / Helm
    for key in sorted(references):
        refs = references[key]
        first = refs[0]

        if not _is_valid_key(key, config.key_schemes):
            findings.append(
                Finding(
                    rule_id="invalid-flag-key",
                    severity="error",
                    message=(
                        f"{key}: not a valid flag key for schemes {config.key_schemes}. "
                        "Use Jira key (HOS-1234, HOS-1234-a), PR-123, or ops-<name>"
                    ),
                    flag_key=key,
                    path=first.path,
                    line=first.line,
                    remediation="Rename the flag key to match the project's key policy.",
                )
            )
            continue

        if config.jira_projects and (jm := JIRA_KEY.match(key)):
            jira_proj = jm.group(1).split("-", 1)[0]
            if jira_proj not in config.jira_projects:
                findings.append(
                    Finding(
                        rule_id="invalid-flag-key",
                        severity="error",
                        message=f"{key}: Jira project '{jira_proj}' is not allowed in this repo (allowed: {', '.join(config.jira_projects)})",
                        flag_key=key,
                        path=first.path,
                        line=first.line,
                        remediation=f"Use a Jira project key from {config.jira_projects}.",
                    )
                )

        record = catalog.get(key)
        if record is None:
            findings.append(
                Finding(
                    rule_id="undeclared-flag",
                    severity="error",
                    message=f"{key}: referenced in code at {first.path}:{first.line} but undeclared in Toggle",
                    flag_key=key,
                    path=first.path,
                    line=first.line,
                    remediation=f"Create flag '{key}' in Toggle (or add it to the manifest) before referencing it in code.",
                )
            )
            continue

        # Archived or removed flag still referenced in code
        if record.lifecycle_state in ("archived", "removed"):
            findings.append(
                Finding(
                    rule_id="archived-flag-in-code",
                    severity="error",
                    message=f"{key}: flag is '{record.lifecycle_state}' in Toggle but still referenced at {first.path}:{first.line}",
                    flag_key=key,
                    path=first.path,
                    line=first.line,
                    remediation=f"Remove all remaining code references to '{key}'.",
                )
            )

        # PR mode requires flag lifecycle >= created (not merely proposed)
        if mode == "pr" and record.lifecycle_state == "proposed":
            findings.append(
                Finding(
                    rule_id="flag-not-created",
                    severity="error",
                    message=f"{key}: flag is still in 'proposed' state; complete creation in all environments before merging",
                    flag_key=key,
                    path=first.path,
                    line=first.line,
                    remediation=f"Complete flag creation for '{key}' in Toggle so it reaches 'created' state.",
                )
            )

        # Permanent flag misclassified as release flag
        misclass_msg = _is_permanent_misclassified_as_release(record, config, today)
        if misclass_msg:
            findings.append(
                Finding(
                    rule_id="permanent-misclassified-as-release",
                    severity="error",
                    message=misclass_msg,
                    flag_key=key,
                    path=first.path,
                    line=first.line,
                    remediation="Update the flag's kind to 'permanent' or 'ops' and set a quarterly review date.",
                )
            )

        # Flag-set membership check (.toggle.yaml)
        if config.flag_sets:
            if not record.flag_sets or not any(fs in config.flag_sets for fs in record.flag_sets):
                findings.append(
                    Finding(
                        rule_id="flag-set-mismatch",
                        severity="error",
                        message=(
                            f"{key}: published to flag sets {list(record.flag_sets)}, none of which match "
                            f"this repo's .toggle.yaml flagSets {config.flag_sets}"
                        ),
                        flag_key=key,
                        path=first.path,
                        line=first.line,
                        remediation=f"Publish '{key}' to one of {config.flag_sets} or update .toggle.yaml.",
                    )
                )

        # Browser allow-list checks
        for ref in refs:
            if ref.is_allow_list:
                if not record.browser_visible or record.value_type != "boolean":
                    findings.append(
                        Finding(
                            rule_id="browser-flag-policy",
                            severity="error",
                            message=(
                                f"{key}: listed in browser allow-list at {ref.path}:{ref.line} but must be "
                                f"browserVisible=true and valueType='boolean' "
                                f"(got browserVisible={record.browser_visible}, valueType='{record.value_type}')"
                            ),
                            flag_key=key,
                            path=ref.path,
                            line=ref.line,
                            remediation=f"Mark '{key}' as a browser-visible boolean flag in Toggle or remove it from the allow-list.",
                        )
                    )

            # Literal default value drift vs safe variation
            if ref.has_default and record.has_safe_variation:
                if ref.default_value != record.safe_variation_value or type(ref.default_value) is not type(
                    record.safe_variation_value
                ):
                    findings.append(
                        Finding(
                            rule_id="default-value-drift",
                            severity="warning",
                            message=(
                                f"{key}: code default {ref.default_value!r} at {ref.path}:{ref.line} differs from "
                                f"Toggle safe variation {record.safe_variation_value!r}"
                            ),
                            flag_key=key,
                            path=ref.path,
                            line=ref.line,
                            remediation=f"Update the fallback default at {ref.path}:{ref.line} to {record.safe_variation_value!r}.",
                        )
                    )

        # Lifecycle expiry, staleness, and quarterly ops review checks
        is_perm = record.permanent or record.kind in ("permanent", "ops")
        if record.kind == "exception" or PR_KEY.match(key):
            if not record.expires_at:
                findings.append(
                    Finding(
                        rule_id="stale-or-expired-flag",
                        severity="error",
                        message=f"{key}: PR exception flag is missing an expiry date",
                        flag_key=key,
                        path=first.path,
                        line=first.line,
                        remediation=f"Set an expiry date within {config.exception_max_days} days of approval.",
                    )
                )
            else:
                exp = _d(record.expires_at)
                if record.created_at and (exp - _d(record.created_at)).days > config.exception_max_days:
                    findings.append(
                        Finding(
                            rule_id="stale-or-expired-flag",
                            severity="error",
                            message=f"{key}: exception expiry {exp} exceeds max {config.exception_max_days} days",
                            flag_key=key,
                            path=first.path,
                            line=first.line,
                            remediation=f"Shorten exception expiry to <= {config.exception_max_days} days.",
                        )
                    )
                if exp < today:
                    findings.append(
                        Finding(
                            rule_id="stale-or-expired-flag",
                            severity="error",
                            message=f"{key}: exception expired on {exp} and is still referenced in code",
                            flag_key=key,
                            path=first.path,
                            line=first.line,
                            remediation=f"Remove '{key}' from code or renew the approved exception.",
                        )
                    )
        elif is_perm:
            if not record.review_due_date:
                findings.append(
                    Finding(
                        rule_id="stale-or-expired-flag",
                        severity="error",
                        message=f"{key}: permanent/ops flag is missing a quarterly review due date",
                        flag_key=key,
                        path=first.path,
                        line=first.line,
                        remediation=f"Set a review due date (every {config.ops_review_months} months) in Toggle.",
                    )
                )
            elif _d(record.review_due_date) < today:
                findings.append(
                    Finding(
                        rule_id="stale-or-expired-flag",
                        severity="error",
                        message=f"{key}: quarterly ops review was due on {record.review_due_date}",
                        flag_key=key,
                        path=first.path,
                        line=first.line,
                        remediation=f"Complete the quarterly review for '{key}' and advance its review date.",
                    )
                )
        else:
            # Temporary / release / experiment flag
            if not record.removal_due_date:
                findings.append(
                    Finding(
                        rule_id="stale-or-expired-flag",
                        severity="error",
                        message=f"{key}: release flag is missing a removal due date",
                        flag_key=key,
                        path=first.path,
                        line=first.line,
                        remediation=f"Set a provisional (+90d) or post-rollout (+30d) removal due date on '{key}'.",
                    )
                )
            elif _d(record.removal_due_date) < today:
                findings.append(
                    Finding(
                        rule_id="stale-or-expired-flag",
                        severity="error",
                        message=f"{key}: removal due date {record.removal_due_date} is overdue and code still references the flag",
                        flag_key=key,
                        path=first.path,
                        line=first.line,
                        remediation=f"Remove '{key}' from code and complete its removal PR/Jira ticket.",
                    )
                )

            # Stale evaluation check (only when telemetry coverage is connected per Blueprint §13.1)
            if record.telemetry_coverage == "connected":
                if record.stale:
                    findings.append(
                        Finding(
                            rule_id="stale-or-expired-flag",
                            severity="error" if mode == "audit" else "warning",
                            message=f"{key}: flag is marked stale (no recent evaluations with connected telemetry)",
                            flag_key=key,
                            path=first.path,
                            line=first.line,
                            remediation=f"Remove unused flag '{key}' or confirm active rollout.",
                        )
                    )
                elif record.last_evaluated_at:
                    days_idle = (today - _d(record.last_evaluated_at)).days
                    if days_idle >= config.stale_days:
                        findings.append(
                            Finding(
                                rule_id="stale-or-expired-flag",
                                severity="error" if mode == "audit" else "warning",
                                message=(
                                    f"{key}: stale flag — last evaluated {record.last_evaluated_at} "
                                    f"({days_idle}d ago, threshold {config.stale_days}d)"
                                ),
                                flag_key=key,
                                path=first.path,
                                line=first.line,
                                remediation=f"Clean up stale flag '{key}' or document why it remains active.",
                            )
                        )

        # Enablement and removal link checks (Jira issue OR GitHub/Bitbucket PR)
        if config.require_enablement_link and not is_perm:
            if not _has_valid_link(record, "enablement"):
                findings.append(
                    Finding(
                        rule_id="missing-enablement-link",
                        severity="error",
                        message=f"{key}: missing enablement link (Jira issue or GitHub/Bitbucket PR)",
                        flag_key=key,
                        path=first.path,
                        line=first.line,
                        remediation=f"Attach a Jira issue or GitHub/Bitbucket PR link with purpose='enablement' to '{key}'.",
                    )
                )

        if config.require_removal_link and not is_perm:
            if not _has_valid_link(record, "removal"):
                findings.append(
                    Finding(
                        rule_id="missing-removal-link",
                        severity="error",
                        message=f"{key}: missing removal link (Jira issue or GitHub/Bitbucket PR)",
                        flag_key=key,
                        path=first.path,
                        line=first.line,
                        remediation=f"Attach a Jira issue or GitHub/Bitbucket PR link with purpose='removal' to '{key}'.",
                    )
                )

    # 3. Audit mode: catalog-level checks (orphaned flags with zero code refs & misclassified permanent flags)
    if mode == "audit":
        for key in sorted(catalog):
            record = catalog[key]
            # Scope catalog checks to this repo's declared flag sets if configured
            if config.flag_sets and record.flag_sets:
                if not any(fs in config.flag_sets for fs in record.flag_sets):
                    continue

            if key not in references:
                # Check misclassified permanent flag even if currently unreferenced
                misclass_msg = _is_permanent_misclassified_as_release(record, config, today)
                if misclass_msg:
                    findings.append(
                        Finding(
                            rule_id="permanent-misclassified-as-release",
                            severity="error",
                            message=misclass_msg,
                            flag_key=key,
                            remediation="Reclassify the flag as 'permanent' or 'ops' in Toggle.",
                        )
                    )

                if record.lifecycle_state not in ("proposed", "archived", "removed"):
                    findings.append(
                        Finding(
                            rule_id="orphaned-flag",
                            severity="error",
                            message=(
                                f"{key}: orphaned flag — active in Toggle (state='{record.lifecycle_state}') "
                                "with zero code references in this repository"
                            ),
                            flag_key=key,
                            remediation=f"Archive '{key}' in Toggle if fully removed, or verify it belongs to another flag set.",
                        )
                    )

    return findings


def check_reserved_context_violations(
    violations: list[ReservedContextViolation],
) -> list[Finding]:
    """Convert ADR-0030 reserved evaluation context key violations into error Findings."""
    findings: list[Finding] = []
    for v in violations:
        findings.append(
            Finding(
                rule_id="reserved-context-key",
                severity="error",
                message=(
                    f"Application code sets reserved evaluation context key {v.key!r} at "
                    f"{v.path}:{v.line} ({v.language}); Toggle strips 'toggle', 'toggle.*', "
                    "and 'gofeatureflag.currentDateTime' at ingress per ADR-0030"
                ),
                flag_key="",
                path=v.path,
                line=v.line,
                remediation=(
                    "Remove caller-supplied reserved keys ('toggle', 'toggle.*', "
                    "'gofeatureflag.currentDateTime') and pass business subject attributes "
                    "(e.g., tenantId, userId, emailHash) so Toggle evaluates segments server-side."
                ),
            )
        )
    return findings


def check_client_key_leaks(
    violations: list[ClientKeyLeakViolation],
) -> list[Finding]:
    """Convert ADR-0031 non-client Toggle key leaks in C++ desktop code into error Findings."""
    findings: list[Finding] = []
    for v in violations:
        findings.append(
            Finding(
                rule_id="desktop-client-key-leak",
                severity="error",
                message=(
                    f"Privileged Toggle API key ({v.key_prefix}*) embedded in C++ desktop source "
                    f"at {v.path}:{v.line}; native desktop binaries must ONLY use publishable "
                    "tgl_client_* keys (ADR-0031)"
                ),
                flag_key="",
                path=v.path,
                line=v.line,
                remediation=(
                    "Replace the privileged key with a publishable Client Key (tgl_client_<env>_...) "
                    "and authenticate desktop users with Mode A OIDC Bearer JWT or Mode B "
                    "X-Toggle-Context-Token from your backend."
                ),
            )
        )
    return findings


def check_segment_references(
    *,
    config: ToggleRepoConfig,
    catalog: dict[str, FlagRecord] | None = None,
    references: dict[str, list[CodeReference]] | None = None,
    manifest_segments: dict[str, SegmentRecord] | None = None,
    config_path: str = ".toggle.yaml",
) -> list[Finding]:
    """Validate segment keys declared in `.toggle.yaml` and referenced by catalog flags."""
    findings: list[Finding] = []
    has_segment_catalog = manifest_segments is not None
    declared_segments = manifest_segments or {}
    allowed_segments = set(config.segments)

    # 1. Validate segment keys listed in .toggle.yaml
    for seg_key in config.segments:
        if not SEGMENT_KEY.match(seg_key):
            findings.append(
                Finding(
                    rule_id="invalid-segment-key",
                    severity="error",
                    message=(
                        f"Segment key {seg_key!r} in {config_path} is invalid; "
                        "must match ^[a-z][a-z0-9_-]{1,127}$"
                    ),
                    flag_key=seg_key,
                    path=config_path,
                    line=1,
                    remediation="Rename the segment key to lowercase alphanumeric with '-' or '_'.",
                )
            )
            continue
        if has_segment_catalog:
            seg = declared_segments.get(seg_key)
            if seg is None:
                findings.append(
                    Finding(
                        rule_id="undeclared-segment",
                        severity="error",
                        message=f"Segment {seg_key!r} declared in {config_path} does not exist in the Toggle segment catalog",
                        flag_key=seg_key,
                        path=config_path,
                        line=1,
                        remediation=f"Create segment {seg_key!r} in Toggle or remove it from {config_path}.",
                    )
                )
            elif seg.status in ("archived", "removed"):
                findings.append(
                    Finding(
                        rule_id="archived-segment",
                        severity="error",
                        message=f"Segment {seg_key!r} in {config_path} is '{seg.status}' and must not be referenced",
                        flag_key=seg_key,
                        path=config_path,
                        line=1,
                        remediation=f"Remove archived segment {seg_key!r} from {config_path}.",
                    )
                )

    # 2. Validate segment declarations inside manifest
    for seg_key, seg in sorted(declared_segments.items()):
        if not SEGMENT_KEY.match(seg_key):
            findings.append(
                Finding(
                    rule_id="invalid-segment-key",
                    severity="error",
                    message=(
                        f"Segment key {seg_key!r} in manifest is invalid; "
                        "must match ^[a-z][a-z0-9_-]{1,127}$"
                    ),
                    flag_key=seg_key,
                    remediation="Rename the segment key to lowercase alphanumeric with '-' or '_'.",
                )
            )

    # 3. Validate segment references on flags used by this repository
    if catalog:
        refs_map = references or {}
        scope_to_repo = bool(refs_map) or bool(config.flag_sets)
        for flag_key, record in sorted(catalog.items()):
            if not record.segments:
                continue
            if scope_to_repo:
                in_refs = flag_key in refs_map
                in_flag_set = bool(
                    config.flag_sets
                    and record.flag_sets
                    and any(fs in config.flag_sets for fs in record.flag_sets)
                )
                if not in_refs and not in_flag_set:
                    continue
            first_ref = refs_map.get(flag_key, [None])[0]
            ref_path = first_ref.path if first_ref is not None else config_path
            ref_line = first_ref.line if first_ref is not None else 1
            for seg_key in record.segments:
                if not SEGMENT_KEY.match(seg_key):
                    findings.append(
                        Finding(
                            rule_id="invalid-segment-key",
                            severity="error",
                            message=f"{flag_key}: references invalid segment key {seg_key!r}",
                            flag_key=flag_key,
                            path=ref_path,
                            line=ref_line,
                            remediation="Use a valid lowercase segment key matching ^[a-z][a-z0-9_-]{1,127}$.",
                        )
                    )
                    continue
                if has_segment_catalog:
                    seg = declared_segments.get(seg_key)
                    if seg is None:
                        findings.append(
                            Finding(
                                rule_id="undeclared-segment",
                                severity="error",
                                message=f"{flag_key}: references undeclared segment {seg_key!r}",
                                flag_key=flag_key,
                                path=ref_path,
                                line=ref_line,
                                remediation=f"Declare segment {seg_key!r} in the Toggle segment catalog.",
                            )
                        )
                    elif seg.status in ("archived", "removed"):
                        findings.append(
                            Finding(
                                rule_id="archived-segment",
                                severity="error",
                                message=f"{flag_key}: references {seg.status} segment {seg_key!r}",
                                flag_key=flag_key,
                                path=ref_path,
                                line=ref_line,
                                remediation=f"Remove reference to {seg.status} segment {seg_key!r} from flag '{flag_key}'.",
                            )
                        )
                if allowed_segments and seg_key not in allowed_segments:
                    findings.append(
                        Finding(
                            rule_id="segment-not-allowed",
                            severity="error",
                            message=(
                                f"{flag_key}: references segment {seg_key!r} which is not listed "
                                f"in this repo's {config_path} segments allow-list {sorted(allowed_segments)}"
                            ),
                            flag_key=flag_key,
                            path=ref_path,
                            line=ref_line,
                            remediation=f"Add {seg_key!r} to {config_path} `segments:` or decouple '{flag_key}' from it.",
                        )
                    )

    return findings
