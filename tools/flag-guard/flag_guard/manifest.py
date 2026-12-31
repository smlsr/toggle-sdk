"""Local YAML/JSON flag manifest and legacy registry.yaml loader."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
import yaml

from .models import FlagLink, FlagRecord, SegmentRecord


def normalize_flag_record(raw: dict[str, Any], key_override: str | None = None) -> FlagRecord:
    """Normalize a Toggle API or local YAML/JSON manifest flag object into FlagRecord."""
    key = str(key_override or raw.get("key") or raw.get("flagKey") or "").strip()
    if not key:
        raise ValueError("Flag entry is missing 'key'")

    kind = str(raw.get("kind") or raw.get("type") or "release").strip().lower()
    permanent = bool(raw.get("permanent", kind in ("permanent", "ops")))
    lifecycle_state = str(
        raw.get("lifecycleState") or raw.get("lifecycle_state") or raw.get("status") or "created"
    ).strip().lower()

    raw_flag_sets = raw.get("flagSets") or raw.get("flag_sets") or []
    if isinstance(raw_flag_sets, str):
        raw_flag_sets = [raw_flag_sets]
    flag_sets = tuple(str(fs) for fs in raw_flag_sets)

    browser_visible = bool(raw.get("browserVisible", raw.get("browser_visible", False)))
    value_type = str(raw.get("valueType") or raw.get("value_type") or "boolean").strip().lower()

    has_safe = "safeVariationValue" in raw or "safe_variation_value" in raw or "safeDefault" in raw
    if "safeVariationValue" in raw:
        safe_val = raw["safeVariationValue"]
    elif "safe_variation_value" in raw:
        safe_val = raw["safe_variation_value"]
    elif "safeDefault" in raw:
        safe_val = raw["safeDefault"]
    else:
        safe_val = None

    raw_links = raw.get("links") or []
    links: list[FlagLink] = []
    if isinstance(raw_links, list):
        for item in raw_links:
            if not isinstance(item, dict):
                continue
            links.append(
                FlagLink(
                    purpose=str(item.get("purpose") or "related").strip().lower(),
                    provider=str(item.get("provider") or "url").strip().lower(),
                    ref=str(item.get("ref") or item.get("key") or item.get("id") or item.get("url") or "").strip(),
                    url=str(item.get("url") or "").strip(),
                    status=str(item.get("status") or "unknown").strip().lower(),
                    due_date=_opt_str(item.get("dueDate") or item.get("due_date")),
                )
            )
    elif isinstance(raw_links, dict):
        for purpose in ("enablement", "removal", "related"):
            val = raw_links.get(purpose)
            if isinstance(val, dict):
                links.append(
                    FlagLink(
                        purpose=purpose,
                        provider=str(val.get("provider") or _infer_provider(str(val.get("url") or val.get("ref") or ""))).lower(),
                        ref=str(val.get("ref") or val.get("key") or val.get("url") or "").strip(),
                        url=str(val.get("url") or "").strip(),
                        status=str(val.get("status") or "unknown").strip().lower(),
                        due_date=_opt_str(val.get("dueDate") or val.get("due_date")),
                    )
                )
            elif isinstance(val, str) and val.strip():
                links.append(
                    FlagLink(
                        purpose=purpose,
                        provider=_infer_provider(val.strip()),
                        ref=val.strip(),
                        url=val.strip() if val.strip().startswith("http") else "",
                        status="open",
                    )
                )

    # Support legacy shorthand fields on manifest entries
    if raw.get("enablementLink") and not any(l.purpose == "enablement" for l in links):
        ref = str(raw["enablementLink"]).strip()
        links.append(FlagLink(purpose="enablement", provider=_infer_provider(ref), ref=ref, url=ref if ref.startswith("http") else ""))
    if raw.get("removalLink") and not any(l.purpose == "removal" for l in links):
        ref = str(raw["removalLink"]).strip()
        links.append(FlagLink(purpose="removal", provider=_infer_provider(ref), ref=ref, url=ref if ref.startswith("http") else ""))
    if raw.get("removalTicket") and not any(l.purpose == "removal" for l in links):
        ref = str(raw["removalTicket"]).strip()
        links.append(FlagLink(purpose="removal", provider="jira", ref=ref))

    raw_tags = raw.get("tags") or []
    tags = tuple(str(t).strip().lower() for t in raw_tags) if isinstance(raw_tags, list) else ()

    raw_segments = raw.get("segments") or []
    if isinstance(raw_segments, str):
        raw_segments = [raw_segments]
    segments = (
        tuple(str(s).strip() for s in raw_segments if str(s).strip())
        if isinstance(raw_segments, list)
        else ()
    )

    return FlagRecord(
        key=key,
        name=str(raw.get("name") or ""),
        kind=kind,
        permanent=permanent,
        lifecycle_state=lifecycle_state,
        flag_sets=flag_sets,
        browser_visible=browser_visible,
        value_type=value_type,
        safe_variation_value=safe_val,
        has_safe_variation=has_safe,
        created_at=_opt_str(raw.get("createdAt") or raw.get("created_at")),
        full_rollout_at=_opt_str(raw.get("fullRolloutAt") or raw.get("full_rollout_at")),
        removal_due_date=_opt_str(
            raw.get("removalDueDate") or raw.get("removal_due_date") or raw.get("dueDate")
        ),
        expires_at=_opt_str(raw.get("expiresAt") or raw.get("expires_at") or raw.get("expires")),
        review_due_date=_opt_str(
            raw.get("reviewDueDate") or raw.get("review_due_date") or raw.get("review")
        ),
        last_evaluated_at=_opt_str(raw.get("lastEvaluatedAt") or raw.get("last_evaluated_at")),
        telemetry_coverage=str(
            raw.get("telemetryCoverage") or raw.get("telemetry_coverage") or "connected"
        ).strip().lower(),
        stale=bool(raw.get("stale", False)),
        never_expires=bool(raw.get("neverExpires", raw.get("never_expires", False))),
        owner=str(raw.get("owner") or ""),
        tags=tags,
        links=tuple(links),
        segments=segments,
    )


def _opt_str(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    return s if s else None


def _infer_provider(ref: str) -> str:
    low = ref.lower()
    if "github.com" in low or "/pull/" in low:
        return "github"
    if "bitbucket.org" in low or "/pull-requests/" in low:
        return "bitbucket"
    if "atlassian.net" in low or (len(ref) >= 3 and "-" in ref and ref.split("-", 1)[0].isupper()):
        return "jira"
    return "url"


def load_manifest_file(path: str | Path) -> dict[str, FlagRecord]:
    """Load a local YAML or JSON flag manifest into {flag_key: FlagRecord}."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {file_path}")

    raw_text = file_path.read_text(encoding="utf-8")
    if file_path.suffix.lower() == ".json":
        data = json.loads(raw_text)
    else:
        data = yaml.safe_load(raw_text)

    if data is None:
        return {}

    records: dict[str, FlagRecord] = {}
    if isinstance(data, list):
        for entry in data:
            if isinstance(entry, dict):
                rec = normalize_flag_record(entry)
                records[rec.key] = rec
        return records

    if isinstance(data, dict):
        flags_section = data.get("flags")
        if isinstance(flags_section, list):
            for entry in flags_section:
                if isinstance(entry, dict):
                    rec = normalize_flag_record(entry)
                    records[rec.key] = rec
        elif isinstance(flags_section, dict):
            for key, entry in flags_section.items():
                if isinstance(entry, dict):
                    rec = normalize_flag_record(entry, key_override=str(key))
                    records[rec.key] = rec
        # Also ingest registry-style exceptions and ops if present
        for exc in data.get("exceptions") or []:
            if isinstance(exc, dict) and exc.get("key"):
                merged = dict(exc)
                merged.setdefault("kind", "exception")
                merged.setdefault("permanent", False)
                rec = normalize_flag_record(merged)
                records.setdefault(rec.key, rec)
        for op in data.get("ops") or []:
            if isinstance(op, dict) and op.get("key"):
                merged = dict(op)
                merged.setdefault("kind", "ops")
                merged.setdefault("permanent", True)
                rec = normalize_flag_record(merged)
                records.setdefault(rec.key, rec)
        return records

    raise ValueError(f"Unsupported manifest structure in {file_path}")


def load_manifest_segments(path: str | Path) -> dict[str, SegmentRecord]:
    """Load optional top-level `segments` declarations from a YAML/JSON flag manifest."""
    file_path = Path(path)
    if not file_path.is_file():
        return {}
    raw_text = file_path.read_text(encoding="utf-8")
    data = json.loads(raw_text) if file_path.suffix.lower() == ".json" else yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        return {}
    seg_section = data.get("segments")
    out: dict[str, SegmentRecord] = {}
    if isinstance(seg_section, list):
        for entry in seg_section:
            if isinstance(entry, str) and entry.strip():
                key = entry.strip()
                out[key] = SegmentRecord(key=key)
            elif isinstance(entry, dict):
                key = str(entry.get("key") or entry.get("segmentKey") or "").strip()
                if not key:
                    continue
                attrs = tuple(
                    str(a).strip()
                    for a in (entry.get("subjectAttributes") or entry.get("subject_attributes") or [])
                    if str(a).strip()
                )
                out[key] = SegmentRecord(
                    key=key,
                    tier=str(entry.get("tier") or "standard").strip().lower(),
                    slot=str(entry.get("slot") or "").strip(),
                    subject_attributes=attrs,
                    status=str(entry.get("status") or "active").strip().lower(),
                )
    elif isinstance(seg_section, dict):
        for k, entry in seg_section.items():
            key = str(k).strip()
            if not key:
                continue
            if isinstance(entry, dict):
                attrs = tuple(
                    str(a).strip()
                    for a in (entry.get("subjectAttributes") or entry.get("subject_attributes") or [])
                    if str(a).strip()
                )
                out[key] = SegmentRecord(
                    key=key,
                    tier=str(entry.get("tier") or "standard").strip().lower(),
                    slot=str(entry.get("slot") or "").strip(),
                    subject_attributes=attrs,
                    status=str(entry.get("status") or "active").strip().lower(),
                )
            else:
                out[key] = SegmentRecord(key=key)
    return out


def load_registry_file(path: str | Path) -> dict[str, Any]:
    """Load legacy flags/registry.yaml safely with closed file handle."""
    file_path = Path(path)
    if not file_path.is_file():
        return {}
    with file_path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}
