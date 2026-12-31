"""Configuration loader for per-repository .toggle.yaml files."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import yaml


@dataclass
class ToggleRepoConfig:
    project: str = ""
    flag_sets: list[str] = field(default_factory=list)
    segments: list[str] = field(default_factory=list)
    manifest: str = ""
    exclude: list[str] = field(default_factory=list)
    extra_call_patterns: list[str] = field(default_factory=list)
    jira_projects: list[str] = field(default_factory=list)
    require_enablement_link: bool = True
    require_removal_link: bool = True
    check_go_mod: bool = True
    check_reserved_context: bool = True
    stale_days: int = 30
    permanent_age_threshold_days: int = 180
    exception_max_days: int = 14
    ops_review_months: int = 3
    key_schemes: list[str] = field(default_factory=lambda: ["jira", "pr", "ops"])


def load_repo_config(root: str | Path, config_path: str | Path | None = None) -> ToggleRepoConfig:
    """Load .toggle.yaml from config_path or repository root if present."""
    path = Path(config_path) if config_path else Path(root) / ".toggle.yaml"
    if not path.is_file():
        return ToggleRepoConfig()

    with path.open("r", encoding="utf-8") as fh:
        raw: Any = yaml.safe_load(fh) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid .toggle.yaml at {path}: expected a YAML mapping")

    policy = raw.get("policy") or {}
    if not isinstance(policy, dict):
        policy = {}

    return ToggleRepoConfig(
        project=str(raw.get("project", "") or ""),
        flag_sets=[str(x) for x in (raw.get("flagSets") or raw.get("flag_sets") or [])],
        segments=[str(x) for x in (raw.get("segments") or [])],
        manifest=str(raw.get("manifest", "") or ""),
        exclude=[str(x) for x in (raw.get("exclude") or [])],
        extra_call_patterns=[
            str(x) for x in (raw.get("extraCallPatterns") or raw.get("extra_call_patterns") or [])
        ],
        jira_projects=[str(x) for x in (raw.get("jiraProjects") or raw.get("jira_projects") or [])],
        require_enablement_link=bool(policy.get("requireEnablementLink", True)),
        require_removal_link=bool(policy.get("requireRemovalLink", True)),
        check_go_mod=bool(policy.get("checkGoMod", raw.get("checkGoMod", True))),
        check_reserved_context=bool(
            policy.get("checkReservedContext", raw.get("checkReservedContext", True))
        ),
        stale_days=int(policy.get("staleDays", 30)),
        permanent_age_threshold_days=int(policy.get("permanentAgeThresholdDays", 180)),
        exception_max_days=int(policy.get("exceptionMaxDays", 14)),
        ops_review_months=int(policy.get("opsReviewMonths", 3)),
        key_schemes=[str(x) for x in (policy.get("keySchemes") or ["jira", "pr", "ops"])],
    )
