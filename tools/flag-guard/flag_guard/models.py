"""Typed domain models for flag-guard v2."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal["error", "warning", "info"]
LinkPurpose = Literal["enablement", "removal", "related"]
LinkProvider = Literal["jira", "github", "bitbucket", "url"]
FlagKind = Literal["release", "permanent", "ops", "exception", "experiment", "permission"]


@dataclass(frozen=True)
class CodeReference:
    key: str
    path: str
    line: int
    language: str
    call_expression: str = ""
    default_value: Any = None
    has_default: bool = False
    is_allow_list: bool = False


@dataclass(frozen=True)
class UnscannableCall:
    path: str
    line: int
    language: str
    expression: str


@dataclass(frozen=True)
class ReservedContextViolation:
    path: str
    line: int
    language: str
    key: str
    expression: str
    block_start_line: int | None = None


@dataclass(frozen=True)
class ClientKeyLeakViolation:
    path: str
    line: int
    language: str
    key_prefix: str
    expression: str


@dataclass(frozen=True)
class SegmentRecord:
    key: str
    tier: str = "standard"
    slot: str = ""
    subject_attributes: tuple[str, ...] = ()
    status: str = "active"


@dataclass(frozen=True)
class FlagLink:
    purpose: str
    provider: str
    ref: str
    url: str = ""
    status: str = "unknown"
    due_date: str | None = None


@dataclass(frozen=True)
class FlagRecord:
    key: str
    name: str = ""
    kind: str = "release"
    permanent: bool = False
    lifecycle_state: str = "created"
    flag_sets: tuple[str, ...] = ()
    browser_visible: bool = False
    value_type: str = "boolean"
    safe_variation_value: Any = None
    has_safe_variation: bool = False
    created_at: str | None = None
    full_rollout_at: str | None = None
    removal_due_date: str | None = None
    expires_at: str | None = None
    review_due_date: str | None = None
    last_evaluated_at: str | None = None
    telemetry_coverage: str = "connected"
    stale: bool = False
    never_expires: bool = False
    owner: str = ""
    tags: tuple[str, ...] = ()
    links: tuple[FlagLink, ...] = ()
    segments: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    flag_key: str = ""
    path: str = ""
    line: int = 1
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "flag_key": self.flag_key,
            "path": self.path,
            "line": self.line,
            "remediation": self.remediation,
        }


@dataclass
class ScanSummary:
    references: dict[str, list[CodeReference]] = field(default_factory=dict)
    unscannable_calls: list[UnscannableCall] = field(default_factory=list)
    reserved_context_violations: list[ReservedContextViolation] = field(default_factory=list)
    client_key_leak_violations: list[ClientKeyLeakViolation] = field(default_factory=list)
    scanned_files: int = 0
    scanned_files_by_language: dict[str, int] = field(default_factory=dict)
    go_mod_files: list[str] = field(default_factory=list)


@dataclass
class GuardResult:
    mode: str
    source: str
    version: str
    findings: list[Finding]
    references: dict[str, list[CodeReference]]
    scanned_files: int
    scanned_files_by_language: dict[str, int] = field(default_factory=dict)
    go_mod_files: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checked_keys: list[str] = field(default_factory=list)
    duration_ms: float = 0.0

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    @property
    def passed(self) -> bool:
        return self.error_count == 0
