"""Evaluation context scopes and ContextVar transaction propagation."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Any, Iterator, Protocol


class Scope(Protocol):
    """Protocol implemented by typed Toggle evaluation scopes."""

    def targeting_key(self) -> str: ...

    def to_eval_context(self) -> dict[str, Any]: ...


_ACTIVE_SCOPE: contextvars.ContextVar[Scope | None] = contextvars.ContextVar(
    "ttec_toggle_active_scope", default=None
)


def hash_sensitive_value(value: str, pepper: str) -> str | None:
    """Compute a keyed HMAC-SHA256 truncated to 16 lowercase hex characters.

    Returns None when value or pepper is empty so sensitive attributes are
    omitted instead of hashed with an empty key (Blueprint §12.3).
    """
    v = value.strip()
    p = pepper.strip()
    if not v or not p:
        return None
    digest = hmac.new(p.encode("utf-8"), v.encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:16]


def _set_non_empty(attrs: dict[str, Any], key: str, value: str) -> None:
    trimmed = value.strip()
    if trimmed:
        attrs[key] = trimmed


@dataclass(frozen=True)
class HOSScope:
    """Verified evaluation context for HumanifyOS services (hos-admin, hos-quality)."""

    tenant_id: str = ""
    sub_tenant_id: str = ""
    lob_id: str = ""
    project_id: str = ""
    user_id: str = ""
    role: str = ""
    service: str = ""
    app_version: str = ""
    actor_id: str = ""  # Recorded in audit logs only, never sent as targeting attribute.

    def targeting_key(self) -> str:
        return self.tenant_id.strip()

    def to_eval_context(self) -> dict[str, Any]:
        attrs: dict[str, Any] = {}
        tk = self.targeting_key()
        if tk:
            attrs["targetingKey"] = tk
        _set_non_empty(attrs, "tenantId", self.tenant_id)
        _set_non_empty(attrs, "subTenantId", self.sub_tenant_id)
        _set_non_empty(attrs, "lobId", self.lob_id)
        _set_non_empty(attrs, "projectId", self.project_id)
        _set_non_empty(attrs, "userId", self.user_id)
        _set_non_empty(attrs, "role", self.role)
        _set_non_empty(attrs, "service", self.service)
        _set_non_empty(attrs, "appVersion", self.app_version)
        return attrs


@dataclass(frozen=True)
class ADDIScope:
    """Verified evaluation context for ADDI services (addi flag set).

    Raw directory_tn is never transmitted; it is HMAC-hashed using pepper.
    """

    tenant_id: str = ""
    sub_tenant_id: str = ""
    directory_tn: str = ""
    pepper: str = ""
    source_lang: str = ""
    target_lang: str = ""
    service: str = ""
    app_version: str = ""

    def targeting_key(self) -> str:
        return self.tenant_id.strip()

    @property
    def missing_pepper(self) -> bool:
        return bool(self.directory_tn.strip()) and not bool(self.pepper.strip())

    def to_eval_context(self) -> dict[str, Any]:
        attrs: dict[str, Any] = {}
        tk = self.targeting_key()
        if tk:
            attrs["targetingKey"] = tk
        _set_non_empty(attrs, "tenantId", self.tenant_id)
        _set_non_empty(attrs, "subTenantId", self.sub_tenant_id)
        hashed = hash_sensitive_value(self.directory_tn, self.pepper)
        if hashed is not None:
            attrs["directoryTnHash"] = hashed
        _set_non_empty(attrs, "sourceLang", self.source_lang)
        _set_non_empty(attrs, "targetLang", self.target_lang)
        _set_non_empty(attrs, "service", self.service)
        _set_non_empty(attrs, "appVersion", self.app_version)
        return attrs


@dataclass(frozen=True)
class EdgeScope:
    """Verified evaluation context for Local/Edge deployments."""

    tenant_id: str = ""
    site_id: str = ""
    service: str = ""
    app_version: str = ""

    def targeting_key(self) -> str:
        return self.tenant_id.strip()

    def to_eval_context(self) -> dict[str, Any]:
        attrs: dict[str, Any] = {}
        tk = self.targeting_key()
        if tk:
            attrs["targetingKey"] = tk
        _set_non_empty(attrs, "tenantId", self.tenant_id)
        _set_non_empty(attrs, "siteId", self.site_id)
        _set_non_empty(attrs, "service", self.service)
        _set_non_empty(attrs, "appVersion", self.app_version)
        return attrs


@dataclass(frozen=True)
class ProjectScope:
    """Generic evaluation context builder for any Toggle N-project schema."""

    project: str
    key: str
    attributes: dict[str, Any] = field(default_factory=dict)
    sensitive_raw: dict[str, str] = field(default_factory=dict)
    pepper: str = ""

    def targeting_key(self) -> str:
        return self.key.strip()

    def to_eval_context(self) -> dict[str, Any]:
        attrs: dict[str, Any] = {}
        tk = self.targeting_key()
        if tk:
            attrs["targetingKey"] = tk
        _set_non_empty(attrs, "project", self.project)
        for k, v in self.attributes.items():
            if isinstance(v, str):
                _set_non_empty(attrs, k, v)
            elif v is not None:
                attrs[k] = v
        for k, raw in self.sensitive_raw.items():
            hashed = hash_sensitive_value(raw, self.pepper)
            if hashed is not None:
                attrs[f"{k}Hash"] = hashed
        return attrs


@contextlib.contextmanager
def bind_scope(scope: Scope) -> Iterator[Scope]:
    """Bind a Scope to the active ContextVar for downstream flag evaluations."""
    token = _ACTIVE_SCOPE.set(scope)
    try:
        yield scope
    finally:
        _ACTIVE_SCOPE.reset(token)


def get_active_scope() -> Scope | None:
    """Return the Scope currently bound to this execution context, if any."""
    return _ACTIVE_SCOPE.get()
