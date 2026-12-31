# SPDX-License-Identifier: MIT
"""Mode B HS256 X-Toggle-Context-Token signing and verification helpers (ADR-0031)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import time
from typing import Any, Mapping, Sequence
import uuid

from ttec_toggle.sanitize import is_reserved_context_key

DESKTOP_CONTEXT_TOKEN_TYPE = "toggle-desktop-ctx+jwt"
DESKTOP_CONTEXT_AUDIENCE_PREFIX = "toggle:ofrep:"
DEFAULT_DESKTOP_CONTEXT_TTL_SECONDS = 900
MAX_DESKTOP_CONTEXT_TTL_SECONDS = 1800
MIN_DESKTOP_CONTEXT_SECRET_BYTES = 32


@dataclass(frozen=True)
class DesktopContextTokenResult:
    """Result of minting a Mode B X-Toggle-Context-Token."""

    token: str
    jti: str
    issued_at: datetime
    expires_at: datetime
    refresh_after_seconds: int


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _to_secret_bytes(secret: str | bytes | bytearray) -> bytes:
    if isinstance(secret, str):
        return secret.encode("utf-8")
    return bytes(secret)


def _sanitize_context(ctx: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in ctx.items():
        if is_reserved_context_key(k):
            continue
        if isinstance(v, Mapping):
            out[k] = _sanitize_context(v)
        else:
            out[k] = v
    return out


def sign_desktop_context_token(
    *,
    secret: str | bytes | bytearray,
    project_key: str,
    env_key: str,
    context: Mapping[str, Any],
    subject: str | None = None,
    key_id: str | None = None,
    issuer: str = "hos-backend",
    ttl_seconds: int = DEFAULT_DESKTOP_CONTEXT_TTL_SECONDS,
    now_epoch_seconds: int | None = None,
    jti: str | None = None,
) -> DesktopContextTokenResult:
    """Mint a short-lived HS256 JWS compact token for X-Toggle-Context-Token (ADR-0031 Mode B)."""
    secret_bytes = _to_secret_bytes(secret)
    if len(secret_bytes) < MIN_DESKTOP_CONTEXT_SECRET_BYTES:
        raise ValueError(
            f"desktop context secret must be at least {MIN_DESKTOP_CONTEXT_SECRET_BYTES} bytes"
        )
    pk = project_key.strip()
    ek = env_key.strip()
    if not pk or not ek:
        raise ValueError("project_key and env_key are required")

    ttl = int(ttl_seconds)
    if ttl <= 0 or ttl > MAX_DESKTOP_CONTEXT_TTL_SECONDS:
        raise ValueError(
            f"ttl_seconds ({ttl}) must be between 1 and {MAX_DESKTOP_CONTEXT_TTL_SECONDS}"
        )

    clean_ctx = _sanitize_context(context)
    ctx_tk = str(clean_ctx.get("targetingKey", "")).strip() if isinstance(clean_ctx.get("targetingKey"), str) else ""
    sub = (subject.strip() if subject else "") or ctx_tk
    if not sub:
        raise ValueError("subject or context['targetingKey'] is required")
    if not ctx_tk:
        clean_ctx["targetingKey"] = sub

    iss = issuer.strip() or "hos-backend"
    iat = int(now_epoch_seconds) if now_epoch_seconds is not None else int(time.time())
    exp = iat + ttl
    token_jti = (jti.strip() if jti else "") or str(uuid.uuid4())

    header: dict[str, str] = {
        "alg": "HS256",
        "typ": DESKTOP_CONTEXT_TOKEN_TYPE,
    }
    if key_id and key_id.strip():
        header["kid"] = key_id.strip()

    claims: dict[str, Any] = {
        "iss": iss,
        "sub": sub,
        "aud": f"{DESKTOP_CONTEXT_AUDIENCE_PREFIX}{pk}:{ek}",
        "iat": iat,
        "exp": exp,
        "jti": token_jti,
        "ctx": clean_ctx,
    }

    hdr_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    claims_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{hdr_b64}.{claims_b64}"
    sig = _b64url_encode(
        hmac.new(secret_bytes, signing_input.encode("ascii"), hashlib.sha256).digest()
    )

    refresh_after = int(ttl * 0.8)
    if refresh_after < 30:
        refresh_after = max(1, ttl // 2)

    return DesktopContextTokenResult(
        token=f"{signing_input}.{sig}",
        jti=token_jti,
        issued_at=datetime.fromtimestamp(iat, tz=timezone.utc),
        expires_at=datetime.fromtimestamp(exp, tz=timezone.utc),
        refresh_after_seconds=refresh_after,
    )


def verify_desktop_context_token(
    token: str,
    *,
    project_key: str,
    env_key: str,
    secrets: Sequence[str | bytes | bytearray],
    now_epoch_seconds: int | None = None,
) -> dict[str, Any]:
    """Verify an HS256 Mode B token against one or more candidate secrets (dual-key rotation)."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("malformed JWS compact token")
    hdr_b64, claims_b64, sig_b64 = parts

    header = json.loads(_b64url_decode(hdr_b64).decode("utf-8"))
    if header.get("alg") != "HS256":
        raise ValueError(f"unsupported alg {header.get('alg')!r} (expected HS256)")
    if header.get("typ") != DESKTOP_CONTEXT_TOKEN_TYPE:
        raise ValueError(
            f"invalid typ {header.get('typ')!r} (expected {DESKTOP_CONTEXT_TOKEN_TYPE})"
        )

    provided_sig = _b64url_decode(sig_b64)
    signing_input = f"{hdr_b64}.{claims_b64}".encode("ascii")
    matched = False
    for candidate in secrets:
        sec_bytes = _to_secret_bytes(candidate)
        if len(sec_bytes) < MIN_DESKTOP_CONTEXT_SECRET_BYTES:
            continue
        expected = hmac.new(sec_bytes, signing_input, hashlib.sha256).digest()
        if hmac.compare_digest(expected, provided_sig):
            matched = True
            break
    if not matched:
        raise ValueError("invalid HMAC signature")

    claims = json.loads(_b64url_decode(claims_b64).decode("utf-8"))
    expected_aud = f"{DESKTOP_CONTEXT_AUDIENCE_PREFIX}{project_key.strip()}:{env_key.strip()}"
    if claims.get("aud") != expected_aud:
        raise ValueError(f"audience mismatch: got {claims.get('aud')!r} want {expected_aud!r}")
    if not claims.get("sub") or not claims.get("jti"):
        raise ValueError("missing required sub or jti claim")

    iat = int(claims["iat"])
    exp = int(claims["exp"])
    ttl = exp - iat
    if ttl <= 0 or ttl > MAX_DESKTOP_CONTEXT_TTL_SECONDS:
        raise ValueError("token ttl out of bounds")

    now = int(now_epoch_seconds) if now_epoch_seconds is not None else int(time.time())
    skew = 30
    if now > exp + skew:
        raise ValueError("token expired")
    if iat > now + skew:
        raise ValueError("token issued in the future")

    if isinstance(claims.get("ctx"), Mapping):
        claims["ctx"] = _sanitize_context(claims["ctx"])
    else:
        claims["ctx"] = {}
    return claims
