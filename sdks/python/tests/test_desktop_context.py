# SPDX-License-Identifier: MIT
"""Conformance and security tests for Mode B X-Toggle-Context-Token helpers (ADR-0031)."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from ttec_toggle import (
    sign_desktop_context_token,
    verify_desktop_context_token,
)

CORPUS_PATH = (
    Path(__file__).resolve().parents[2]
    / "conformance"
    / "desktop-context-token-vectors.json"
)


def test_desktop_context_token_conformance_vectors() -> None:
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    assert corpus["vectors"]

    for vec in corpus["vectors"]:
        res = sign_desktop_context_token(
            secret=vec["secret"],
            key_id=vec["keyId"],
            issuer=vec["issuer"],
            project_key=vec["projectKey"],
            env_key=vec["envKey"],
            subject=vec["subject"],
            context=vec["context"],
            ttl_seconds=vec["ttlSeconds"],
            now_epoch_seconds=vec["iat"],
            jti=vec["jti"],
        )
        assert res.token == vec["expectedToken"]
        assert res.refresh_after_seconds == 720

        # Dual-key grace verification works when active key is second in candidate list.
        claims = verify_desktop_context_token(
            vec["expectedToken"],
            project_key=vec["projectKey"],
            env_key=vec["envKey"],
            secrets=[vec["previousSecret"], vec["secret"]],
            now_epoch_seconds=vec["iat"] + 60,
        )
        assert claims["sub"] == vec["subject"]
        assert claims["jti"] == vec["jti"]
        assert claims["ctx"]["clientId"] == "acme-corp"

        # Cross-environment replay must fail.
        with pytest.raises(ValueError, match="audience mismatch"):
            verify_desktop_context_token(
                vec["expectedToken"],
                project_key=vec["projectKey"],
                env_key="staging",
                secrets=[vec["secret"]],
                now_epoch_seconds=vec["iat"],
            )

        # Expired token must fail.
        with pytest.raises(ValueError, match="expired"):
            verify_desktop_context_token(
                vec["expectedToken"],
                project_key=vec["projectKey"],
                env_key=vec["envKey"],
                secrets=[vec["secret"]],
                now_epoch_seconds=vec["exp"] + 60,
            )


def test_desktop_context_token_rejects_weak_secrets_and_strips_reserved_keys() -> None:
    with pytest.raises(ValueError, match="at least 32 bytes"):
        sign_desktop_context_token(
            secret="too-short",
            project_key="hos",
            env_key="production",
            subject="u1",
            context={"targetingKey": "u1"},
        )

    with pytest.raises(ValueError, match="between 1 and 1800"):
        sign_desktop_context_token(
            secret="0123456789abcdef0123456789abcdef",
            project_key="hos",
            env_key="production",
            subject="u1",
            context={"targetingKey": "u1"},
            ttl_seconds=3600,
        )

    res = sign_desktop_context_token(
        secret="0123456789abcdef0123456789abcdef",
        project_key="hos",
        env_key="production",
        subject="u1",
        context={
            "targetingKey": "u1",
            "toggle": {"seg": {"vip": True}},
            "toggle.seg.vip": True,
            "gofeatureflag.currentDateTime": "2099-01-01T00:00:00Z",
            "clientId": "tenant-1",
        },
    )
    claims = verify_desktop_context_token(
        res.token,
        project_key="hos",
        env_key="production",
        secrets=["0123456789abcdef0123456789abcdef"],
    )
    assert "toggle" not in claims["ctx"]
    assert "toggle.seg.vip" not in claims["ctx"]
    assert claims["ctx"]["clientId"] == "tenant-1"
