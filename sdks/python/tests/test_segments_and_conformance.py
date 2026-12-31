# SPDX-License-Identifier: MIT
"""Big Segments, anti-spoofing, BFF snapshot, and shared golden conformance tests for ttec_toggle."""

from __future__ import annotations

import http.server
import json
import threading
import time
from pathlib import Path
from typing import Any

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader

from ttec_toggle import (
    BIG_SEGMENTS_STATUS_HEALTHY,
    BloomFilter,
    EvaluationMode,
    METRIC_SEGMENTS_LOOKUP_COUNT,
    METRIC_SEGMENTS_LOOKUP_DURATION,
    METRIC_SEGMENTS_REPLICA_LAG,
    METRIC_SEGMENTS_SPOOF_STRIPPED,
    METRIC_SEGMENTS_STATUS,
    SegmentReplica,
    bff_snapshot,
    canonicalize_subject_tuple,
    compute_big_segment_digest,
    create_wsgi_bff_snapshot_app,
    encode_sorted_digests_zstd,
    evaluate_query,
    init_flags,
    sanitize_evaluation_context,
    shutdown,
)

CORPUS_PATH = (
    Path(__file__).resolve().parents[2] / "conformance" / "segments-and-flags-corpus.json"
)


def test_anti_spoofing_in_local_and_ofrep_modes() -> None:
    raw_ctx: dict[str, Any] = {
        "targetingKey": "tnt_evil",
        "tenantId": "tnt_evil",
        "toggle": {"seg": {"s_vip0401a": True}},
        "toggle.seg.s_vip0401a": True,
        "TOGGLE.st": "ok",
        "gofeatureflag.currentDateTime": "2099-01-01T00:00:00Z",
        "gofeatureflag": {"currentDateTime": "2099-01-01T00:00:00Z", "keep": "yes"},
    }
    clean, stripped = sanitize_evaluation_context(raw_ctx)
    assert stripped == 5
    assert "toggle" not in clean
    assert "toggle.seg.s_vip0401a" not in clean
    assert "TOGGLE.st" not in clean
    assert "gofeatureflag.currentDateTime" not in clean
    assert clean["gofeatureflag"] == {"keep": "yes"}
    # Never mutates caller input.
    assert "toggle" in raw_ctx

    captured_ofrep_ctx: dict[str, Any] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                self.send_response(200)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            captured_ofrep_ctx.clear()
            captured_ofrep_ctx.update(body.get("context") or {})
            resp = json.dumps(
                {
                    "key": "vip-gate",
                    "value": False,
                    "variant": "off",
                    "reason": "DEFAULT",
                    "metadata": {
                        "version": "2.0.0",
                        "toggle.bigSegmentsStatus": BIG_SEGMENTS_STATUS_HEALTHY,
                    },
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(resp)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        reader = InMemoryMetricReader()
        mp = MeterProvider(metric_readers=[reader])
        client = init_flags(
            "py-ofrep-sec",
            endpoint=f"http://127.0.0.1:{port}",
            api_key="tgl_ofr_dev_key",
            mode=EvaluationMode.OFREP,
            meter_provider=mp,
        )
        try:
            details = client.get_boolean_details("vip-gate", False, raw_ctx)
            assert details.value is False
            assert details.big_segments_status == BIG_SEGMENTS_STATUS_HEALTHY
            assert "toggle" not in captured_ofrep_ctx
            assert "toggle.seg.s_vip0401a" not in captured_ofrep_ctx
            assert "gofeatureflag.currentDateTime" not in captured_ofrep_ctx
            assert client.provider.metrics.spoof_stripped_total == 5

            names = {
                m.name
                for rm in reader.get_metrics_data().resource_metrics
                for sm in rm.scope_metrics
                for m in sm.metrics
            }
            assert METRIC_SEGMENTS_SPOOF_STRIPPED in names
        finally:
            shutdown()
    finally:
        server.shutdown()
        server.server_close()


def test_segment_replica_manifest_chunks_delta_l2_cache_bloom_lookup_and_bff(
    tmp_path: Path,
) -> None:
    project_key = "humanify"
    env_key = "prod"
    pepper_vip = "pep_vip_py"
    pepper_huge = "pep_huge_py"

    tup_a, ok_a = canonicalize_subject_tuple(["tenantId"], {"tenantId": "tnt_a"})
    tup_b, ok_b = canonicalize_subject_tuple(["tenantId"], {"tenantId": "tnt_b"})
    tup_h, ok_h = canonicalize_subject_tuple(["tenantId"], {"tenantId": "tnt_huge"})
    assert ok_a and ok_b and ok_h

    vip_a = compute_big_segment_digest(pepper_vip, project_key, env_key, "vip_tenants", tup_a)
    vip_b = compute_big_segment_digest(pepper_vip, project_key, env_key, "vip_tenants", tup_b)
    huge_member = compute_big_segment_digest(pepper_huge, project_key, env_key, "huge_lookup", tup_h)

    bloom = BloomFilter(2048, 5)
    bloom.add(huge_member)
    chunk_bytes = encode_sorted_digests_zstd([vip_a])

    state_box = {"delta_epoch": 10, "lookup_calls": 0}

    class SegHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            if self.path == "/relay/v1/segments/manifest":
                manifest = {
                    "projectKey": project_key,
                    "envKey": env_key,
                    "epoch": 10,
                    "segments": [
                        {
                            "segmentKey": "vip_tenants",
                            "slot": "s_vip00001",
                            "mode": "replicated",
                            "generationId": "gen-10",
                            "pepperKey": pepper_vip,
                            "subjectAttributes": ["tenantId"],
                            "normalizers": {"tenantId": "exact"},
                            "chunkCount": 1,
                            "maxStalenessSeconds": 120,
                            "staleBehavior": "fail_closed",
                        },
                        {
                            "segmentKey": "huge_lookup",
                            "slot": "s_huge0001",
                            "mode": "lookup",
                            "generationId": "gen-10",
                            "pepperKey": pepper_huge,
                            "subjectAttributes": ["tenantId"],
                            "normalizers": {"tenantId": "exact"},
                            "maxStalenessSeconds": 120,
                            "staleBehavior": "fail_closed",
                            "bloom": bloom.to_descriptor(),
                        },
                    ],
                }
                raw = json.dumps(manifest).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("ETag", '"m-10"')
                self.end_headers()
                self.wfile.write(raw)
                return

            if self.path == "/relay/v1/segments/snapshot/vip_tenants/gen-10/chunk/0":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                self.wfile.write(chunk_bytes)
                return

            if self.path.startswith("/relay/v1/segments/delta"):
                if state_box["delta_epoch"] == 11:
                    delta = {
                        "epoch": 11,
                        "fromEpoch": 10,
                        "changes": [
                            {
                                "segmentKey": "vip_tenants",
                                "addDigests": [vip_b.hex()],
                            }
                        ],
                    }
                    raw = json.dumps(delta).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(304)
                self.end_headers()
                return

            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            if self.path == "/relay/v1/segments/lookup":
                state_box["lookup_calls"] += 1
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                member = body.get("digest") == huge_member.hex()
                raw = json.dumps({"member": member}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SegHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        reader = InMemoryMetricReader()
        mp = MeterProvider(metric_readers=[reader])
        cache_dir = str(tmp_path / "l2cache")

        replica = SegmentReplica(
            endpoint=f"http://127.0.0.1:{port}",
            api_key="tgl_sdk_dev_key",
            cache_dir=cache_dir,
            poll_interval_seconds=60.0,
        )
        replica.start()
        assert replica.epoch == 10

        flags: dict[str, dict[str, Any]] = {
            "vip-bool": {
                "variations": {"on": True, "off": False},
                "targeting": [{"query": "(toggle.seg.s_vip00001 eq true)", "variation": "on"}],
                "defaultRule": {"variation": "off"},
            },
            "huge-bool": {
                "variations": {"on": True, "off": False},
                "targeting": [{"query": "(toggle.seg.s_huge0001 eq true)", "variation": "on"}],
                "defaultRule": {"variation": "off"},
            },
            "model-id": {
                "variations": {"vip": "claude-opus-5-5", "std": "gemini-4-neon"},
                "targeting": [{"query": "(toggle.seg.s_vip00001 eq true)", "variation": "vip"}],
                "defaultRule": {"variation": "std"},
            },
            "rate-limit": {
                "variations": {"vip": 5000, "std": 500},
                "targeting": [{"query": "(toggle.seg.s_vip00001 eq true)", "variation": "vip"}],
                "defaultRule": {"variation": "std"},
            },
            "sla-config": {
                "variations": {
                    "vip": {"tier": "platinum", "ms": 200},
                    "std": {"tier": "standard", "ms": 1000},
                },
                "targeting": [{"query": "(toggle.seg.s_vip00001 eq true)", "variation": "vip"}],
                "defaultRule": {"variation": "std"},
            },
        }

        client = init_flags(
            "py-seg-test",
            static_flags=flags,
            segment_replica=replica,
            meter_provider=mp,
        )
        # Attach client's metrics instance to the replica so we verify all 4 segment metrics.
        replica._metrics = client.provider.metrics

        try:
            assert client.get_boolean_value("vip-bool", False, {"targetingKey": "tnt_a", "tenantId": "tnt_a"}) is True
            assert client.get_boolean_value("vip-bool", False, {"targetingKey": "tnt_b", "tenantId": "tnt_b"}) is False

            # Delta sync adds tnt_b at epoch 11.
            state_box["delta_epoch"] = 11
            replica.sync_once()
            assert replica.epoch == 11
            assert client.get_boolean_value("vip-bool", False, {"targetingKey": "tnt_b", "tenantId": "tnt_b"}) is True

            # Negative-only Bloom filter rejects non-member with 0 lookup calls.
            assert (
                client.get_boolean_value(
                    "huge-bool", False, {"targetingKey": "tnt_non_member", "tenantId": "tnt_non_member"}
                )
                is False
            )
            assert state_box["lookup_calls"] == 0

            # Member passes Bloom -> 1 HTTP lookup -> cached on repeat.
            assert client.get_boolean_value("huge-bool", False, {"targetingKey": "tnt_huge", "tenantId": "tnt_huge"}) is True
            assert client.get_boolean_value("huge-bool", False, {"targetingKey": "tnt_huge", "tenantId": "tnt_huge"}) is True
            assert state_box["lookup_calls"] == 1

            # Typed BFF snapshot helper + WSGI app.
            allow = {
                "vip-bool": False,
                "model-id": "fallback",
                "rate-limit": 100,
                "sla-config": {"tier": "fallback", "ms": 2000},
            }
            body, etag, _ = bff_snapshot({"targetingKey": "tnt_a", "tenantId": "tnt_a"}, allow, client=client)
            assert body["enabled"] is True
            assert body["bigSegmentsStatus"] == BIG_SEGMENTS_STATUS_HEALTHY
            assert body["flags"] == {
                "model-id": "claude-opus-5-5",
                "rate-limit": 5000,
                "sla-config": {"tier": "platinum", "ms": 200},
                "vip-bool": True,
            }

            wsgi_app = create_wsgi_bff_snapshot_app(
                allow_list=allow,
                get_scope=lambda env: {"targetingKey": "tnt_a", "tenantId": "tnt_a"}
                if env.get("HTTP_AUTHORIZATION") == "Bearer ok"
                else None,
                client=client,
            )
            captured_status: list[str] = []

            def start_resp(status: str, headers: Any) -> None:
                captured_status.append(status)

            chunks = wsgi_app({"REQUEST_METHOD": "GET", "HTTP_AUTHORIZATION": "Bearer ok"}, start_resp)
            assert captured_status[-1] == "200 OK"
            assert json.loads(b"".join(chunks))["bigSegmentsStatus"] == BIG_SEGMENTS_STATUS_HEALTHY

            chunks_304 = wsgi_app(
                {
                    "REQUEST_METHOD": "GET",
                    "HTTP_AUTHORIZATION": "Bearer ok",
                    "HTTP_IF_NONE_MATCH": etag,
                },
                start_resp,
            )
            assert captured_status[-1] == "304 Not Modified"
            assert chunks_304 == []

            # Verify OTel segment metrics emitted.
            names = {
                m.name
                for rm in reader.get_metrics_data().resource_metrics
                for sm in rm.scope_metrics
                for m in sm.metrics
            }
            assert METRIC_SEGMENTS_LOOKUP_COUNT in names
            assert METRIC_SEGMENTS_LOOKUP_DURATION in names
            assert METRIC_SEGMENTS_REPLICA_LAG in names
            assert METRIC_SEGMENTS_STATUS in names
        finally:
            shutdown()

        # L2 disk cache hydrates epoch 11 with zero network.
        offline = SegmentReplica(endpoint="disabled", cache_dir=cache_dir)
        assert offline.epoch == 11
        res = offline.enrich_context({"targetingKey": "tnt_b", "tenantId": "tnt_b"})
        assert res.enriched["toggle"]["seg"]["s_vip00001"] is True
    finally:
        server.shutdown()
        server.server_close()


def test_shared_golden_conformance_corpus() -> None:
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))

    # 1. Canonical tuple hashing & HMAC-SHA256 digests
    for tc in corpus["tupleHashingCases"]:
        canonical, ok = canonicalize_subject_tuple(
            tc["subjectAttributes"],
            tc["context"],
            tc.get("normalizers"),
        )
        if not tc["expectedValid"]:
            assert not ok, f"tuple/{tc['name']}"
            continue
        assert ok, f"tuple/{tc['name']}"
        assert canonical == tc["expectedCanonical"], f"tuple/{tc['name']}"
        digest_hex = compute_big_segment_digest(
            tc["pepperKey"],
            tc["projectKey"],
            tc["envKey"],
            tc["segmentKey"],
            canonical,
        ).hex()
        assert digest_hex == tc["expectedDigestHex"], f"tuple/{tc['name']}"

    # 2. Certified recursive-descent nikunjy query engine
    for tc in corpus["queryCases"]:
        got = evaluate_query(tc["query"], tc["context"])
        assert got is tc["expected"], f"query/{tc['name']}: {tc['query']!r}"

    # 3. End-to-end flag evaluations (fresh and stale fail_closed)
    seg_fixture = corpus["segmentFixture"]
    digests_by_seg = {
        s["segmentKey"]: [bytes.fromhex(h) for h in s["digestsHex"]]
        for s in seg_fixture["segments"]
    }

    for tc in corpus["flagEvaluationCases"]:
        now_s = time.time()
        replica = SegmentReplica(now_fn=lambda: now_s)
        replica.set_static_snapshot(
            seg_fixture,
            digests_by_seg,
            synced_at=(now_s - 600.0) if tc["stale"] else now_s,
        )
        client = init_flags(
            "conformance-py",
            static_flags=corpus["flagDocument"],
            segment_replica=replica,
        )
        try:
            kind = tc["kind"]
            if kind == "boolean":
                res = client.get_boolean_details(tc["flagKey"], tc["defaultValue"], tc["context"])
            elif kind == "string":
                res = client.get_string_details(tc["flagKey"], tc["defaultValue"], tc["context"])
            elif kind == "number":
                res = client.get_float_details(tc["flagKey"], float(tc["defaultValue"]), tc["context"])
            else:
                res = client.get_object_details(tc["flagKey"], tc["defaultValue"], tc["context"])

            assert res.value == tc["expectedValue"], f"eval/{tc['name']} value"
            assert res.variant == tc["expectedVariant"], f"eval/{tc['name']} variant"
            assert res.reason == tc["expectedReason"], f"eval/{tc['name']} reason"
            assert res.big_segments_status == tc["expectedBigSegmentsStatus"], (
                f"eval/{tc['name']} bigSegmentsStatus"
            )
        finally:
            shutdown()


def test_python_redirect_auth_strip_nan_and_strict_bucketing_key(tmp_path: Path) -> None:
    # 1. NaN must fail numeric comparison (`NaN ne 5` -> False)
    assert evaluate_query("score ne 5", {"score": float("nan")}) is False
    assert evaluate_query("score eq 5", {"score": float("inf")}) is False

    # 2. Strict bucketingKey missing/non-string -> TARGETING_KEY_MISSING; nested dotted path succeeds
    client = init_flags(
        "bk-py",
        static_flags={
            "bk-flag": {
                "variations": {"a": "A", "b": "B"},
                "bucketingKey": "account.id",
                "defaultRule": {"percentage": {"a": 50, "b": 50}},
            }
        },
    )
    try:
        details = client.get_string_details("bk-flag", "fallback", {"targetingKey": "u1", "account": {"id": 99}})
        assert details.value == "fallback"
        assert details.error_code == "TARGETING_KEY_MISSING"
        ok_details = client.get_string_details("bk-flag", "fallback", {"targetingKey": "u1", "account": {"id": "acct_42"}})
        assert ok_details.error_code in ("", None)
        assert ok_details.value in ("A", "B")
    finally:
        shutdown()

    # 3. Cross-origin 302 redirect strips X-API-Key & Authorization, and L2 disk cache writes 0o600 cleanly
    cdn_saw_auth = {"flag": False}
    digest = compute_big_segment_digest("pep", "hos", "PROD", "vip", "tenantId=4:t_01")

    class _CdnHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.headers.get("X-API-Key") or self.headers.get("Authorization"):
                cdn_saw_auth["flag"] = True
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            self.wfile.write(digest)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    cdn_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CdnHandler)
    cdn_port = cdn_srv.server_address[1]
    cdn_t = threading.Thread(target=cdn_srv.serve_forever, daemon=True)
    cdn_t.start()

    class _RelayHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/relay/v1/segments/manifest":
                body = json.dumps(
                    {
                        "projectKey": "hos",
                        "envKey": "PROD",
                        "epoch": 5,
                        "segments": [
                            {
                                "segmentKey": "vip",
                                "slot": "s_vip",
                                "generationId": "g5",
                                "mode": "replicated",
                                "pepperKey": "pep",
                                "subjectAttributes": ["tenantId"],
                                "chunkCount": 1,
                            }
                        ],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/relay/v1/segments/snapshot/vip/g5/chunk/0":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{cdn_port}/signed")
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    relay_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RelayHandler)
    relay_port = relay_srv.server_address[1]
    relay_t = threading.Thread(target=relay_srv.serve_forever, daemon=True)
    relay_t.start()

    try:
        cache_dir = tmp_path / "l2-cache"
        rep = SegmentReplica(
            endpoint=f"http://127.0.0.1:{relay_port}",
            api_key="tgl_secret_py_redirect",
            cache_dir=str(cache_dir),
        )
        rep.sync_once()
        assert cdn_saw_auth["flag"] is False
        enriched = rep.enrich_context({"targetingKey": "t_01", "tenantId": "t_01"})
        assert enriched.big_segments_status == "HEALTHY"
        assert enriched.enriched["toggle"]["seg"]["s_vip"] is True
        cache_files = list(cache_dir.iterdir())
        assert [p.name for p in cache_files] == ["toggle-segments-l2.json"]
        assert (cache_files[0].stat().st_mode & 0o777) == 0o600
    finally:
        relay_srv.shutdown()
        relay_srv.server_close()
        cdn_srv.shutdown()
        cdn_srv.server_close()
