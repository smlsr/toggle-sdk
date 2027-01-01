# SPDX-License-Identifier: MIT
"""Tier 2 Big Segment replica sync, canonical tuple HMAC-SHA256 hashing, and lookup mode."""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import hmac
import io
import json
import logging
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from ttec_toggle.metrics import ToggleMetrics
from ttec_toggle.version import VERSION, user_agent

try:
    from compression import zstd as _stdlib_zstd  # type: ignore[import-not-found]
except ImportError:
    _stdlib_zstd = None

try:
    import zstandard as _zstandard  # type: ignore[import-not-found]
except ImportError:
    _zstandard = None

_LOGGER = logging.getLogger("ttec_toggle.segments")

BIG_SEGMENTS_METADATA_KEY = "toggle.bigSegmentsStatus"
BIG_SEGMENTS_STATUS_HEALTHY = "HEALTHY"
BIG_SEGMENTS_STATUS_STALE = "BIG_SEGMENT_STALE"
BIG_SEGMENTS_STATUS_STORE_ERROR = "STORE_ERROR"
BIG_SEGMENTS_STATUS_NOT_CONFIGURED = "NOT_CONFIGURED"

BIG_SEGMENT_DIGEST_SIZE = 32
DEFAULT_SEGMENT_POLL_INTERVAL_SECONDS = 30.0
DEFAULT_SEGMENT_STALE_AFTER_SECONDS = 120.0
DEFAULT_SEGMENT_LOOKUP_TTL_SECONDS = 30.0
MAX_SEGMENT_CHUNK_BYTES = 64 * 1024 * 1024
MAX_LOOKUP_CACHE_ENTRIES = 10_000

_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_GZIP_MAGIC = b"\x1f\x8b"
_STRICT_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def supports_zstd() -> bool:
    """Return True if either stdlib compression.zstd (Python 3.14+) or zstandard is installed."""
    return _stdlib_zstd is not None or _zstandard is not None


def _scalar_to_canonical_string(val: Any) -> tuple[str, bool]:
    if val is None or isinstance(val, bool):
        return "", False
    if isinstance(val, str):
        return val, True
    if isinstance(val, int):
        return str(val), True
    if isinstance(val, float):
        if not math.isfinite(val):
            return "", False
        if val == 0.0:
            return "0", True
        if val.is_integer() and (-9223372036854775808.0 <= val < 9223372036854775808.0):
            return str(int(val)), True
        s = repr(val)
        # Normalize exponent padding (`1.5e-07` -> `1.5e-7`) for parity with Go & JS String(val).
        s = re.sub(r"([eE][+-])0+(\d)", r"\1\2", s).replace("E", "e")
        return s, True
    return "", False


def _lookup_attr(ctx: Mapping[str, Any], attr: str) -> Any:
    if attr in ctx:
        return ctx[attr]
    if "." in attr:
        cur: Any = ctx
        for part in attr.split("."):
            if isinstance(cur, Mapping) and part in cur:
                cur = cur[part]
            else:
                return None
        return cur
    return None


def canonicalize_subject_tuple(
    subject_attributes: Sequence[str | Mapping[str, Any]],
    context: Mapping[str, Any],
    normalizers: Mapping[str, str] | None = None,
) -> tuple[str, bool]:
    """Encode ordered subject attributes into canonical byte-length-prefixed UTF-8 form.

    Format: `attr1=<utf8_byte_len>:<normalized_utf8_val>\x1fattr2=<utf8_byte_len>:<normalized_utf8_val>`.
    Returns `("", False)` when any attribute is missing, non-scalar, or empty after normalization.
    """
    if not subject_attributes:
        return "", False

    norm_map = normalizers or {}
    parts: list[str] = []
    for item in subject_attributes:
        if isinstance(item, str):
            attr_name = item.strip()
            norm = str(norm_map.get(attr_name, "exact")).strip().lower()
        else:
            attr_name = str(item.get("name", "")).strip()
            norm = str(item.get("normalizer") or norm_map.get(attr_name, "exact")).strip().lower()
        if not attr_name:
            return "", False

        raw = _lookup_attr(context, attr_name)
        sval, ok = _scalar_to_canonical_string(raw)
        if not ok:
            return "", False

        normalized = sval.strip().lower() if norm == "lowercase_trim" else sval
        if not normalized:
            return "", False

        byte_len = len(normalized.encode("utf-8"))
        parts.append(f"{attr_name}={byte_len}:{normalized}")

    return "\x1f".join(parts), True


def compute_big_segment_digest(
    pepper_key: str,
    project_key: str,
    env_key: str,
    segment_key: str,
    canonical_tuple: str,
) -> bytes:
    """Compute the 32-byte Big Segment membership HMAC-SHA256 digest."""
    payload = f"toggle-big-segment:v1:{project_key}:{env_key}:{segment_key}\x00{canonical_tuple}"
    return hmac.new(
        pepper_key.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).digest()


def sort_and_dedupe_digests(digests: Sequence[bytes]) -> bytes:
    """Validate, sort, deduplicate, and pack 32-byte digests into one contiguous bytes object."""
    if not digests:
        return b""
    for d in digests:
        if len(d) != BIG_SEGMENT_DIGEST_SIZE:
            raise ValueError(f"expected 32-byte digest, got {len(d)}")
    unique = sorted(set(digests))
    return b"".join(unique)


def contains_sorted_digest(sorted_packed: bytes, target: bytes) -> bool:
    """Binary search a packed sorted 32-byte digest buffer."""
    count = len(sorted_packed) // BIG_SEGMENT_DIGEST_SIZE
    lo = 0
    hi = count - 1
    while lo <= hi:
        mid = (lo + hi) >> 1
        offset = mid * BIG_SEGMENT_DIGEST_SIZE
        chunk = sorted_packed[offset : offset + BIG_SEGMENT_DIGEST_SIZE]
        if chunk == target:
            return True
        if chunk < target:
            lo = mid + 1
        else:
            hi = mid - 1
    return False


def encode_sorted_digests_zstd(digests: Sequence[bytes]) -> bytes:
    """Compress sorted 32-byte digests using zstd if available, else gzip."""
    packed = sort_and_dedupe_digests(digests)
    if _stdlib_zstd is not None:
        return bytes(_stdlib_zstd.compress(packed))
    if _zstandard is not None:
        return bytes(_zstandard.ZstdCompressor().compress(packed))
    return gzip.compress(packed)


def decode_sorted_digests(raw: bytes, _content_encoding: str = "") -> bytes:
    """Decode zstd, gzip, raw binary, or JSON hex list chunk into packed sorted 32-byte digests."""
    if not raw:
        return b""
    payload = raw
    # Sniff magic bytes directly (avoids double-decompression across HTTP transports).
    if raw.startswith(_ZSTD_MAGIC):
        if _stdlib_zstd is not None:
            decomp = _stdlib_zstd.ZstdDecompressor()
            payload = bytes(decomp.decompress(raw, max_length=MAX_SEGMENT_CHUNK_BYTES + 1))
            if len(payload) > MAX_SEGMENT_CHUNK_BYTES or not decomp.eof:
                raise ValueError(
                    f"zstd digest chunk exceeds max uncompressed size {MAX_SEGMENT_CHUNK_BYTES} bytes"
                )
        elif _zstandard is not None:
            dctx = _zstandard.ZstdDecompressor()
            chunks: list[bytes] = []
            total = 0
            with dctx.stream_reader(io.BytesIO(raw), read_across_frames=True) as reader:
                while True:
                    part = reader.read(min(65536, MAX_SEGMENT_CHUNK_BYTES + 1 - total))
                    if not part:
                        break
                    total += len(part)
                    if total > MAX_SEGMENT_CHUNK_BYTES:
                        raise ValueError(
                            f"zstd digest chunk exceeds max uncompressed size {MAX_SEGMENT_CHUNK_BYTES} bytes"
                        )
                    chunks.append(part)
            payload = b"".join(chunks)
        else:
            raise RuntimeError(
                "zstd decompression requires Python 3.14+ compression.zstd or optional `zstandard` package"
            )
    elif raw.startswith(_GZIP_MAGIC):
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gf:
            payload = gf.read(MAX_SEGMENT_CHUNK_BYTES + 1)
        if len(payload) > MAX_SEGMENT_CHUNK_BYTES:
            raise ValueError(
                f"gzip digest chunk exceeds max uncompressed size {MAX_SEGMENT_CHUNK_BYTES} bytes"
            )
    elif len(payload) > MAX_SEGMENT_CHUNK_BYTES:
        raise ValueError(
            f"digest chunk exceeds max size {MAX_SEGMENT_CHUNK_BYTES} bytes"
        )

    stripped = payload.lstrip()
    if stripped.startswith(b"["):
        hex_list = json.loads(stripped.decode("utf-8"))
        decoded = [bytes.fromhex(str(h).strip()) for h in hex_list]
        return sort_and_dedupe_digests(decoded)

    if len(payload) % BIG_SEGMENT_DIGEST_SIZE != 0:
        raise ValueError(f"invalid digest chunk length {len(payload)}: not a multiple of 32")

    count = len(payload) // BIG_SEGMENT_DIGEST_SIZE
    digests = [payload[i * 32 : (i + 1) * 32] for i in range(count)]
    return sort_and_dedupe_digests(digests)


def _bloom_pair_hashes(digest: bytes) -> tuple[int, int]:
    """Big-Endian uint64 double hashing matching Go SDK & Control Plane BloomFilter bit layouts."""
    h1 = int.from_bytes(digest[0:8], "big")
    h2 = int.from_bytes(digest[8:16], "big")
    if h2 == 0:
        h2 = 0x9E3779B97F4A7C15
    return h1, h2


class BloomFilter:
    """Negative-only Bloom filter matching Go and Node SDK bit layouts."""

    def __init__(self, bit_count: int, hash_count: int, bits: bytes | bytearray | None = None) -> None:
        bc = int(bit_count)
        hc = int(hash_count)
        if bc < 8:
            raise ValueError(f"invalid Bloom bit_count {bc}: must be >= 8")
        if hc < 1:
            raise ValueError(f"invalid Bloom hash_count {hc}: must be >= 1")
        self.bit_count = bc
        self.hash_count = hc
        byte_len = (self.bit_count + 7) // 8
        if bits is not None:
            if len(bits) < byte_len:
                raise ValueError(f"truncated Bloom bitset: got {len(bits)} bytes, need {byte_len}")
            self.bits = bytearray(bits[:byte_len])
        else:
            self.bits = bytearray(byte_len)

    @classmethod
    def from_descriptor(cls, desc: Mapping[str, Any] | None) -> BloomFilter | None:
        if not desc:
            return None
        try:
            bit_count = int(desc.get("numBits") or desc.get("bitCount") or 0)
            hash_count = int(desc.get("numHashes") or desc.get("hashCount") or 0)
        except (TypeError, ValueError):
            return None
        if bit_count < 8 or hash_count < 1:
            return None
        min_bytes = (bit_count + 7) // 8
        if desc.get("bitsBase64"):
            cleaned = "".join(str(desc["bitsBase64"]).split())
            if not cleaned:
                return None
            try:
                raw = base64.b64decode(cleaned, validate=True)
            except (binascii.Error, ValueError):
                return None
            if len(raw) < min_bytes:
                return None
            return cls(bit_count, hash_count, raw)
        if desc.get("bitsHex"):
            cleaned = str(desc["bitsHex"]).strip()
            if not cleaned or len(cleaned) % 2 != 0 or not _STRICT_HEX_RE.match(cleaned):
                return None
            raw = bytes.fromhex(cleaned)
            if len(raw) < min_bytes:
                return None
            return cls(bit_count, hash_count, raw)
        return None

    def to_descriptor(self) -> dict[str, Any]:
        return {
            "bitCount": self.bit_count,
            "numBits": self.bit_count,
            "hashCount": self.hash_count,
            "numHashes": self.hash_count,
            "bitsBase64": base64.b64encode(bytes(self.bits)).decode("ascii"),
        }

    def add(self, digest: bytes) -> None:
        h1, h2 = _bloom_pair_hashes(digest)
        mask = 0xFFFFFFFFFFFFFFFF
        for i in range(self.hash_count):
            bit = ((h1 + i * h2) & mask) % self.bit_count
            self.bits[bit >> 3] |= 1 << (bit & 7)

    def might_contain(self, digest: bytes) -> bool:
        h1, h2 = _bloom_pair_hashes(digest)
        mask = 0xFFFFFFFFFFFFFFFF
        for i in range(self.hash_count):
            bit = ((h1 + i * h2) & mask) % self.bit_count
            if (self.bits[bit >> 3] & (1 << (bit & 7))) == 0:
                return False
        return True


@dataclass(frozen=True)
class _LoadedSegment:
    entry: dict[str, Any]
    digests: bytes
    bloom: BloomFilter | None


@dataclass(frozen=True)
class _ReplicaSnapshot:
    project_key: str
    env_key: str
    epoch: int
    etag: str
    synced_at: float
    segments: dict[str, _LoadedSegment]


@dataclass(frozen=True)
class EnrichResult:
    enriched: dict[str, Any]
    status: str
    big_segments_status: str
    epoch: int


def _resolve_entry_attrs(entry: Mapping[str, Any]) -> tuple[list[Any], dict[str, str]]:
    subj = entry.get("subject") if isinstance(entry.get("subject"), Mapping) else {}
    attrs = list(entry.get("subjectAttributes") or subj.get("attributes") or [])
    norms = dict(entry.get("normalizers") or subj.get("normalizers") or {})
    return attrs, norms


def _resolve_entry_pepper(entry: Mapping[str, Any]) -> str:
    subj = entry.get("subject") if isinstance(entry.get("subject"), Mapping) else {}
    return str(entry.get("pepperKey") or subj.get("scopedPepper") or "").strip()


def _resolve_entry_mode(entry: Mapping[str, Any]) -> str:
    return "lookup" if str(entry.get("mode", "")).strip().lower() == "lookup" else "replicated"


def _resolve_entry_stale_behavior(entry: Mapping[str, Any]) -> str:
    val = str(entry.get("staleBehavior") or entry.get("stalenessPolicy") or "").strip().lower()
    # Match Go SDK: ONLY explicit `use_stale` fails open; every other/unknown value fails closed.
    return "use_stale" if val == "use_stale" else "fail_closed"


class _SameOriginAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strips X-API-Key and Authorization headers on cross-origin HTTP redirects."""

    def __init__(self, base_endpoint: str) -> None:
        super().__init__()
        parsed = urllib.parse.urlparse(base_endpoint)
        self._base_scheme = parsed.scheme.lower()
        self._base_netloc = parsed.netloc.lower()

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        target = urllib.parse.urlparse(newurl)
        same_origin = (
            bool(self._base_netloc)
            and target.scheme.lower() == self._base_scheme
            and target.netloc.lower() == self._base_netloc
        )
        if not same_origin:
            for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                for key in list(hdr_dict.keys()):
                    if key.lower() in ("x-api-key", "authorization"):
                        del hdr_dict[key]
        return new_req


def _resolve_entry_stale_after(entry: Mapping[str, Any], fallback_seconds: float) -> float:
    raw = entry.get("maxStalenessSeconds") or entry.get("staleAfterSeconds")
    if isinstance(raw, (int, float)) and raw > 0:
        return float(raw)
    return fallback_seconds


class SegmentReplica:
    """Thread-safe lock-free (immutable snapshot swap) Big Segment replica & lookup client."""

    def __init__(
        self,
        *,
        endpoint: str = "",
        api_key: str = "",
        service: str = "",
        cache_dir: str = "",
        poll_interval_seconds: float = DEFAULT_SEGMENT_POLL_INTERVAL_SECONDS,
        stale_after_seconds: float = DEFAULT_SEGMENT_STALE_AFTER_SECONDS,
        lookup_ttl_seconds: float = DEFAULT_SEGMENT_LOOKUP_TTL_SECONDS,
        enable_sse: bool = False,
        timeout_seconds: float = 5.0,
        metrics: ToggleMetrics | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self._endpoint = endpoint.strip().rstrip("/")
        self._api_key = api_key.strip()
        self._service = service.strip()
        self._cache_dir = cache_dir.strip()
        self._poll_interval = max(0.05, poll_interval_seconds)
        self._stale_after = max(1.0, stale_after_seconds)
        self._lookup_ttl = max(1.0, lookup_ttl_seconds)
        self._enable_sse = enable_sse
        self._timeout = timeout_seconds
        self._metrics = metrics
        self._now_fn = now_fn or time.time

        # Immutable snapshot reference swap (atomic in Python under CPython & guarded on write).
        self._snap: _ReplicaSnapshot | None = None
        self._write_lock = threading.RLock()
        self._lookup_lock = threading.Lock()
        self._lookup_cache: dict[str, tuple[bool, float]] = {}

        self._stop_event = threading.Event()
        self._poll_thread: threading.Thread | None = None
        self._sse_thread: threading.Thread | None = None
        self._opener = urllib.request.build_opener(
            _SameOriginAuthRedirectHandler(self._endpoint)
        )

        if self._cache_dir:
            self._load_disk_cache()

    @property
    def epoch(self) -> int:
        snap = self._snap
        return snap.epoch if snap is not None else 0

    def set_static_snapshot(
        self,
        manifest: Mapping[str, Any],
        digests_by_segment: Mapping[str, Sequence[bytes]],
        *,
        synced_at: float | None = None,
    ) -> None:
        segs: dict[str, _LoadedSegment] = {}
        for raw_entry in manifest.get("segments") or []:
            entry = dict(raw_entry)
            seg_key = str(entry.get("segmentKey", ""))
            packed = sort_and_dedupe_digests(digests_by_segment.get(seg_key, []))
            segs[seg_key] = _LoadedSegment(
                entry=entry,
                digests=packed,
                bloom=BloomFilter.from_descriptor(entry.get("bloom")),
            )
        next_snap = _ReplicaSnapshot(
            project_key=str(manifest.get("projectKey", "")),
            env_key=str(manifest.get("envKey") or manifest.get("environmentKey") or ""),
            epoch=int(manifest.get("epoch", 0)),
            etag="",
            synced_at=self._now_fn() if synced_at is None else synced_at,
            segments=segs,
        )
        with self._write_lock:
            if self._cache_dir:
                self._save_disk_cache(next_snap)
            self._snap = next_snap
        with self._lookup_lock:
            self._lookup_cache.clear()
        self._report_health()

    def start(self, bootstrap_timeout_seconds: float | None = None) -> None:
        if not self._endpoint or self._endpoint.lower() == "disabled":
            return
        try:
            self.sync_once(timeout_seconds=bootstrap_timeout_seconds)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning("toggle segment replica initial sync failed: %s", exc)
            self._report_health()

        self._stop_event.clear()
        if self._poll_thread is None:
            def _poll_loop() -> None:
                while not self._stop_event.wait(self._poll_interval):
                    try:
                        self.sync_once()
                    except Exception:  # noqa: BLE001
                        self._report_health()

            self._poll_thread = threading.Thread(
                target=_poll_loop, name="toggle-segment-poller", daemon=True
            )
            self._poll_thread.start()

        if self._enable_sse and self._sse_thread is None:
            def _sse_loop() -> None:
                backoff = 1.0
                sse_read_timeout = max(60.0, self._poll_interval * 2.0)
                while not self._stop_event.is_set():
                    req = urllib.request.Request(
                        f"{self._endpoint}/relay/v1/segments/stream",
                        headers=self._headers({"Accept": "text/event-stream"}),
                        method="GET",
                    )
                    try:
                        with self._opener.open(req, timeout=sse_read_timeout) as resp:
                            backoff = 1.0
                            while not self._stop_event.is_set():
                                line_bytes = resp.readline()
                                if not line_bytes:
                                    break
                                line = line_bytes.decode("utf-8", errors="replace").strip()
                                if line.startswith("data:"):
                                    try:
                                        self.sync_once()
                                    except Exception:  # noqa: BLE001
                                        self._report_health()
                    except Exception:  # noqa: BLE001
                        pass
                    if self._stop_event.wait(backoff):
                        break
                    backoff = min(backoff * 2.0, 30.0)

            self._sse_thread = threading.Thread(
                target=_sse_loop, name="toggle-segment-sse", daemon=True
            )
            self._sse_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._poll_thread is not None:
            self._poll_thread.join(timeout=2.0)
            self._poll_thread = None
        if self._sse_thread is not None:
            self._sse_thread.join(timeout=1.0)
            self._sse_thread = None

    def get_status(self) -> tuple[str, str]:
        snap = self._snap
        if snap is None:
            return "unavailable", BIG_SEGMENTS_STATUS_STORE_ERROR
        if self._is_snapshot_stale(snap):
            return "stale", BIG_SEGMENTS_STATUS_STALE
        return "ok", BIG_SEGMENTS_STATUS_HEALTHY

    def sync_once(self, timeout_seconds: float | None = None) -> None:
        if not self._endpoint or self._endpoint.lower() == "disabled":
            return
        with self._write_lock:
            snap = self._snap
            if snap is not None and snap.epoch > 0:
                if self._try_delta_sync(snap, timeout_seconds=timeout_seconds):
                    return
            self._full_sync(timeout_seconds=timeout_seconds)

    def enrich_context(self, clean_ctx: Mapping[str, Any]) -> EnrichResult:
        snap = self._snap
        enriched = dict(clean_ctx)
        if snap is None:
            if self._metrics is not None:
                self._metrics.record_segment_health("unavailable", 0.0)
            enriched["toggle"] = {"seg": {}, "st": "unavailable", "epoch": 0}
            return EnrichResult(
                enriched=enriched,
                status="unavailable",
                big_segments_status=BIG_SEGMENTS_STATUS_STORE_ERROR,
                epoch=0,
            )

        now = self._now_fn()
        lag_seconds = max(0.0, now - snap.synced_at)
        any_stale = self._is_snapshot_stale(snap)
        overall_status = "stale" if any_stale else "ok"
        big_status = BIG_SEGMENTS_STATUS_STALE if any_stale else BIG_SEGMENTS_STATUS_HEALTHY
        if self._metrics is not None:
            self._metrics.record_segment_health(overall_status, lag_seconds)

        seg_slots: dict[str, bool] = {}
        for seg in snap.segments.values():
            slot = str(seg.entry.get("slot", "")).strip()
            if not slot:
                continue
            mode = _resolve_entry_mode(seg.entry)
            seg_stale = self._is_segment_stale(snap, seg.entry, now)
            stale_behavior = _resolve_entry_stale_behavior(seg.entry)
            if seg_stale and stale_behavior == "fail_closed":
                if self._metrics is not None:
                    self._metrics.record_segment_lookup(outcome="stale_unknown", mode=mode, duration_ms=0.0)
                continue

            attrs, norms = _resolve_entry_attrs(seg.entry)
            canonical_tuple, ok = canonicalize_subject_tuple(attrs, clean_ctx, norms)
            if not ok:
                if self._metrics is not None:
                    self._metrics.record_segment_lookup(outcome="unknown", mode=mode, duration_ms=0.0)
                continue

            pepper = _resolve_entry_pepper(seg.entry)
            if not pepper:
                # Missing pepperKey -> omit slot (fail closed so exclusions never fail open).
                if self._metrics is not None:
                    self._metrics.record_segment_lookup(outcome="unknown", mode=mode, duration_ms=0.0)
                continue

            started = time.perf_counter_ns()
            digest = compute_big_segment_digest(
                pepper,
                snap.project_key,
                snap.env_key,
                str(seg.entry.get("segmentKey", "")),
                canonical_tuple,
            )

            if mode == "replicated":
                hit = contains_sorted_digest(seg.digests, digest)
                seg_slots[slot] = hit
                elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
                if self._metrics is not None:
                    self._metrics.record_segment_lookup(
                        outcome="hit" if hit else "miss",
                        mode="replicated",
                        duration_ms=elapsed_ms,
                    )
            else:
                if seg.bloom is not None and not seg.bloom.might_contain(digest):
                    seg_slots[slot] = False
                    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
                    if self._metrics is not None:
                        self._metrics.record_segment_lookup(
                            outcome="bloom_negative",
                            mode="lookup",
                            duration_ms=elapsed_ms,
                        )
                    continue

                hex_digest = digest.hex()
                seg_key = str(seg.entry.get("segmentKey", ""))
                gen_id = str(seg.entry.get("generationId", ""))
                cache_key = f"{seg_key}:{gen_id}:{hex_digest}"
                cached_member: bool | None = None
                with self._lookup_lock:
                    hit_entry = self._lookup_cache.get(cache_key)
                    if hit_entry is not None and hit_entry[1] > now:
                        cached_member = hit_entry[0]
                if cached_member is not None:
                    seg_slots[slot] = cached_member
                    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
                    if self._metrics is not None:
                        self._metrics.record_segment_lookup(
                            outcome="hit" if cached_member else "miss",
                            mode="lookup",
                            duration_ms=elapsed_ms,
                        )
                    continue

                remote = self._remote_lookup(seg_key, gen_id, hex_digest)
                elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
                if remote is not None:
                    member_val, ttl_sec = remote
                    eff_ttl = float(ttl_sec) if (ttl_sec is not None and ttl_sec > 0) else self._lookup_ttl
                    self._put_lookup_cache(cache_key, member_val, now + eff_ttl)
                    seg_slots[slot] = member_val
                    if self._metrics is not None:
                        self._metrics.record_segment_lookup(
                            outcome="hit" if member_val else "miss",
                            mode="lookup",
                            duration_ms=elapsed_ms,
                        )
                elif self._metrics is not None:
                    self._metrics.record_segment_lookup(
                        outcome="error",
                        mode="lookup",
                        duration_ms=elapsed_ms,
                    )

        enriched["toggle"] = {
            "seg": seg_slots,
            "st": overall_status,
            "epoch": snap.epoch,
        }
        return EnrichResult(
            enriched=enriched,
            status=overall_status,
            big_segments_status=big_status,
            epoch=snap.epoch,
        )

    def _is_segment_stale(self, snap: _ReplicaSnapshot, entry: Mapping[str, Any], now: float) -> bool:
        max_age = _resolve_entry_stale_after(entry, self._stale_after)
        return (now - snap.synced_at) > max_age

    def _is_snapshot_stale(self, snap: _ReplicaSnapshot) -> bool:
        now = self._now_fn()
        if not snap.segments:
            return (now - snap.synced_at) > self._stale_after
        return any(self._is_segment_stale(snap, s.entry, now) for s in snap.segments.values())

    def _report_health(self) -> None:
        if self._metrics is None:
            return
        snap = self._snap
        if snap is None:
            self._metrics.record_segment_health("unavailable", 0.0)
            return
        lag = max(0.0, self._now_fn() - snap.synced_at)
        self._metrics.record_segment_health("stale" if self._is_snapshot_stale(snap) else "ok", lag)

    def _put_lookup_cache(self, key: str, member: bool, expires_at: float) -> None:
        now = self._now_fn()
        with self._lookup_lock:
            if len(self._lookup_cache) >= MAX_LOOKUP_CACHE_ENTRIES:
                expired = [k for k, v in self._lookup_cache.items() if v[1] <= now]
                for k in expired:
                    del self._lookup_cache[k]
                while len(self._lookup_cache) >= MAX_LOOKUP_CACHE_ENTRIES:
                    oldest = next(iter(self._lookup_cache))
                    del self._lookup_cache[oldest]
            self._lookup_cache[key] = (member, expires_at)

    def _headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        h: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": user_agent(),
            "X-Toggle-SDK": f"toggle-python/{VERSION}",
        }
        if self._service:
            h["X-Toggle-Source-Name"] = self._service
            h["X-Toggle-Service"] = self._service
        if self._api_key:
            h["X-API-Key"] = self._api_key
            h["Authorization"] = f"Bearer {self._api_key}"
        if extra:
            h.update(extra)
        return h

    def _headers_for_url(self, target_url: str, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        h: dict[str, str] = {
            "User-Agent": user_agent(),
        }
        if self._service:
            h["X-Toggle-Source-Name"] = self._service
            h["X-Toggle-Service"] = self._service
        if self._api_key and self._endpoint:
            base_p = urllib.parse.urlparse(self._endpoint)
            target_p = urllib.parse.urlparse(target_url)
            if (
                base_p.scheme.lower() == target_p.scheme.lower()
                and base_p.netloc.lower() == target_p.netloc.lower()
            ):
                h["X-API-Key"] = self._api_key
                h["Authorization"] = f"Bearer {self._api_key}"
        if extra:
            h.update(extra)
        return h

    def _try_delta_sync(
        self, cur: _ReplicaSnapshot, *, timeout_seconds: float | None = None
    ) -> bool:
        timeout = self._timeout if timeout_seconds is None else max(0.05, timeout_seconds)
        req = urllib.request.Request(
            f"{self._endpoint}/relay/v1/segments/delta?sinceEpoch={cur.epoch}",
            headers=self._headers(),
            method="GET",
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                delta = json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                self._snap = _ReplicaSnapshot(
                    project_key=cur.project_key,
                    env_key=cur.env_key,
                    epoch=cur.epoch,
                    etag=cur.etag,
                    synced_at=self._now_fn(),
                    segments=cur.segments,
                )
                self._report_health()
                return True
            if exc.code in (404, 409, 410):
                return False
            raise

        if delta.get("resetRequired") or delta.get("reset") or delta.get("fullSyncRequired"):
            return False
        if "fromEpoch" in delta and delta["fromEpoch"] is not None:
            if int(delta["fromEpoch"]) != cur.epoch:
                return False

        changes = list(delta.get("changes") or []) + list(delta.get("segments") or [])
        new_epoch = int(delta.get("epoch", cur.epoch))
        if new_epoch < cur.epoch:
            return False
        if new_epoch == cur.epoch and not changes:
            self._snap = _ReplicaSnapshot(
                project_key=cur.project_key,
                env_key=cur.env_key,
                epoch=cur.epoch,
                etag=cur.etag,
                synced_at=self._now_fn(),
                segments=cur.segments,
            )
            self._report_health()
            return True

        next_segs = dict(cur.segments)
        for ch in changes:
            seg_key = str(ch.get("segmentKey", ""))
            existing = next_segs.get(seg_key)
            if existing is None:
                return False
            next_entry = dict(existing.entry)
            if ch.get("generationId"):
                next_entry["generationId"] = str(ch["generationId"])
            if _resolve_entry_mode(existing.entry) == "lookup":
                # Lookup-mode deltas without a valid replacement Bloom must trigger full sync
                # so stale negative-only Bloom bits never cause false negatives.
                if not ch.get("bloom"):
                    return False
                replacement_bloom = BloomFilter.from_descriptor(ch.get("bloom"))
                if replacement_bloom is None:
                    return False
                next_segs[seg_key] = _LoadedSegment(
                    entry=next_entry, digests=existing.digests, bloom=replacement_bloom
                )
                continue

            next_bloom = (
                BloomFilter.from_descriptor(ch.get("bloom"))
                if ch.get("bloom")
                else existing.bloom
            )
            cur_set: set[bytes] = set()
            if not ch.get("clearAll"):
                count = len(existing.digests) // BIG_SEGMENT_DIGEST_SIZE
                for i in range(count):
                    cur_set.add(existing.digests[i * 32 : (i + 1) * 32])
            remove_list = (
                list(ch.get("removeDigests") or [])
                + list(ch.get("removed") or [])
                + list(ch.get("removedDigests") or [])
            )
            add_list = (
                list(ch.get("addDigests") or [])
                + list(ch.get("added") or [])
                + list(ch.get("addedDigests") or [])
            )
            try:
                for rem in remove_list:
                    raw_rem = bytes.fromhex(str(rem).strip())
                    if len(raw_rem) != BIG_SEGMENT_DIGEST_SIZE:
                        return False
                    cur_set.discard(raw_rem)
                for add in add_list:
                    raw_add = bytes.fromhex(str(add).strip())
                    if len(raw_add) != BIG_SEGMENT_DIGEST_SIZE:
                        return False
                    cur_set.add(raw_add)
            except ValueError:
                # Malformed digest hex in delta -> fall back cleanly to full manifest sync.
                return False
            next_segs[seg_key] = _LoadedSegment(
                entry=next_entry,
                digests=sort_and_dedupe_digests(list(cur_set)),
                bloom=next_bloom,
            )

        next_snap = _ReplicaSnapshot(
            project_key=cur.project_key,
            env_key=cur.env_key,
            epoch=new_epoch,
            etag=cur.etag,
            synced_at=self._now_fn(),
            segments=next_segs,
        )
        if self._cache_dir:
            self._save_disk_cache(next_snap)
        self._snap = next_snap
        with self._lookup_lock:
            self._lookup_cache.clear()
        self._report_health()
        return True

    def _full_sync(self, *, timeout_seconds: float | None = None) -> None:
        timeout = self._timeout if timeout_seconds is None else max(0.05, timeout_seconds)
        extra: dict[str, str] = {}
        if self._snap is not None and self._snap.etag:
            extra["If-None-Match"] = self._snap.etag
        req = urllib.request.Request(
            f"{self._endpoint}/relay/v1/segments/manifest",
            headers=self._headers(extra),
            method="GET",
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                manifest = json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))
                etag = resp.headers.get("ETag", "")
        except urllib.error.HTTPError as exc:
            if exc.code == 304 and self._snap is not None:
                self._snap = _ReplicaSnapshot(
                    project_key=self._snap.project_key,
                    env_key=self._snap.env_key,
                    epoch=self._snap.epoch,
                    etag=self._snap.etag,
                    synced_at=self._now_fn(),
                    segments=self._snap.segments,
                )
                self._report_health()
                return
            raise

        next_segs: dict[str, _LoadedSegment] = {}
        for raw_entry in manifest.get("segments") or []:
            entry = dict(raw_entry)
            seg_key = str(entry.get("segmentKey", ""))
            gen_id = str(entry.get("generationId", ""))
            bloom = BloomFilter.from_descriptor(entry.get("bloom"))

            if _resolve_entry_mode(entry) == "lookup":
                next_segs[seg_key] = _LoadedSegment(entry=entry, digests=b"", bloom=bloom)
                continue

            prev = self._snap.segments.get(seg_key) if self._snap is not None else None
            if (
                prev is not None
                and gen_id
                and str(prev.entry.get("generationId", "")) == gen_id
                and _resolve_entry_mode(prev.entry) == "replicated"
            ):
                next_segs[seg_key] = _LoadedSegment(entry=entry, digests=prev.digests, bloom=bloom)
                continue

            chunks_meta = entry.get("chunks") or []
            chunk_specs: list[tuple[int, str, str, str]] = []
            if chunks_meta:
                for pos, cm in enumerate(chunks_meta):
                    idx = int(cm.get("seq") if cm.get("seq") is not None else cm.get("index", pos))
                    chunk_specs.append(
                        (
                            idx,
                            str(cm.get("url") or ""),
                            str(cm.get("encoding") or ""),
                            str(cm.get("sha256") or "").strip().lower(),
                        )
                    )
            else:
                for idx in range(int(entry.get("chunkCount") or 0)):
                    chunk_specs.append((idx, "", "", ""))

            all_digests: list[bytes] = []
            for idx, url_override, _enc_hint, expected_sha in chunk_specs:
                if url_override.startswith(("http://", "https://")):
                    chunk_url = url_override
                elif url_override:
                    chunk_url = f"{self._endpoint}/{url_override.lstrip('/')}"
                else:
                    chunk_url = (
                        f"{self._endpoint}/relay/v1/segments/snapshot/"
                        f"{urllib.parse.quote(seg_key, safe='')}/"
                        f"{urllib.parse.quote(gen_id, safe='')}/chunk/{idx}"
                    )
                c_req = urllib.request.Request(
                    chunk_url,
                    headers=self._headers_for_url(
                        chunk_url,
                        {"Accept": "application/octet-stream", "Accept-Encoding": "identity"},
                    ),
                    method="GET",
                )
                with self._opener.open(c_req, timeout=timeout) as c_resp:
                    raw_chunk = c_resp.read(MAX_SEGMENT_CHUNK_BYTES + 1)
                    if len(raw_chunk) > MAX_SEGMENT_CHUNK_BYTES:
                        raise ValueError(
                            f"segment chunk {seg_key}[{idx}] exceeds cap {MAX_SEGMENT_CHUNK_BYTES} bytes"
                        )
                if expected_sha:
                    actual_sha = hashlib.sha256(raw_chunk).hexdigest().lower()
                    if actual_sha != expected_sha:
                        raise ValueError(f"segment chunk {seg_key}[{idx}] sha256 mismatch")
                decoded = decode_sorted_digests(raw_chunk)
                count = len(decoded) // BIG_SEGMENT_DIGEST_SIZE
                for j in range(count):
                    all_digests.append(decoded[j * 32 : (j + 1) * 32])

            next_segs[seg_key] = _LoadedSegment(
                entry=entry,
                digests=sort_and_dedupe_digests(all_digests),
                bloom=bloom,
            )

        next_snap = _ReplicaSnapshot(
            project_key=str(manifest.get("projectKey", "")),
            env_key=str(manifest.get("envKey") or manifest.get("environmentKey") or ""),
            epoch=int(manifest.get("epoch", 0)),
            etag=etag,
            synced_at=self._now_fn(),
            segments=next_segs,
        )
        if self._cache_dir:
            self._save_disk_cache(next_snap)
        self._snap = next_snap
        with self._lookup_lock:
            self._lookup_cache.clear()
        self._report_health()

    def _remote_lookup(
        self, segment_key: str, generation_id: str, digest_hex: str
    ) -> tuple[bool, int | None] | None:
        if not self._endpoint or self._endpoint.lower() == "disabled":
            return None
        body = json.dumps(
            {
                "segmentKey": segment_key,
                "generationId": generation_id,
                "digest": digest_hex,
                "digestHex": digest_hex,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self._endpoint}/relay/v1/segments/lookup",
            data=body,
            headers=self._headers({"Content-Type": "application/json"}),
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=2.0) as resp:
                parsed = json.loads(resp.read(65536).decode("utf-8"))
            val = parsed.get("member")
            if not isinstance(val, bool):
                return None
            ttl_raw = parsed.get("ttlSeconds")
            ttl_sec = int(ttl_raw) if isinstance(ttl_raw, (int, float)) and ttl_raw > 0 else None
            return val, ttl_sec
        except Exception:  # noqa: BLE001
            return None

    def _cache_path(self) -> Path:
        return Path(self._cache_dir) / "toggle-segments-l2.json"

    def _save_disk_cache(self, snap: _ReplicaSnapshot) -> None:
        tmp: Path | None = None
        try:
            cache_dir_path = Path(self._cache_dir)
            cache_dir_path.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                os.chmod(cache_dir_path, 0o700)
            except OSError:
                pass
            payload = {
                "projectKey": snap.project_key,
                "envKey": snap.env_key,
                "epoch": snap.epoch,
                "etag": snap.etag,
                "syncedAt": snap.synced_at,
                "segments": [
                    {
                        "entry": s.entry,
                        "digestsBase64": base64.b64encode(s.digests).decode("ascii"),
                        "bloom": s.bloom.to_descriptor() if s.bloom is not None else None,
                    }
                    for s in snap.segments.values()
                ],
            }
            target = self._cache_path()
            tmp = Path(f"{target}.tmp.{os.getpid()}.{time.time_ns()}")
            data = json.dumps(payload).encode("utf-8")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
            os.replace(tmp, target)
        except Exception as exc:  # noqa: BLE001
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
            _LOGGER.warning("toggle segment L2 disk cache write failed: %s", exc)

    def _load_disk_cache(self) -> None:
        try:
            raw = self._cache_path().read_text(encoding="utf-8")
            parsed = json.loads(raw)
            segs: dict[str, _LoadedSegment] = {}
            for item in parsed.get("segments") or []:
                entry = dict(item.get("entry") or {})
                seg_key = str(entry.get("segmentKey", ""))
                b64 = item.get("digestsBase64") or ""
                digests = base64.b64decode(b64) if b64 else b""
                bloom = BloomFilter.from_descriptor(item.get("bloom") or entry.get("bloom"))
                segs[seg_key] = _LoadedSegment(entry=entry, digests=digests, bloom=bloom)
            self._snap = _ReplicaSnapshot(
                project_key=str(parsed.get("projectKey", "")),
                env_key=str(parsed.get("envKey", "")),
                epoch=int(parsed.get("epoch", 0)),
                etag=str(parsed.get("etag", "")),
                synced_at=float(parsed.get("syncedAt", 0.0)),
                segments=segs,
            )
            self._report_health()
        except Exception:  # noqa: BLE001
            pass
