// SPDX-License-Identifier: MIT
import { createHash, createHmac } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as zlib from "node:zlib";
import { ToggleNodeMetrics } from "./otel.js";
import { assertNever, type EvaluationContext } from "./scopes.js";
import { userAgent, VERSION } from "./version.js";

export type BigSegmentsStatus =
  | "HEALTHY"
  | "BIG_SEGMENT_STALE"
  | "STORE_ERROR"
  | "NOT_CONFIGURED";

export type SegmentStatus = "ok" | "stale" | "unavailable";
export type SegmentSyncMode = "replicated" | "replica" | "lookup";
export type SegmentStalenessPolicy = "fail_closed" | "use_stale" | "use_last_known";

export const DEFAULT_SEGMENT_POLL_INTERVAL_MS = 30_000;
export const DEFAULT_SEGMENT_STALE_AFTER_MS = 120_000;
export const DEFAULT_SEGMENT_LOOKUP_TTL_MS = 30_000;
export const BIG_SEGMENT_DIGEST_SIZE = 32;
export const MAX_SEGMENT_CHUNK_BYTES = 64 * 1024 * 1024; // 64 MiB safety cap
export const MAX_LOOKUP_CACHE_ENTRIES = 10_000;

const ZSTD_MAGIC = [0x28, 0xb5, 0x2f, 0xfd] as const;
const STRICT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const STRICT_HEX_RE = /^[0-9a-fA-F]+$/;

interface ZstdCapableZlib {
  zstdDecompressSync?: (buf: Buffer, opts?: { maxOutputLength?: number }) => Buffer;
  zstdCompressSync?: (buf: Buffer) => Buffer;
}

const zstdZlib = zlib as unknown as ZstdCapableZlib;

export function supportsNativeZstd(): boolean {
  return (
    typeof zstdZlib.zstdDecompressSync === "function" &&
    typeof zstdZlib.zstdCompressSync === "function"
  );
}

export interface SubjectAttributeSpec {
  readonly name: string;
  readonly normalizer?: "exact" | "lowercase_trim" | string;
}

export interface SegmentSubjectSpec {
  readonly attributes: readonly string[];
  readonly normalizers?: Readonly<Record<string, string>>;
  readonly kid?: string;
  readonly scopedPepper?: string;
}

export interface SegmentChunkMeta {
  readonly index?: number;
  readonly seq?: number;
  readonly url?: string;
  readonly encoding?: string;
  readonly byteSize?: number;
  readonly sha256?: string;
}

export interface BloomFilterDescriptor {
  readonly bitCount?: number;
  readonly numBits?: number;
  readonly hashCount?: number;
  readonly numHashes?: number;
  readonly bitsBase64?: string;
  readonly bitsHex?: string;
}

export interface SegmentManifestEntry {
  readonly segmentKey: string;
  readonly slot: string;
  readonly mode?: SegmentSyncMode;
  readonly generationId: string;
  readonly pepperKey?: string;
  readonly subjectAttributes?: readonly (string | SubjectAttributeSpec)[];
  readonly normalizers?: Readonly<Record<string, string>>;
  readonly subject?: SegmentSubjectSpec;
  readonly chunks?: readonly SegmentChunkMeta[];
  readonly chunkCount?: number;
  readonly memberCount?: number;
  readonly maxStalenessSeconds?: number;
  readonly staleAfterSeconds?: number;
  readonly staleBehavior?: SegmentStalenessPolicy;
  readonly stalenessPolicy?: SegmentStalenessPolicy;
  readonly bloom?: BloomFilterDescriptor;
}

function resolveEntryAttributes(entry: SegmentManifestEntry): readonly SubjectAttributeSpec[] {
  const normMap = entry.normalizers ?? entry.subject?.normalizers ?? {};
  const rawList = entry.subjectAttributes ?? entry.subject?.attributes ?? [];
  return rawList.map((item) => {
    if (typeof item === "string") {
      return { name: item, normalizer: normMap[item] ?? "exact" };
    }
    return { name: item.name, normalizer: item.normalizer ?? normMap[item.name] ?? "exact" };
  });
}

function resolveEntryPepper(entry: SegmentManifestEntry): string {
  return (entry.pepperKey ?? entry.subject?.scopedPepper ?? "").trim();
}

function resolveEntryMode(entry: SegmentManifestEntry): "replicated" | "lookup" {
  return String(entry.mode ?? "").trim().toLowerCase() === "lookup" ? "lookup" : "replicated";
}

function resolveEntryStalePolicy(entry: SegmentManifestEntry): "fail_closed" | "use_stale" {
  const raw = String(entry.staleBehavior ?? entry.stalenessPolicy ?? "")
    .trim()
    .toLowerCase();
  // Match Go SDK: ONLY explicit `use_stale` fails open; every other/unknown value fails closed.
  return raw === "use_stale" ? "use_stale" : "fail_closed";
}

function resolveEntryStaleAfterMs(entry: SegmentManifestEntry, fallbackMs: number): number {
  const secs = entry.maxStalenessSeconds ?? entry.staleAfterSeconds;
  return secs && secs > 0 ? secs * 1000 : fallbackMs;
}

export interface SegmentManifest {
  readonly projectKey: string;
  readonly envKey?: string;
  readonly environmentKey?: string;
  readonly epoch: number;
  readonly generatedAt?: string;
  readonly segments: readonly SegmentManifestEntry[];
}

export interface SegmentDeltaEntry {
  readonly segmentKey: string;
  readonly generationId?: string;
  readonly mode?: SegmentSyncMode;
  readonly addDigests?: readonly string[];
  readonly added?: readonly string[];
  readonly addedDigests?: readonly string[];
  readonly removeDigests?: readonly string[];
  readonly removed?: readonly string[];
  readonly removedDigests?: readonly string[];
  readonly clearAll?: boolean;
  readonly bloom?: BloomFilterDescriptor;
}

export interface SegmentDelta {
  readonly epoch: number;
  readonly fromEpoch?: number;
  readonly resetRequired?: boolean;
  readonly reset?: boolean;
  readonly fullSyncRequired?: boolean;
  readonly changes?: readonly SegmentDeltaEntry[];
  readonly segments?: readonly SegmentDeltaEntry[];
}

export interface SegmentReplicaOptions {
  readonly endpoint?: string;
  readonly apiKey?: string;
  readonly service?: string;
  readonly cacheDir?: string;
  readonly pollIntervalMs?: number;
  readonly staleAfterMs?: number;
  readonly lookupTtlMs?: number;
  readonly enableSse?: boolean;
  readonly fetchImpl?: typeof fetch;
  readonly metrics?: ToggleNodeMetrics;
  readonly nowFn?: () => number;
  readonly onWarn?: (message: string) => void;
}

export interface CanonicalTupleResult {
  readonly tuple: string;
  readonly ok: boolean;
}

function scalarToCanonicalString(val: unknown): { str: string; ok: boolean } {
  if (val === null || val === undefined) {
    return { str: "", ok: false };
  }
  if (typeof val === "string") {
    return { str: val, ok: true };
  }
  if (typeof val === "number") {
    if (!Number.isFinite(val)) {
      return { str: "", ok: false };
    }
    return { str: Object.is(val, -0) ? "0" : String(val), ok: true };
  }
  // Booleans, arrays, objects, symbols, functions are non-scalar for subject keys.
  return { str: "", ok: false };
}

function lookupAttribute(ctx: EvaluationContext, attr: string): unknown {
  if (Object.prototype.hasOwnProperty.call(ctx, attr)) {
    return ctx[attr];
  }
  if (attr.includes(".")) {
    let cur: unknown = ctx;
    for (const part of attr.split(".")) {
      if (
        cur !== null &&
        typeof cur === "object" &&
        !Array.isArray(cur) &&
        Object.prototype.hasOwnProperty.call(cur, part)
      ) {
        cur = (cur as Record<string, unknown>)[part];
      } else {
        return undefined;
      }
    }
    return cur;
  }
  return undefined;
}

/**
 * Canonicalizes ordered subject attributes into the collision-free wire form:
 * `attr1=<utf8_byte_len>:<normalized_utf8_val>\x1fattr2=<utf8_byte_len>:<normalized_utf8_val>`.
 * Returns `{ tuple: "", ok: false }` if any attribute is missing, non-scalar,
 * or empty after normalization (evaluating to `unknown` / slot omitted).
 */
export function canonicalizeSubjectTuple(
  specs: readonly SubjectAttributeSpec[],
  ctx: EvaluationContext,
): CanonicalTupleResult {
  if (specs.length === 0) {
    return { tuple: "", ok: false };
  }
  const parts: string[] = [];
  for (const spec of specs) {
    const attrName = spec.name.trim();
    if (!attrName) {
      return { tuple: "", ok: false };
    }
    const raw = lookupAttribute(ctx, attrName);
    const { str, ok } = scalarToCanonicalString(raw);
    if (!ok) {
      return { tuple: "", ok: false };
    }
    const norm = (spec.normalizer ?? "exact").trim().toLowerCase();
    const normalized = norm === "lowercase_trim" ? str.trim().toLowerCase() : str;
    if (normalized.length === 0) {
      return { tuple: "", ok: false };
    }
    const byteLen = Buffer.byteLength(normalized, "utf8");
    parts.push(`${attrName}=${byteLen}:${normalized}`);
  }
  return { tuple: parts.join("\x1f"), ok: true };
}

/**
 * Computes the 32-byte Big Segment membership digest:
 * `HMAC-SHA256(pepperKey, "toggle-big-segment:v1:" + projectKey + ":" + envKey + ":" + segmentKey + "\x00" + canonicalTuple)`.
 */
export function computeBigSegmentDigest(
  pepperKey: string,
  projectKey: string,
  envKey: string,
  segmentKey: string,
  canonicalTuple: string,
): Buffer {
  const payload = `toggle-big-segment:v1:${projectKey}:${envKey}:${segmentKey}\x00${canonicalTuple}`;
  return createHmac("sha256", pepperKey).update(payload, "utf8").digest();
}

export function compareDigests(a: Uint8Array, aOffset: number, b: Uint8Array, bOffset: number): number {
  for (let i = 0; i < BIG_SEGMENT_DIGEST_SIZE; i += 1) {
    const diff = a[aOffset + i]! - b[bOffset + i]!;
    if (diff !== 0) {
      return diff;
    }
  }
  return 0;
}

export function sortAndDedupeDigests(digests: readonly Uint8Array[]): Uint8Array {
  if (digests.length === 0) {
    return new Uint8Array(0);
  }
  const copied = digests.map((d) => {
    if (d.byteLength !== BIG_SEGMENT_DIGEST_SIZE) {
      throw new Error(`expected 32-byte digest, got ${d.byteLength}`);
    }
    return d;
  });
  copied.sort((a, b) => compareDigests(a, 0, b, 0));
  const unique: Uint8Array[] = [];
  for (const d of copied) {
    const prev = unique[unique.length - 1];
    if (!prev || compareDigests(prev, 0, d, 0) !== 0) {
      unique.push(d);
    }
  }
  const out = new Uint8Array(unique.length * BIG_SEGMENT_DIGEST_SIZE);
  for (let i = 0; i < unique.length; i += 1) {
    out.set(unique[i]!, i * BIG_SEGMENT_DIGEST_SIZE);
  }
  return out;
}

export function containsSortedDigest(sortedPacked: Uint8Array, target: Uint8Array): boolean {
  const count = sortedPacked.byteLength / BIG_SEGMENT_DIGEST_SIZE;
  let lo = 0;
  let hi = count - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const cmp = compareDigests(sortedPacked, mid * BIG_SEGMENT_DIGEST_SIZE, target, 0);
    if (cmp === 0) {
      return true;
    }
    if (cmp < 0) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return false;
}

function isZstdBuffer(raw: Uint8Array): boolean {
  return (
    raw.byteLength >= 4 &&
    raw[0] === ZSTD_MAGIC[0] &&
    raw[1] === ZSTD_MAGIC[1] &&
    raw[2] === ZSTD_MAGIC[2] &&
    raw[3] === ZSTD_MAGIC[3]
  );
}

function isGzipBuffer(raw: Uint8Array): boolean {
  return raw.byteLength >= 2 && raw[0] === 0x1f && raw[1] === 0x8b;
}

export function encodeSortedDigestsZstd(digests: readonly Uint8Array[]): Buffer {
  const packed = Buffer.from(sortAndDedupeDigests(digests));
  if (typeof zstdZlib.zstdCompressSync === "function") {
    return zstdZlib.zstdCompressSync(packed);
  }
  return zlib.gzipSync(packed);
}

export function decodeSortedDigests(raw: Uint8Array, _contentEncoding = ""): Uint8Array {
  if (raw.byteLength === 0) {
    return new Uint8Array(0);
  }
  // Sniff magic bytes rather than trusting HTTP Content-Encoding, because Node's fetch (undici)
  // transparently decompresses Content-Encoding bodies while leaving the header intact.
  let payload: Buffer = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);

  if (isZstdBuffer(raw)) {
    if (typeof zstdZlib.zstdDecompressSync !== "function") {
      throw new Error(
        "zstd decompression requires Node.js >= 22.15 with zlib.zstdDecompressSync or gzip/identity transfer encoding",
      );
    }
    payload = zstdZlib.zstdDecompressSync(payload, { maxOutputLength: MAX_SEGMENT_CHUNK_BYTES });
  } else if (isGzipBuffer(raw)) {
    payload = zlib.gunzipSync(payload, { maxOutputLength: MAX_SEGMENT_CHUNK_BYTES });
  }
  if (payload.byteLength > MAX_SEGMENT_CHUNK_BYTES) {
    throw new Error(`digest chunk exceeds max uncompressed size ${MAX_SEGMENT_CHUNK_BYTES} bytes`);
  }

  // Optional JSON hex digest list fallback (for diagnostic/JSON relays).
  const firstNonSpace = payload.find((b) => b !== 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d);
  if (firstNonSpace === 0x5b /* '[' */) {
    const hexList = JSON.parse(payload.toString("utf8")) as string[];
    const decoded = hexList.map((h) => parseDigestHex(h));
    return sortAndDedupeDigests(decoded);
  }

  if (payload.byteLength % BIG_SEGMENT_DIGEST_SIZE !== 0) {
    throw new Error(`invalid digest chunk length ${payload.byteLength}: not a multiple of 32`);
  }

  // Verify sorted order; sort if unsorted.
  const count = payload.byteLength / BIG_SEGMENT_DIGEST_SIZE;
  let sorted = true;
  for (let i = 1; i < count; i += 1) {
    if (compareDigests(payload, (i - 1) * 32, payload, i * 32) > 0) {
      sorted = false;
      break;
    }
  }
  if (sorted) {
    return new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength);
  }
  const list: Uint8Array[] = [];
  for (let i = 0; i < count; i += 1) {
    list.push(payload.subarray(i * 32, (i + 1) * 32));
  }
  return sortAndDedupeDigests(list);
}

function parseDigestHex(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length !== BIG_SEGMENT_DIGEST_SIZE * 2) {
    throw new Error(`expected 64-char hex digest, got length ${clean.length}`);
  }
  const buf = Buffer.from(clean, "hex");
  if (buf.byteLength !== BIG_SEGMENT_DIGEST_SIZE) {
    throw new Error(`invalid hex digest`);
  }
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function bloomPairHashes(digest: Uint8Array): [bigint, bigint] {
  // Matches Go SDK & Control Plane BloomFilter: Big-Endian uint64 of digest[0..8] and digest[8..16].
  const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  const h1 = view.getBigUint64(0, false);
  let h2 = view.getBigUint64(8, false);
  if (h2 === 0n) {
    h2 = 0x9e3779b97f4a7c15n;
  }
  return [h1, h2];
}

/**
 * Negative-only Bloom filter used by `lookup` mode Big Segments to reject
 * non-members in ~50ns with zero network I/O. Matches the Go SDK bit layout.
 */
export class BloomFilter {
  public readonly bitCount: number;
  public readonly hashCount: number;
  public readonly bits: Uint8Array;

  constructor(bitCount: number, hashCount: number, bits?: Uint8Array) {
    if (!Number.isInteger(bitCount) || bitCount < 8) {
      throw new Error(`invalid Bloom bitCount ${bitCount}: must be integer >= 8`);
    }
    if (!Number.isInteger(hashCount) || hashCount < 1) {
      throw new Error(`invalid Bloom hashCount ${hashCount}: must be integer >= 1`);
    }
    this.bitCount = bitCount;
    this.hashCount = hashCount;
    const byteLen = Math.ceil(this.bitCount / 8);
    if (bits !== undefined) {
      if (bits.byteLength < byteLen) {
        throw new Error(`truncated Bloom bitset: got ${bits.byteLength} bytes, need ${byteLen}`);
      }
      this.bits = new Uint8Array(bits.subarray(0, byteLen));
    } else {
      this.bits = new Uint8Array(byteLen);
    }
  }

  public static fromDescriptor(desc?: BloomFilterDescriptor): BloomFilter | null {
    if (!desc) {
      return null;
    }
    const bitCount = desc.numBits ?? desc.bitCount ?? 0;
    const hashCount = desc.numHashes ?? desc.hashCount ?? 0;
    if (!Number.isInteger(bitCount) || bitCount < 8 || !Number.isInteger(hashCount) || hashCount < 1) {
      return null;
    }
    const minBytes = Math.ceil(bitCount / 8);
    if (desc.bitsBase64) {
      const cleaned = desc.bitsBase64.replace(/\s+/g, "");
      if (cleaned.length === 0 || cleaned.length % 4 !== 0 || !STRICT_BASE64_RE.test(cleaned)) {
        return null;
      }
      const decoded = Buffer.from(cleaned, "base64");
      if (decoded.byteLength < minBytes) {
        return null;
      }
      return new BloomFilter(bitCount, hashCount, new Uint8Array(decoded));
    }
    if (desc.bitsHex) {
      const cleaned = desc.bitsHex.trim();
      if (cleaned.length === 0 || cleaned.length % 2 !== 0 || !STRICT_HEX_RE.test(cleaned)) {
        return null;
      }
      const decoded = Buffer.from(cleaned, "hex");
      if (decoded.byteLength < minBytes) {
        return null;
      }
      return new BloomFilter(bitCount, hashCount, new Uint8Array(decoded));
    }
    return null;
  }

  public toDescriptor(): BloomFilterDescriptor {
    return {
      bitCount: this.bitCount,
      numBits: this.bitCount,
      hashCount: this.hashCount,
      numHashes: this.hashCount,
      bitsBase64: Buffer.from(this.bits).toString("base64"),
    };
  }

  public add(digest: Uint8Array): void {
    const [h1, h2] = bloomPairHashes(digest);
    const m = BigInt(this.bitCount);
    const mask = 0xffffffffffffffffn;
    for (let i = 0n; i < BigInt(this.hashCount); i += 1n) {
      const bit = Number(((h1 + i * h2) & mask) % m);
      this.bits[bit >>> 3]! |= 1 << (bit & 7);
    }
  }

  public mightContain(digest: Uint8Array): boolean {
    const [h1, h2] = bloomPairHashes(digest);
    const m = BigInt(this.bitCount);
    const mask = 0xffffffffffffffffn;
    for (let i = 0n; i < BigInt(this.hashCount); i += 1n) {
      const bit = Number(((h1 + i * h2) & mask) % m);
      if ((this.bits[bit >>> 3]! & (1 << (bit & 7))) === 0) {
        return false;
      }
    }
    return true;
  }
}

interface LoadedSegment {
  readonly entry: SegmentManifestEntry;
  readonly digests: Uint8Array;
  readonly bloom: BloomFilter | null;
}

interface ReplicaSnapshot {
  readonly projectKey: string;
  readonly envKey: string;
  readonly epoch: number;
  readonly etag: string;
  readonly syncedAtMs: number;
  readonly segments: ReadonlyMap<string, LoadedSegment>;
}

interface DiskCachePayload {
  readonly projectKey: string;
  readonly envKey: string;
  readonly epoch: number;
  readonly etag: string;
  readonly syncedAtMs: number;
  readonly segments: Array<{
    readonly entry: SegmentManifestEntry;
    readonly digestsBase64?: string;
    readonly bloom?: BloomFilterDescriptor;
  }>;
}

interface LookupCacheEntry {
  readonly member: boolean;
  readonly expiresAtMs: number;
}

export interface EnrichResult {
  readonly enriched: EvaluationContext;
  readonly status: SegmentStatus;
  readonly bigSegmentsStatus: BigSegmentsStatus;
  readonly epoch: number;
}

export class SegmentReplica {
  private readonly endpoint: string;
  private readonly apiKey: string;
  private readonly service: string;
  private readonly cacheDir: string;
  private readonly pollIntervalMs: number;
  private readonly staleAfterMs: number;
  private readonly lookupTtlMs: number;
  private readonly enableSse: boolean;
  private readonly fetchImpl: typeof fetch;
  private readonly metrics?: ToggleNodeMetrics;
  private readonly nowFn: () => number;
  private readonly onWarn: (msg: string) => void;

  private snap: ReplicaSnapshot | null = null;
  private readonly lookupCache = new Map<string, LookupCacheEntry>();
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private sseAbort: AbortController | null = null;
  private syncInFlight: Promise<void> | null = null;
  private syncPending = false;
  private stopped = false;

  constructor(options: SegmentReplicaOptions) {
    this.endpoint = (options.endpoint ?? "").trim().replace(/\/+$/, "");
    this.apiKey = (options.apiKey ?? "").trim();
    this.service = (options.service ?? "").trim();
    this.cacheDir = (options.cacheDir ?? "").trim();
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_SEGMENT_POLL_INTERVAL_MS;
    this.staleAfterMs = options.staleAfterMs ?? DEFAULT_SEGMENT_STALE_AFTER_MS;
    this.lookupTtlMs = options.lookupTtlMs ?? DEFAULT_SEGMENT_LOOKUP_TTL_MS;
    this.enableSse = options.enableSse ?? false;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.metrics = options.metrics;
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.onWarn = options.onWarn ?? (() => {});

    if (this.cacheDir) {
      this.loadDiskCache();
    }
  }

  public epoch(): number {
    return this.snap?.epoch ?? 0;
  }

  public hasLookupSegments(): boolean {
    if (!this.snap) {
      return false;
    }
    for (const seg of this.snap.segments.values()) {
      if (resolveEntryMode(seg.entry) === "lookup") {
        return true;
      }
    }
    return false;
  }

  public setStaticSnapshot(
    manifest: SegmentManifest,
    digestsBySegment: Record<string, readonly Uint8Array[]>,
    syncedAtMs?: number,
  ): void {
    const segs = new Map<string, LoadedSegment>();
    for (const entry of manifest.segments) {
      const packed = sortAndDedupeDigests(digestsBySegment[entry.segmentKey] ?? []);
      segs.set(entry.segmentKey, {
        entry,
        digests: packed,
        bloom: BloomFilter.fromDescriptor(entry.bloom),
      });
    }
    const next: ReplicaSnapshot = {
      projectKey: manifest.projectKey,
      envKey: manifest.envKey || manifest.environmentKey || "",
      epoch: manifest.epoch,
      etag: "",
      syncedAtMs: syncedAtMs ?? this.nowFn(),
      segments: segs,
    };
    if (this.cacheDir) {
      this.saveDiskCache(next);
    }
    this.snap = next;
    this.lookupCache.clear();
    this.reportHealth();
  }

  public async start(bootstrapTimeoutMs = 2_000): Promise<void> {
    if (this.stopped || !this.endpoint || this.endpoint.toLowerCase() === "disabled") {
      return;
    }
    try {
      await this.syncOnce(bootstrapTimeoutMs);
    } catch (err) {
      this.onWarn(
        `toggle segment replica initial sync failed; falling back to cache/fail-closed: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
      this.reportHealth();
    }
    if (this.stopped) {
      return;
    }
    if (this.pollTimer === null) {
      this.pollTimer = setInterval(() => {
        void this.syncOnce().catch(() => {
          this.reportHealth();
        });
      }, this.pollIntervalMs);
      this.pollTimer.unref?.();
    }
    if (this.enableSse) {
      this.startSseLoop();
    }
  }

  public stop(): void {
    this.stopped = true;
    if (this.pollTimer !== null) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.sseAbort !== null) {
      this.sseAbort.abort();
      this.sseAbort = null;
    }
  }

  public async syncOnce(timeoutMs?: number): Promise<void> {
    if (!this.endpoint || this.endpoint.toLowerCase() === "disabled") {
      return;
    }
    if (this.syncInFlight) {
      // Remember that another sync (e.g. SSE invalidation) was requested while in flight.
      this.syncPending = true;
      return this.syncInFlight;
    }
    const run = (async () => {
      do {
        this.syncPending = false;
        if (this.snap && this.snap.epoch > 0) {
          const applied = await this.tryDeltaSync(timeoutMs);
          if (!applied) {
            await this.fullSync(timeoutMs);
          }
        } else {
          await this.fullSync(timeoutMs);
        }
      } while (this.syncPending && !this.stopped);
    })();
    this.syncInFlight = run;
    try {
      await run;
    } finally {
      if (this.syncInFlight === run) {
        this.syncInFlight = null;
      }
    }
  }

  public getStatus(): { status: SegmentStatus; bigSegmentsStatus: BigSegmentsStatus } {
    const snap = this.snap;
    if (!snap) {
      return { status: "unavailable", bigSegmentsStatus: "STORE_ERROR" };
    }
    const stale = this.isSnapshotStale(snap);
    if (stale) {
      return { status: "stale", bigSegmentsStatus: "BIG_SEGMENT_STALE" };
    }
    return { status: "ok", bigSegmentsStatus: "HEALTHY" };
  }

  /**
   * Synchronous enrichment for replica-mode segments (and already-cached lookup results).
   */
  public enrichContext(cleanCtx: EvaluationContext): EnrichResult {
    return this.enrichContextInternal(cleanCtx, undefined);
  }

  /**
   * Async enrichment that also queries `/relay/v1/segments/lookup` for any `lookup`-mode
   * segments where the negative-only Bloom filter returned `mightContain === true` and
   * the lookup TTL cache missed.
   */
  public async enrichContextAsync(cleanCtx: EvaluationContext): Promise<EnrichResult> {
    const snap = this.snap;
    if (!snap) {
      return this.enrichContextInternal(cleanCtx, undefined);
    }
    const lookupResults = new Map<string, boolean | undefined>();
    for (const seg of snap.segments.values()) {
      if (resolveEntryMode(seg.entry) !== "lookup") {
        continue;
      }
      const segStale = this.isSegmentStale(snap, seg.entry);
      const policy = resolveEntryStalePolicy(seg.entry);
      if (segStale && policy === "fail_closed") {
        continue;
      }
      const pepper = resolveEntryPepper(seg.entry);
      if (!pepper) {
        // Missing pepperKey -> fail closed as unknown (omit slot) rather than HMACing with "".
        continue;
      }
      const attrs = resolveEntryAttributes(seg.entry);
      const { tuple, ok } = canonicalizeSubjectTuple(attrs, cleanCtx);
      if (!ok) {
        continue;
      }
      const digest = computeBigSegmentDigest(
        pepper,
        snap.projectKey,
        snap.envKey,
        seg.entry.segmentKey,
        tuple,
      );
      if (seg.bloom && !seg.bloom.mightContain(digest)) {
        lookupResults.set(seg.entry.segmentKey, false);
        continue;
      }
      const hexDigest = Buffer.from(digest).toString("hex");
      const cacheKey = `${seg.entry.segmentKey}:${seg.entry.generationId}:${hexDigest}`;
      const now = this.nowFn();
      const cached = this.lookupCache.get(cacheKey);
      if (cached && cached.expiresAtMs > now) {
        lookupResults.set(seg.entry.segmentKey, cached.member);
        continue;
      }
      const started = performance.now();
      const remote = await this.remoteLookup(seg.entry.segmentKey, seg.entry.generationId, hexDigest);
      const elapsedMs = performance.now() - started;
      if (remote !== undefined) {
        const ttlMs =
          remote.ttlSeconds && remote.ttlSeconds > 0
            ? remote.ttlSeconds * 1000
            : this.lookupTtlMs;
        this.putLookupCache(cacheKey, { member: remote.member, expiresAtMs: now + ttlMs });
        this.metrics?.recordSegmentLookup(remote.member ? "hit" : "miss", "lookup", elapsedMs);
        lookupResults.set(seg.entry.segmentKey, remote.member);
      } else {
        this.metrics?.recordSegmentLookup("error", "lookup", elapsedMs);
      }
    }
    return this.enrichContextInternal(cleanCtx, lookupResults);
  }

  private enrichContextInternal(
    cleanCtx: EvaluationContext,
    precomputedLookups: Map<string, boolean | undefined> | undefined,
  ): EnrichResult {
    const snap = this.snap;
    const enriched: Record<string, unknown> = { ...cleanCtx };

    if (!snap) {
      this.metrics?.recordSegmentHealth("unavailable", 0);
      enriched["toggle"] = { seg: {}, st: "unavailable", epoch: 0 };
      return {
        enriched: enriched as EvaluationContext,
        status: "unavailable",
        bigSegmentsStatus: "STORE_ERROR",
        epoch: 0,
      };
    }

    const lagSeconds = Math.max(0, (this.nowFn() - snap.syncedAtMs) / 1000);
    const anyStale = this.isSnapshotStale(snap);
    const overallStatus: SegmentStatus = anyStale ? "stale" : "ok";
    const bigSegmentsStatus: BigSegmentsStatus = anyStale ? "BIG_SEGMENT_STALE" : "HEALTHY";
    this.metrics?.recordSegmentHealth(overallStatus, lagSeconds);

    const segSlots: Record<string, boolean> = {};
    for (const seg of snap.segments.values()) {
      const slot = seg.entry.slot.trim();
      if (!slot) {
        continue;
      }
      const mode = resolveEntryMode(seg.entry);
      const segStale = this.isSegmentStale(snap, seg.entry);
      const policy = resolveEntryStalePolicy(seg.entry);
      if (segStale && policy === "fail_closed") {
        this.metrics?.recordSegmentLookup("stale_unknown", mode, 0);
        continue; // Omit slot -> fail closed on both `eq true` and `eq false`
      }

      const attrs = resolveEntryAttributes(seg.entry);
      const { tuple, ok } = canonicalizeSubjectTuple(attrs, cleanCtx);
      if (!ok) {
        this.metrics?.recordSegmentLookup("unknown", mode, 0);
        continue; // Missing/empty attribute -> omit slot
      }

      const pepper = resolveEntryPepper(seg.entry);
      if (!pepper) {
        this.metrics?.recordSegmentLookup("unknown", mode, 0);
        continue; // Missing pepperKey -> omit slot so exclusions never fail open
      }

      switch (mode) {
        case "replicated": {
          const started = performance.now();
          const digest = computeBigSegmentDigest(
            pepper,
            snap.projectKey,
            snap.envKey,
            seg.entry.segmentKey,
            tuple,
          );
          const hit = containsSortedDigest(seg.digests, digest);
          segSlots[slot] = hit;
          this.metrics?.recordSegmentLookup(
            hit ? "hit" : "miss",
            "replicated",
            performance.now() - started,
          );
          break;
        }
        case "lookup": {
          if (precomputedLookups && precomputedLookups.has(seg.entry.segmentKey)) {
            const val = precomputedLookups.get(seg.entry.segmentKey);
            if (val !== undefined) {
              segSlots[slot] = val;
            }
            break;
          }
          // Synchronous fallback: check negative-only Bloom filter and TTL cache.
          const started = performance.now();
          const digest = computeBigSegmentDigest(
            pepper,
            snap.projectKey,
            snap.envKey,
            seg.entry.segmentKey,
            tuple,
          );
          if (seg.bloom && !seg.bloom.mightContain(digest)) {
            segSlots[slot] = false;
            this.metrics?.recordSegmentLookup(
              "bloom_negative",
              "lookup",
              performance.now() - started,
            );
            break;
          }
          const hexDigest = Buffer.from(digest).toString("hex");
          const cached = this.lookupCache.get(
            `${seg.entry.segmentKey}:${seg.entry.generationId}:${hexDigest}`,
          );
          if (cached && cached.expiresAtMs > this.nowFn()) {
            segSlots[slot] = cached.member;
            this.metrics?.recordSegmentLookup(
              cached.member ? "hit" : "miss",
              "lookup",
              performance.now() - started,
            );
          } else {
            this.metrics?.recordSegmentLookup("unknown", "lookup", performance.now() - started);
          }
          break;
        }
        default:
          assertNever(mode);
      }
    }

    enriched["toggle"] = {
      seg: segSlots,
      st: overallStatus,
      epoch: snap.epoch,
    };

    return {
      enriched: enriched as EvaluationContext,
      status: overallStatus,
      bigSegmentsStatus,
      epoch: snap.epoch,
    };
  }

  private isSegmentStale(snap: ReplicaSnapshot, entry: SegmentManifestEntry): boolean {
    const maxAgeMs = resolveEntryStaleAfterMs(entry, this.staleAfterMs);
    return this.nowFn() - snap.syncedAtMs > maxAgeMs;
  }

  private isSnapshotStale(snap: ReplicaSnapshot): boolean {
    if (snap.segments.size === 0) {
      return this.nowFn() - snap.syncedAtMs > this.staleAfterMs;
    }
    for (const seg of snap.segments.values()) {
      if (this.isSegmentStale(snap, seg.entry)) {
        return true;
      }
    }
    return false;
  }

  private reportHealth(): void {
    const snap = this.snap;
    if (!snap) {
      this.metrics?.recordSegmentHealth("unavailable", 0);
      return;
    }
    const lag = Math.max(0, (this.nowFn() - snap.syncedAtMs) / 1000);
    this.metrics?.recordSegmentHealth(this.isSnapshotStale(snap) ? "stale" : "ok", lag);
  }

  private putLookupCache(key: string, entry: LookupCacheEntry): void {
    const now = this.nowFn();
    if (this.lookupCache.size >= MAX_LOOKUP_CACHE_ENTRIES) {
      for (const [k, v] of this.lookupCache) {
        if (v.expiresAtMs <= now) {
          this.lookupCache.delete(k);
        }
      }
      while (this.lookupCache.size >= MAX_LOOKUP_CACHE_ENTRIES) {
        const oldest = this.lookupCache.keys().next().value;
        if (oldest === undefined) {
          break;
        }
        this.lookupCache.delete(oldest);
      }
    }
    this.lookupCache.set(key, entry);
  }

  private headers(extra?: Record<string, string>): Record<string, string> {
    const h: Record<string, string> = {
      Accept: "application/json",
      "User-Agent": userAgent(),
      "X-Toggle-SDK": `toggle-node/${VERSION}`,
      ...(extra ?? {}),
    };
    if (this.service) {
      h["X-Toggle-Source-Name"] = this.service;
      h["X-Toggle-Service"] = this.service;
    }
    if (this.apiKey) {
      h["X-API-Key"] = this.apiKey;
      h["Authorization"] = `Bearer ${this.apiKey}`;
    }
    return h;
  }

  private headersForUrl(targetUrl: string, extra?: Record<string, string>): Record<string, string> {
    const h: Record<string, string> = {
      "User-Agent": userAgent(),
      ...(extra ?? {}),
    };
    if (this.service) {
      h["X-Toggle-Source-Name"] = this.service;
      h["X-Toggle-Service"] = this.service;
    }
    if (this.apiKey && this.endpoint) {
      try {
        if (new URL(targetUrl).origin === new URL(this.endpoint).origin) {
          h["X-API-Key"] = this.apiKey;
          h["Authorization"] = `Bearer ${this.apiKey}`;
        }
      } catch {
        // Malformed URL -> do not attach credentials.
      }
    }
    return h;
  }

  private async readBoundedBytes(resp: Response, maxBytes: number): Promise<Uint8Array> {
    const clHeader = resp.headers.get("Content-Length");
    if (clHeader) {
      const parsedLen = Number.parseInt(clHeader, 10);
      if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
        throw new Error(`segment chunk Content-Length ${parsedLen} exceeds cap ${maxBytes} bytes`);
      }
    }
    if (!resp.body || typeof resp.body.getReader !== "function") {
      const buf = new Uint8Array(await resp.arrayBuffer());
      if (buf.byteLength > maxBytes) {
        throw new Error(`segment chunk length ${buf.byteLength} exceeds cap ${maxBytes} bytes`);
      }
      return buf;
    }
    const reader = resp.body.getReader();
    const parts: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new Error(`segment chunk stream exceeds cap ${maxBytes} bytes`);
          }
          parts.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const p of parts) {
      out.set(p, offset);
      offset += p.byteLength;
    }
    return out;
  }

  private async fetchWithTimeout(
    url: string,
    init: RequestInit,
    timeoutMs?: number,
  ): Promise<Response> {
    const controller = timeoutMs && timeoutMs > 0 ? new AbortController() : null;
    const timer =
      controller !== null
        ? setTimeout(() => controller.abort(new Error("segment request timeout")), timeoutMs)
        : null;
    timer?.unref?.();
    try {
      let currentUrl = url;
      let currentInit: RequestInit = {
        ...init,
        redirect: "manual",
        signal: controller?.signal ?? init.signal,
      };
      for (let hops = 0; hops < 10; hops += 1) {
        const resp = await this.fetchImpl(currentUrl, currentInit);
        if (
          resp.status === 301 ||
          resp.status === 302 ||
          resp.status === 303 ||
          resp.status === 307 ||
          resp.status === 308
        ) {
          const location = resp.headers.get("Location");
          if (!location) {
            return resp;
          }
          // Cancel redirect body stream so undici returns the socket to the pool immediately.
          await resp.body?.cancel().catch(() => {});
          const nextUrl = new URL(location, currentUrl).toString();
          const nextMethod =
            resp.status === 303 ||
            ((resp.status === 301 || resp.status === 302) &&
              (currentInit.method ?? "GET").toUpperCase() === "POST")
              ? "GET"
              : currentInit.method;
          // Use a case-insensitive Headers bag to avoid duplicating mixed-case headers across hops
          // and strip X-API-Key/Authorization (plus Content-Type on POST->GET downgrade).
          const nextHeaders = new Headers(currentInit.headers);
          nextHeaders.delete("x-api-key");
          nextHeaders.delete("authorization");
          if (nextMethod === "GET") {
            nextHeaders.delete("content-type");
            nextHeaders.delete("content-length");
          }
          for (const [k, v] of Object.entries(this.headersForUrl(nextUrl))) {
            nextHeaders.set(k, v);
          }
          currentUrl = nextUrl;
          currentInit = {
            ...currentInit,
            method: nextMethod,
            body: nextMethod === "GET" ? undefined : currentInit.body,
            headers: nextHeaders,
          };
          continue;
        }
        return resp;
      }
      throw new Error("segment request exceeded 10 redirects");
    } finally {
      if (timer !== null) {
        clearTimeout(timer);
      }
    }
  }

  private async tryDeltaSync(timeoutMs?: number): Promise<boolean> {
    const cur = this.snap;
    if (!cur) {
      return false;
    }
    const url = `${this.endpoint}/relay/v1/segments/delta?sinceEpoch=${cur.epoch}`;
    const resp = await this.fetchWithTimeout(url, { method: "GET", headers: this.headers() }, timeoutMs);
    if (resp.status === 304) {
      const refreshed: ReplicaSnapshot = { ...cur, syncedAtMs: this.nowFn() };
      this.snap = refreshed;
      this.reportHealth();
      return true;
    }
    if (resp.status === 404 || resp.status === 410 || resp.status === 409) {
      return false;
    }
    if (!resp.ok) {
      throw new Error(`segment delta failed with status ${resp.status}`);
    }
    const delta = (await resp.json()) as SegmentDelta;
    if (delta.resetRequired || delta.reset || delta.fullSyncRequired) {
      return false;
    }
    if (delta.fromEpoch !== undefined && delta.fromEpoch !== cur.epoch) {
      return false;
    }
    const allChanges: readonly SegmentDeltaEntry[] = [
      ...(delta.changes ?? []),
      ...(delta.segments ?? []),
    ];
    if (delta.epoch < cur.epoch) {
      return false;
    }
    if (delta.epoch === cur.epoch && allChanges.length === 0) {
      const refreshed: ReplicaSnapshot = { ...cur, syncedAtMs: this.nowFn() };
      this.snap = refreshed;
      this.reportHealth();
      return true;
    }

    const nextSegs = new Map<string, LoadedSegment>(cur.segments);
    for (const ch of allChanges) {
      const existing = nextSegs.get(ch.segmentKey);
      if (!existing) {
        return false; // Unknown segment -> full manifest resync
      }
      const nextEntry: SegmentManifestEntry = ch.generationId
        ? { ...existing.entry, generationId: ch.generationId }
        : existing.entry;
      if (resolveEntryMode(existing.entry) === "lookup") {
        // Lookup-mode delta without a replacement Bloom filter must trigger full sync
        // so stale negative-only Bloom bits never cause false negatives on newly added members.
        if (!ch.bloom) {
          return false;
        }
        const replacementBloom = BloomFilter.fromDescriptor(ch.bloom);
        if (!replacementBloom) {
          return false;
        }
        nextSegs.set(ch.segmentKey, { ...existing, entry: nextEntry, bloom: replacementBloom });
        continue;
      }
      const nextBloom = ch.bloom ? BloomFilter.fromDescriptor(ch.bloom) : existing.bloom;
      const set = new Map<string, Uint8Array>();
      if (!ch.clearAll) {
        const count = existing.digests.byteLength / BIG_SEGMENT_DIGEST_SIZE;
        for (let i = 0; i < count; i += 1) {
          const slice = existing.digests.subarray(i * 32, (i + 1) * 32);
          set.set(Buffer.from(slice).toString("hex"), slice);
        }
      }
      const removeList = [
        ...(ch.removeDigests ?? []),
        ...(ch.removed ?? []),
        ...(ch.removedDigests ?? []),
      ];
      const addList = [
        ...(ch.addDigests ?? []),
        ...(ch.added ?? []),
        ...(ch.addedDigests ?? []),
      ];
      for (const rem of removeList) {
        set.delete(rem.trim().toLowerCase());
      }
      for (const add of addList) {
        let parsed: Uint8Array;
        try {
          parsed = parseDigestHex(add);
        } catch {
          return false; // Malformed delta digest -> fall back to full manifest sync
        }
        set.set(add.trim().toLowerCase(), parsed);
      }
      nextSegs.set(ch.segmentKey, {
        ...existing,
        entry: nextEntry,
        digests: sortAndDedupeDigests([...set.values()]),
        bloom: nextBloom,
      });
    }

    const next: ReplicaSnapshot = {
      projectKey: cur.projectKey,
      envKey: cur.envKey,
      epoch: delta.epoch,
      etag: cur.etag,
      syncedAtMs: this.nowFn(),
      segments: nextSegs,
    };
    if (this.cacheDir) {
      this.saveDiskCache(next);
    }
    this.snap = next;
    this.lookupCache.clear();
    this.reportHealth();
    return true;
  }

  private async fullSync(timeoutMs?: number): Promise<void> {
    const reqHeaders = this.headers();
    if (this.snap?.etag) {
      reqHeaders["If-None-Match"] = this.snap.etag;
    }
    const resp = await this.fetchWithTimeout(
      `${this.endpoint}/relay/v1/segments/manifest`,
      { method: "GET", headers: reqHeaders },
      timeoutMs,
    );
    if (resp.status === 304 && this.snap) {
      this.snap = { ...this.snap, syncedAtMs: this.nowFn() };
      this.reportHealth();
      return;
    }
    if (!resp.ok) {
      throw new Error(`segment manifest failed with status ${resp.status}`);
    }
    const manifest = (await resp.json()) as SegmentManifest;
    const nextSegs = new Map<string, LoadedSegment>();

    for (const entry of manifest.segments ?? []) {
      const bloom = BloomFilter.fromDescriptor(entry.bloom);
      if (resolveEntryMode(entry) === "lookup") {
        nextSegs.set(entry.segmentKey, { entry, digests: new Uint8Array(0), bloom });
        continue;
      }
      const prev = this.snap?.segments.get(entry.segmentKey);
      if (
        prev &&
        entry.generationId &&
        prev.entry.generationId === entry.generationId &&
        resolveEntryMode(prev.entry) === "replicated"
      ) {
        nextSegs.set(entry.segmentKey, { entry, digests: prev.digests, bloom });
        continue;
      }
      const chunkIndices: number[] =
        entry.chunks && entry.chunks.length > 0
          ? entry.chunks.map((c, idx) => c.seq ?? c.index ?? idx)
          : Array.from({ length: entry.chunkCount ?? 0 }, (_, idx) => idx);
      const chunkDigests: Uint8Array[] = [];
      for (const idx of chunkIndices) {
        const chunkMeta = entry.chunks?.find((c) => (c.seq ?? c.index) === idx);
        const chunkUrl =
          chunkMeta?.url && /^https?:\/\//i.test(chunkMeta.url)
            ? chunkMeta.url
            : chunkMeta?.url
              ? `${this.endpoint}${chunkMeta.url.startsWith("/") ? "" : "/"}${chunkMeta.url}`
              : `${this.endpoint}/relay/v1/segments/snapshot/${encodeURIComponent(
                  entry.segmentKey,
                )}/${encodeURIComponent(entry.generationId)}/chunk/${idx}`;
        const cResp = await this.fetchWithTimeout(
          chunkUrl,
          {
            method: "GET",
            headers: this.headersForUrl(chunkUrl, {
              Accept: "application/octet-stream",
              "Accept-Encoding": "identity",
            }),
          },
          timeoutMs,
        );
        if (!cResp.ok) {
          throw new Error(`segment chunk ${entry.segmentKey}[${idx}] failed with status ${cResp.status}`);
        }
        const buf = await this.readBoundedBytes(cResp, MAX_SEGMENT_CHUNK_BYTES);
        if (chunkMeta?.sha256) {
          const actualSha = createHash("sha256").update(buf).digest("hex");
          if (actualSha !== chunkMeta.sha256.trim().toLowerCase()) {
            throw new Error(`segment chunk ${entry.segmentKey}[${idx}] sha256 mismatch`);
          }
        }
        const decoded = decodeSortedDigests(buf);
        const count = decoded.byteLength / BIG_SEGMENT_DIGEST_SIZE;
        for (let j = 0; j < count; j += 1) {
          chunkDigests.push(decoded.subarray(j * 32, (j + 1) * 32));
        }
      }
      nextSegs.set(entry.segmentKey, {
        entry,
        digests: sortAndDedupeDigests(chunkDigests),
        bloom,
      });
    }

    const next: ReplicaSnapshot = {
      projectKey: manifest.projectKey,
      envKey: manifest.envKey || manifest.environmentKey || "",
      epoch: manifest.epoch,
      etag: resp.headers.get("ETag") ?? "",
      syncedAtMs: this.nowFn(),
      segments: nextSegs,
    };
    if (this.cacheDir) {
      this.saveDiskCache(next);
    }
    this.snap = next;
    this.lookupCache.clear();
    this.reportHealth();
  }

  private async remoteLookup(
    segmentKey: string,
    generationId: string,
    digestHex: string,
  ): Promise<{ member: boolean; ttlSeconds?: number } | undefined> {
    if (!this.endpoint || this.endpoint.toLowerCase() === "disabled") {
      return undefined;
    }
    try {
      const resp = await this.fetchWithTimeout(
        `${this.endpoint}/relay/v1/segments/lookup`,
        {
          method: "POST",
          headers: this.headers({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            segmentKey,
            generationId,
            digest: digestHex,
            digestHex,
          }),
        },
        2_000,
      );
      if (!resp.ok) {
        return undefined;
      }
      const body = (await resp.json()) as { member?: boolean; ttlSeconds?: number };
      if (typeof body.member !== "boolean") {
        return undefined;
      }
      return {
        member: body.member,
        ttlSeconds: typeof body.ttlSeconds === "number" ? body.ttlSeconds : undefined,
      };
    } catch {
      return undefined;
    }
  }

  private startSseLoop(): void {
    const controller = new AbortController();
    this.sseAbort = controller;
    void (async () => {
      let backoffMs = 1_000;
      while (!this.stopped && !controller.signal.aborted) {
        try {
          const resp = await this.fetchImpl(`${this.endpoint}/relay/v1/segments/stream`, {
            method: "GET",
            headers: this.headers({ Accept: "text/event-stream" }),
            signal: controller.signal,
          });
          if (resp.ok && resp.body) {
            backoffMs = 1_000;
            const reader = resp.body.getReader();
            const decoder = new TextDecoder();
            let buf = "";
            try {
              while (!this.stopped && !controller.signal.aborted) {
                const { done, value } = await reader.read();
                if (done) {
                  break;
                }
                buf += decoder.decode(value, { stream: true });
                let idx = buf.indexOf("\n");
                while (idx >= 0) {
                  const line = buf.slice(0, idx).trim();
                  buf = buf.slice(idx + 1);
                  if (line.startsWith("data:")) {
                    void this.syncOnce().catch(() => {
                      this.reportHealth();
                    });
                  }
                  idx = buf.indexOf("\n");
                }
              }
            } finally {
              reader.releaseLock();
            }
          }
        } catch {
          // Transient SSE drop -> exponential backoff reconnect while 30s ETag polling stays active.
        }
        if (this.stopped || controller.signal.aborted) {
          break;
        }
        await new Promise<void>((resolve) => {
          const onAbort = () => {
            clearTimeout(t);
            resolve();
          };
          const t = setTimeout(() => {
            controller.signal.removeEventListener("abort", onAbort);
            resolve();
          }, backoffMs);
          t.unref?.();
          controller.signal.addEventListener("abort", onAbort, { once: true });
        });
        backoffMs = Math.min(backoffMs * 2, 30_000);
      }
    })();
  }

  private cacheFilePath(): string {
    return join(this.cacheDir, "toggle-segments-l2.json");
  }

  private saveDiskCache(snap: ReplicaSnapshot): void {
    try {
      mkdirSync(this.cacheDir, { recursive: true, mode: 0o700 });
      const payload: DiskCachePayload = {
        projectKey: snap.projectKey,
        envKey: snap.envKey,
        epoch: snap.epoch,
        etag: snap.etag,
        syncedAtMs: snap.syncedAtMs,
        segments: [...snap.segments.values()].map((s) => ({
          entry: s.entry,
          digestsBase64: Buffer.from(s.digests).toString("base64"),
          bloom: s.bloom?.toDescriptor(),
        })),
      };
      const tmp = `${this.cacheFilePath()}.tmp.${process.pid}.${Date.now()}`;
      writeFileSync(tmp, JSON.stringify(payload), { mode: 0o600 });
      renameSync(tmp, this.cacheFilePath());
    } catch (err) {
      this.onWarn(
        `toggle segment L2 disk cache write failed: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  }

  private loadDiskCache(): void {
    try {
      const raw = readFileSync(this.cacheFilePath(), "utf8");
      const parsed = JSON.parse(raw) as DiskCachePayload;
      const segs = new Map<string, LoadedSegment>();
      for (const item of parsed.segments ?? []) {
        const digests = item.digestsBase64
          ? new Uint8Array(Buffer.from(item.digestsBase64, "base64"))
          : new Uint8Array(0);
        segs.set(item.entry.segmentKey, {
          entry: item.entry,
          digests,
          bloom: BloomFilter.fromDescriptor(item.bloom ?? item.entry.bloom),
        });
      }
      this.snap = {
        projectKey: parsed.projectKey,
        envKey: parsed.envKey,
        epoch: parsed.epoch,
        etag: parsed.etag,
        syncedAtMs: parsed.syncedAtMs,
        segments: segs,
      };
      this.reportHealth();
    } catch {
      // Missing or corrupted cache is ignored; fresh sync will populate it.
    }
  }
}
