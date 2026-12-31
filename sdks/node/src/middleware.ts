// SPDX-License-Identifier: MIT
import { createHash } from "node:crypto";
import type { ToggleNodeClient } from "./client.js";
import {
  bindScope,
  getActiveClaims,
  type EvaluationContext,
  type FlagValue,
  type Scope,
  type VerifiedClaims,
} from "./scopes.js";
import type { BigSegmentsStatus } from "./segments.js";
import { VERSION, VERSION_HEADER } from "./version.js";

export type BooleanAllowList = Readonly<Record<string, boolean>>;
export type TypedAllowList = Readonly<Record<string, FlagValue>>;

export interface SnapshotPayload {
  readonly enabled: boolean;
  readonly flags: Record<string, boolean>;
  readonly pollAfterSeconds: number;
  readonly bigSegmentsStatus?: BigSegmentsStatus;
}

export interface TypedSnapshotPayload {
  readonly enabled: boolean;
  readonly flags: Record<string, FlagValue>;
  readonly pollAfterSeconds: number;
  readonly bigSegmentsStatus?: BigSegmentsStatus;
}

export interface BootstrapSnapshot extends SnapshotPayload {
  readonly version: string;
  readonly evaluatedAt: string;
  readonly etag: string;
}

export interface SnapshotHandlerOptions<TReq> {
  readonly client: ToggleNodeClient;
  readonly allowList: BooleanAllowList;
  readonly getClaims: (req: TReq) => VerifiedClaims | undefined | Promise<VerifiedClaims | undefined>;
  readonly pollAfterSeconds?: number;
  readonly rateLimitPerMinute?: number;
}

const LIMITER_IDLE_TTL_MS = 120_000;
const LIMITER_MAX_BUCKETS = 10_000;

class SubjectRateLimiter {
  private readonly capacity: number;
  private readonly refillPerMs: number;
  private readonly buckets = new Map<string, { tokens: number; lastMs: number }>();
  private lastSweepMs = Date.now();

  constructor(perMinute: number) {
    this.capacity = perMinute;
    this.refillPerMs = perMinute / 60_000;
  }

  private sweep(nowMs: number): void {
    for (const [key, bucket] of this.buckets) {
      if (nowMs - bucket.lastMs < LIMITER_IDLE_TTL_MS) {
        break;
      }
      this.buckets.delete(key);
    }
    this.lastSweepMs = nowMs;
  }

  public allow(subject: string, nowMs = Date.now()): boolean {
    if (this.capacity <= 0) {
      return true;
    }
    if (nowMs - this.lastSweepMs >= 60_000) {
      this.sweep(nowMs);
    }
    const existing = this.buckets.get(subject);
    if (!existing) {
      if (this.buckets.size >= LIMITER_MAX_BUCKETS) {
        const oldestKey = this.buckets.keys().next().value;
        if (oldestKey !== undefined) {
          this.buckets.delete(oldestKey);
        }
      }
      this.buckets.set(subject, { tokens: this.capacity - 1, lastMs: nowMs });
      return true;
    }
    const elapsed = Math.max(0, nowMs - existing.lastMs);
    existing.tokens = Math.min(this.capacity, existing.tokens + elapsed * this.refillPerMs);
    existing.lastMs = nowMs;
    // Refresh insertion order for BOTH allowed and throttled subjects so rate-limited callers cannot be evicted first.
    this.buckets.delete(subject);
    this.buckets.set(subject, existing);
    if (existing.tokens < 1) {
      return false;
    }
    existing.tokens -= 1;
    return true;
  }
}

function canonicalEtag<T extends SnapshotPayload | TypedSnapshotPayload>(
  payload: T,
): { json: string; etag: string } {
  const sortedFlags: Record<string, unknown> = {};
  for (const key of Object.keys(payload.flags).sort()) {
    sortedFlags[key] = payload.flags[key];
  }
  const obj: Record<string, unknown> = {
    enabled: payload.enabled,
    flags: sortedFlags,
    pollAfterSeconds: payload.pollAfterSeconds,
  };
  if (payload.bigSegmentsStatus !== undefined) {
    obj["bigSegmentsStatus"] = payload.bigSegmentsStatus;
  }
  const canonical = JSON.stringify(obj);
  const digest = createHash("sha256").update(canonical, "utf8").digest("hex").slice(0, 32);
  return { json: canonical, etag: `"${digest}"` };
}

function etagMatches(headerValue: string | undefined | null, etag: string): boolean {
  if (!headerValue || !headerValue.trim()) {
    return false;
  }
  return headerValue
    .split(",")
    .map((part) => part.trim())
    .some((candidate) => candidate === "*" || candidate === etag || candidate.replace(/^W\//, "") === etag);
}

function bigSegmentsStatusRank(status: BigSegmentsStatus | undefined): number {
  switch (status) {
    case "STORE_ERROR":
      return 4;
    case "BIG_SEGMENT_STALE":
      return 3;
    case "HEALTHY":
      return 2;
    case "NOT_CONFIGURED":
      return 1;
    default:
      return 0;
  }
}

function mergeBigSegmentsStatus(
  cur: BigSegmentsStatus | undefined,
  next: BigSegmentsStatus | undefined,
): BigSegmentsStatus | undefined {
  if (bigSegmentsStatusRank(next) > bigSegmentsStatusRank(cur)) {
    return next;
  }
  return cur ?? next;
}

async function evaluateSnapshot(
  client: ToggleNodeClient,
  scope: Scope | EvaluationContext,
  allowList: BooleanAllowList,
  pollAfterSeconds: number,
): Promise<{ payload: SnapshotPayload; json: string; etag: string }> {
  const enabled = client.enabled();
  const flags: Record<string, boolean> = {};
  let bigSegmentsStatus: BigSegmentsStatus | undefined;
  for (const key of Object.keys(allowList).sort()) {
    const defVal = Boolean(allowList[key]);
    if (enabled) {
      const details = await client.getBooleanDetails(key, defVal, scope);
      flags[key] = details.value;
      bigSegmentsStatus = mergeBigSegmentsStatus(bigSegmentsStatus, details.bigSegmentsStatus);
    } else {
      flags[key] = defVal;
    }
  }
  const payload: SnapshotPayload =
    bigSegmentsStatus !== undefined
      ? { enabled, flags, pollAfterSeconds, bigSegmentsStatus }
      : { enabled, flags, pollAfterSeconds };
  const { json, etag } = canonicalEtag(payload);
  return { payload, json, etag };
}

/**
 * Evaluates a multi-type BFF `/v1/flags` snapshot (`ADR-0013`) supporting boolean,
 * string, number, and structured JSON object flags along with `bigSegmentsStatus`.
 * Safe to serialize directly to `@ttec/toggle-web` (zero cohort/pepper leakage).
 */
export async function evaluateBFFSnapshot(
  client: ToggleNodeClient,
  scope: Scope | EvaluationContext,
  allowList: TypedAllowList,
  options?: { pollAfterSeconds?: number },
): Promise<{ payload: TypedSnapshotPayload; json: string; etag: string; headers: Record<string, string> }> {
  const pollAfterSeconds = options?.pollAfterSeconds ?? 30;
  const enabled = client.enabled();
  const flags: Record<string, FlagValue> = {};
  let bigSegmentsStatus: BigSegmentsStatus | undefined;

  for (const key of Object.keys(allowList).sort()) {
    const defVal = allowList[key]!;
    if (!enabled) {
      flags[key] = defVal;
      continue;
    }
    if (typeof defVal === "boolean") {
      const res = await client.getBooleanDetails(key, defVal, scope);
      flags[key] = res.value;
      bigSegmentsStatus = mergeBigSegmentsStatus(bigSegmentsStatus, res.bigSegmentsStatus);
    } else if (typeof defVal === "string") {
      const res = await client.getStringDetails(key, defVal, scope);
      flags[key] = res.value;
      bigSegmentsStatus = mergeBigSegmentsStatus(bigSegmentsStatus, res.bigSegmentsStatus);
    } else if (typeof defVal === "number") {
      const res = await client.getNumberDetails(key, defVal, scope);
      flags[key] = res.value;
      bigSegmentsStatus = mergeBigSegmentsStatus(bigSegmentsStatus, res.bigSegmentsStatus);
    } else {
      const res = await client.getObjectDetails(key, defVal, scope);
      flags[key] = res.value;
      bigSegmentsStatus = mergeBigSegmentsStatus(bigSegmentsStatus, res.bigSegmentsStatus);
    }
  }

  const payload: TypedSnapshotPayload =
    bigSegmentsStatus !== undefined
      ? { enabled, flags, pollAfterSeconds, bigSegmentsStatus }
      : { enabled, flags, pollAfterSeconds };
  const { json, etag } = canonicalEtag(payload);
  return {
    payload,
    json,
    etag,
    headers: {
      [VERSION_HEADER]: VERSION,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "private, no-cache",
      Vary: "Authorization",
      ETag: etag,
    },
  };
}

/**
 * Computes a server-side bootstrap snapshot for SSR/BFF hydration (addi-ui & HumanifyOS-UI).
 */
export async function createBootstrapSnapshot(
  client: ToggleNodeClient,
  scope: Scope,
  allowList: BooleanAllowList,
  options?: { pollAfterSeconds?: number },
): Promise<BootstrapSnapshot> {
  const { payload, etag } = await evaluateSnapshot(
    client,
    scope,
    allowList,
    options?.pollAfterSeconds ?? 30,
  );
  return {
    ...payload,
    version: VERSION,
    evaluatedAt: new Date().toISOString(),
    etag,
  };
}

/**
 * Serializes a BootstrapSnapshot into an XSS-safe inline JavaScript assignment
 * for SSR HTML injection (escapes <, >, &, U+2028, U+2029).
 */
export function serializeBootstrapScript(
  snapshot: BootstrapSnapshot,
  globalName = "__TOGGLE_BOOTSTRAP__",
): string {
  const safeJson = JSON.stringify(snapshot)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
  return `window[${JSON.stringify(globalName)}]=${safeJson};window.__APP_CONFIG__=Object.assign({},window.__APP_CONFIG__,{flagsEnabled:${snapshot.enabled}});`;
}

// ---------- Web Fetch API Handler ----------

export function createFetchSnapshotHandler(
  options: SnapshotHandlerOptions<Request>,
): (req: Request) => Promise<Response> {
  const pollAfterSeconds = options.pollAfterSeconds ?? 30;
  const limiter = new SubjectRateLimiter(options.rateLimitPerMinute ?? 60);

  return async (req: Request): Promise<Response> => {
    const baseHeaders: Record<string, string> = {
      [VERSION_HEADER]: VERSION,
    };

    if (req.method !== "GET" && req.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405, headers: baseHeaders });
    }

    const claims = getActiveClaims() ?? (await options.getClaims(req));
    if (!claims) {
      return new Response("Unauthorized", { status: 401, headers: baseHeaders });
    }

    const subject = claims.subject || claims.scope.targetingKey() || "anonymous";
    if (!limiter.allow(subject)) {
      return new Response("Too Many Requests", {
        status: 429,
        headers: { ...baseHeaders, "Retry-After": "60" },
      });
    }

    const { json, etag } = await evaluateSnapshot(
      options.client,
      claims.scope,
      options.allowList,
      pollAfterSeconds,
    );

    const headers: Record<string, string> = {
      ...baseHeaders,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "private, no-cache",
      Vary: "Authorization",
      ETag: etag,
    };

    if (etagMatches(req.headers.get("if-none-match"), etag)) {
      return new Response(null, { status: 304, headers });
    }

    return new Response(req.method === "HEAD" ? null : json, { status: 200, headers });
  };
}

// ---------- Express Middleware & Snapshot Handler ----------

export interface ExpressRequestLike {
  readonly method: string;
  readonly headers: Record<string, string | string[] | undefined>;
}

export interface ExpressResponseLike {
  setHeader(name: string, value: string): unknown;
  status(code: number): ExpressResponseLike;
  send(body?: string): unknown;
  end(): unknown;
}

export type ExpressNextLike = (err?: unknown) => void;

function readHeader(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  const val = headers[name.toLowerCase()] ?? headers[name];
  if (Array.isArray(val)) {
    return val[0];
  }
  return val;
}

export function expressScopeMiddleware(
  getClaims: (req: ExpressRequestLike) => VerifiedClaims | undefined | Promise<VerifiedClaims | undefined>,
): (req: ExpressRequestLike, res: ExpressResponseLike, next: ExpressNextLike) => void {
  return (req, res, next) => {
    res.setHeader(VERSION_HEADER, VERSION);
    void Promise.resolve(getClaims(req))
      .then((claims) => {
        if (!claims) {
          next();
          return;
        }
        bindScope(claims, () => next());
      })
      .catch((err) => next(err));
  };
}

export function expressSnapshotHandler(
  options: SnapshotHandlerOptions<ExpressRequestLike>,
): (req: ExpressRequestLike, res: ExpressResponseLike) => Promise<void> {
  const pollAfterSeconds = options.pollAfterSeconds ?? 30;
  const limiter = new SubjectRateLimiter(options.rateLimitPerMinute ?? 60);

  return async (req, res) => {
    res.setHeader(VERSION_HEADER, VERSION);
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.status(405).end();
      return;
    }

    const claims = getActiveClaims() ?? (await options.getClaims(req));
    if (!claims) {
      res.status(401).send("Unauthorized");
      return;
    }

    const subject = claims.subject || claims.scope.targetingKey() || "anonymous";
    if (!limiter.allow(subject)) {
      res.setHeader("Retry-After", "60");
      res.status(429).send("Too Many Requests");
      return;
    }

    const { json, etag } = await evaluateSnapshot(
      options.client,
      claims.scope,
      options.allowList,
      pollAfterSeconds,
    );

    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "private, no-cache");
    res.setHeader("Vary", "Authorization");
    res.setHeader("ETag", etag);

    if (etagMatches(readHeader(req.headers, "if-none-match"), etag)) {
      res.status(304).end();
      return;
    }
    res.status(200).send(req.method === "HEAD" ? "" : json);
  };
}

// ---------- Fastify Hook & Snapshot Handler ----------

export interface FastifyRequestLike {
  readonly method: string;
  readonly headers: Record<string, string | string[] | undefined>;
}

export interface FastifyReplyLike {
  header(name: string, value: string): FastifyReplyLike;
  code(statusCode: number): FastifyReplyLike;
  send(payload?: unknown): unknown;
}

export function fastifyScopeHook(
  getClaims: (req: FastifyRequestLike) => VerifiedClaims | undefined | Promise<VerifiedClaims | undefined>,
): (req: FastifyRequestLike, reply: FastifyReplyLike, done: (err?: Error) => void) => void {
  return (req, reply, done) => {
    reply.header(VERSION_HEADER, VERSION);
    void Promise.resolve(getClaims(req))
      .then((claims) => {
        if (!claims) {
          done();
          return;
        }
        bindScope(claims, () => done());
      })
      .catch((err) => done(err instanceof Error ? err : new Error(String(err))));
  };
}

export function fastifySnapshotHandler(
  options: SnapshotHandlerOptions<FastifyRequestLike>,
): (req: FastifyRequestLike, reply: FastifyReplyLike) => Promise<unknown> {
  const pollAfterSeconds = options.pollAfterSeconds ?? 30;
  const limiter = new SubjectRateLimiter(options.rateLimitPerMinute ?? 60);

  return async (req, reply) => {
    reply.header(VERSION_HEADER, VERSION);
    if (req.method !== "GET" && req.method !== "HEAD") {
      return reply.code(405).send();
    }

    const claims = getActiveClaims() ?? (await options.getClaims(req));
    if (!claims) {
      return reply.code(401).send("Unauthorized");
    }

    const subject = claims.subject || claims.scope.targetingKey() || "anonymous";
    if (!limiter.allow(subject)) {
      reply.header("Retry-After", "60");
      return reply.code(429).send("Too Many Requests");
    }

    const { json, etag } = await evaluateSnapshot(
      options.client,
      claims.scope,
      options.allowList,
      pollAfterSeconds,
    );

    reply
      .header("Content-Type", "application/json; charset=utf-8")
      .header("Cache-Control", "private, no-cache")
      .header("Vary", "Authorization")
      .header("ETag", etag);

    if (etagMatches(readHeader(req.headers, "if-none-match"), etag)) {
      return reply.code(304).send();
    }
    return reply.code(200).send(req.method === "HEAD" ? "" : json);
  };
}
