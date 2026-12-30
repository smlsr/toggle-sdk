import { ToggleNodeMetrics } from "./otel.js";
import {
  assertNever,
  type EvaluationContext,
  type EvaluationReason,
  type FlagValue,
} from "./scopes.js";
import { userAgent } from "./version.js";
import { classifyWatcherOutcome, type WatcherTelemetry } from "./watcher.js";

export interface GOFFRule {
  readonly name?: string;
  readonly query?: string;
  readonly variation?: string;
  readonly percentage?: Record<string, number>;
  readonly disable?: boolean;
}

export interface GOFFFlagDefinition {
  readonly variations: Record<string, FlagValue>;
  readonly targeting?: readonly GOFFRule[];
  readonly defaultRule?: GOFFRule;
  readonly bucketingKey?: string;
  readonly disable?: boolean;
  readonly version?: string;
  readonly metadata?: {
    readonly dependsOn?: Record<string, FlagValue>;
    readonly exclusionGroup?: string;
    readonly [key: string]: unknown;
  };
}

export type GOFFFlagDocument = Record<string, GOFFFlagDefinition>;

export interface EvaluationDetails<T extends FlagValue = FlagValue> {
  readonly flagKey: string;
  readonly value: T;
  readonly variant: string;
  readonly reason: EvaluationReason;
  readonly errorCode: string;
  readonly errorMessage: string;
  readonly version: string;
}

type QueryOperator = "eq" | "neq" | "in" | "co" | "sw" | "ew" | "lt" | "lte" | "gt" | "gte";

const CLAUSE_REGEX = /^\s*([A-Za-z0-9_.\-]+)\s+(eq|neq|in|co|sw|ew|lt|lte|gt|gte)\s+(.+?)\s*$/;
const MAX_PREREQ_DEPTH = 8;

function fnv1a32(text: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash;
}

function bucketPercentage(flagKey: string, bucketingKey: string): number {
  return (fnv1a32(`${flagKey}:${bucketingKey}`) % 100000) / 1000;
}

function splitCsv(text: string): string[] {
  const parts: string[] = [];
  let current = "";
  let quote: string | null = null;
  for (const ch of text) {
    if (quote) {
      current += ch;
      if (ch === quote) {
        quote = null;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
    } else if (ch === ",") {
      parts.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim().length > 0) {
    parts.push(current.trim());
  }
  return parts;
}

function parseLiteral(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    const inner = trimmed.slice(1, -1).trim();
    return inner ? splitCsv(inner).map(parseLiteral) : [];
  }
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  if (trimmed === "true") {
    return true;
  }
  if (trimmed === "false") {
    return false;
  }
  const num = Number(trimmed);
  if (!Number.isNaN(num) && trimmed !== "") {
    return num;
  }
  return trimmed;
}

function evaluateClause(clause: string, ctx: EvaluationContext): boolean {
  const match = CLAUSE_REGEX.exec(clause);
  if (!match) {
    return false;
  }
  const attr = match[1]!;
  const op = match[2] as QueryOperator;
  const rhs = parseLiteral(match[3]!);
  if (!(attr in ctx)) {
    return false;
  }
  const lhs = ctx[attr];

  switch (op) {
    case "eq":
      return lhs === rhs;
    case "neq":
      return lhs !== rhs;
    case "in":
      return Array.isArray(rhs) && (rhs.includes(lhs) || rhs.includes("*"));
    case "co":
      return typeof lhs === "string" && typeof rhs === "string" && lhs.includes(rhs);
    case "sw":
      return typeof lhs === "string" && typeof rhs === "string" && lhs.startsWith(rhs);
    case "ew":
      return typeof lhs === "string" && typeof rhs === "string" && lhs.endsWith(rhs);
    case "lt":
      return typeof lhs === "number" && typeof rhs === "number" && lhs < rhs;
    case "lte":
      return typeof lhs === "number" && typeof rhs === "number" && lhs <= rhs;
    case "gt":
      return typeof lhs === "number" && typeof rhs === "number" && lhs > rhs;
    case "gte":
      return typeof lhs === "number" && typeof rhs === "number" && lhs >= rhs;
    default:
      assertNever(op);
  }
}

export function evaluateGOFFQuery(query: string, ctx: EvaluationContext): boolean {
  const trimmed = query.trim();
  if (!trimmed) {
    return false;
  }
  const orBranches = trimmed.split(/\s+or\s+/);
  for (const branch of orBranches) {
    const clauses = branch.trim().split(/\s+and\s+/);
    if (clauses.every((c) => evaluateClause(c.trim().replace(/^\(|\)$/g, ""), ctx))) {
      return true;
    }
  }
  return false;
}

function selectRuleVariation(
  flagKey: string,
  rule: GOFFRule,
  bucketingKey: string,
): { variant?: string; reason: EvaluationReason } {
  if (rule.percentage && Object.keys(rule.percentage).length > 0) {
    const bucket = bucketPercentage(flagKey, bucketingKey);
    const keys = Object.keys(rule.percentage).sort();
    let cumulative = 0;
    for (const key of keys) {
      cumulative += rule.percentage[key] ?? 0;
      if (bucket < cumulative) {
        return { variant: key, reason: "SPLIT" };
      }
    }
    return { variant: keys[keys.length - 1], reason: "SPLIT" };
  }
  if (rule.variation) {
    return { variant: rule.variation, reason: "TARGETING_MATCH" };
  }
  return { reason: "DEFAULT" };
}

export class LocalRuleEvaluator {
  private flags: GOFFFlagDocument;
  private etag = "";
  private readonly endpoint: string;
  private readonly apiKey: string;
  private readonly pollIntervalMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly metrics?: ToggleNodeMetrics;
  private readonly watcher?: WatcherTelemetry;
  private pollTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: {
    initialFlags?: GOFFFlagDocument;
    endpoint?: string;
    apiKey?: string;
    pollIntervalMs?: number;
    fetchImpl?: typeof fetch;
    metrics?: ToggleNodeMetrics;
    watcher?: WatcherTelemetry;
  }) {
    this.flags = { ...(options.initialFlags ?? {}) };
    this.endpoint = (options.endpoint ?? "").trim().replace(/\/+$/, "");
    this.apiKey = (options.apiKey ?? "").trim();
    this.pollIntervalMs = options.pollIntervalMs ?? 10_000;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.metrics = options.metrics;
    this.watcher = options.watcher;
  }

  public setFlags(doc: GOFFFlagDocument, etag = ""): void {
    this.flags = { ...doc };
    this.etag = etag;
  }

  public getFlags(): GOFFFlagDocument {
    return { ...this.flags };
  }

  private isEndpointDisabled(): boolean {
    return !this.endpoint || this.endpoint.toLowerCase() === "disabled";
  }

  public async refresh(timeoutMs?: number): Promise<void> {
    if (this.isEndpointDisabled()) {
      return;
    }
    const headers: Record<string, string> = {
      Accept: "application/json",
      "User-Agent": userAgent(),
    };
    if (this.apiKey) {
      headers["X-API-Key"] = this.apiKey;
      headers["Authorization"] = `Bearer ${this.apiKey}`;
    }
    if (this.etag) {
      headers["If-None-Match"] = this.etag;
    }
    const controller = timeoutMs && timeoutMs > 0 ? new AbortController() : null;
    const timer =
      controller !== null
        ? setTimeout(() => controller.abort(new Error("flag document refresh timeout")), timeoutMs)
        : null;
    timer?.unref?.();
    try {
      const resp = await this.fetchImpl(this.endpoint, {
        method: "GET",
        headers,
        signal: controller?.signal,
      });
      if (resp.status === 304) {
        return;
      }
      if (!resp.ok) {
        throw new Error(`flag document refresh failed with status ${resp.status}`);
      }
      const doc = (await resp.json()) as GOFFFlagDocument;
      this.setFlags(doc, resp.headers.get("ETag") ?? "");
    } finally {
      if (timer !== null) {
        clearTimeout(timer);
      }
    }
  }

  public startPolling(): void {
    if (this.isEndpointDisabled() || this.pollTimer !== null) {
      return;
    }
    this.pollTimer = setInterval(() => {
      void this.refresh().catch(() => {
        // Keep last cached snapshot on transient refresh failure.
      });
    }, this.pollIntervalMs);
    this.pollTimer.unref?.();
  }

  public shutdown(): void {
    if (this.pollTimer !== null) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  public evaluate<T extends FlagValue>(
    flagKey: string,
    defaultValue: T,
    ctx: EvaluationContext,
    expectedKind?: "boolean" | "string" | "number" | "object",
  ): EvaluationDetails<T> {
    const startNs = process.hrtime.bigint();
    let result = this.evaluateInternal(flagKey, defaultValue, ctx, 0) as EvaluationDetails<T>;

    if (
      expectedKind &&
      !result.errorCode &&
      result.reason !== "PREREQUISITE_FAILED" &&
      result.reason !== "DISABLED"
    ) {
      const matches = matchesExpectedKind(result.value, expectedKind);
      if (!matches) {
        result = {
          flagKey,
          value: defaultValue,
          variant: "",
          reason: "ERROR",
          errorCode: "TYPE_MISMATCH",
          errorMessage: `flag "${flagKey}" did not match expected ${expectedKind}`,
          version: result.version,
        };
      }
    }

    const durationUs = Number(process.hrtime.bigint() - startNs) / 1000;
    const outcome = classifyWatcherOutcome(result.reason, result.errorCode);
    const kind = expectedKind ?? "unknown";
    this.metrics?.recordEvaluation({
      flagKey,
      variant: result.variant,
      reason: result.reason,
      errorType: result.errorCode,
      flagVersion: result.version,
      durationUs,
    });
    this.metrics?.recordQuery(kind, outcome, result.errorCode);
    this.watcher?.record(flagKey, kind, outcome, result.errorCode);
    return result;
  }

  private evaluateInternal(
    flagKey: string,
    defaultValue: FlagValue,
    ctx: EvaluationContext,
    depth: number,
  ): EvaluationDetails<FlagValue> {
    if (depth > MAX_PREREQ_DEPTH) {
      return {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "ERROR",
        errorCode: "GENERAL",
        errorMessage: "prerequisite cycle or max depth exceeded",
        version: "",
      };
    }

    if (!ctx.targetingKey || !ctx.targetingKey.trim()) {
      return {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "DEFAULT",
        errorCode: "TARGETING_KEY_MISSING",
        errorMessage: "targetingKey is required",
        version: "",
      };
    }

    const def = this.flags[flagKey];
    if (!def) {
      return {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "DEFAULT",
        errorCode: "FLAG_NOT_FOUND",
        errorMessage: `flag "${flagKey}" not found`,
        version: "",
      };
    }

    const version = def.version ?? "";
    if (def.disable) {
      return {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "DISABLED",
        errorCode: "",
        errorMessage: "",
        version,
      };
    }

    const dependsOn = def.metadata?.dependsOn;
    if (dependsOn) {
      for (const [parentKey, expected] of Object.entries(dependsOn)) {
        const parentRes = this.evaluateInternal(parentKey, false, ctx, depth + 1);
        if (
          parentRes.errorCode ||
          parentRes.reason === "PREREQUISITE_FAILED" ||
          parentRes.reason === "DISABLED" ||
          (parentRes.value !== expected && parentRes.variant !== String(expected))
        ) {
          return {
            flagKey,
            value: defaultValue,
            variant: "",
            reason: "PREREQUISITE_FAILED",
            errorCode: "",
            errorMessage: "",
            version,
          };
        }
      }
    }

    const bucketingKey =
      def.bucketingKey && typeof ctx[def.bucketingKey] === "string"
        ? (ctx[def.bucketingKey] as string)
        : ctx.targetingKey;

    for (const rule of def.targeting ?? []) {
      if (rule.disable) {
        continue;
      }
      if (rule.query && evaluateGOFFQuery(rule.query, ctx)) {
        const sel = selectRuleVariation(flagKey, rule, bucketingKey);
        if (sel.variant && sel.variant in def.variations) {
          return {
            flagKey,
            value: def.variations[sel.variant]!,
            variant: sel.variant,
            reason: sel.reason,
            errorCode: "",
            errorMessage: "",
            version,
          };
        }
      }
    }

    if (def.defaultRule) {
      const sel = selectRuleVariation(flagKey, def.defaultRule, bucketingKey);
      if (sel.variant && sel.variant in def.variations) {
        return {
          flagKey,
          value: def.variations[sel.variant]!,
          variant: sel.variant,
          reason: sel.reason === "SPLIT" ? "SPLIT" : "STATIC",
          errorCode: "",
          errorMessage: "",
          version,
        };
      }
    }

    return {
      flagKey,
      value: defaultValue,
      variant: "",
      reason: "DEFAULT",
      errorCode: "",
      errorMessage: "",
      version,
    };
  }
}

function matchesExpectedKind(
  val: unknown,
  kind: "boolean" | "string" | "number" | "object",
): boolean {
  switch (kind) {
    case "boolean":
      return typeof val === "boolean";
    case "string":
      return typeof val === "string";
    case "number":
      return typeof val === "number" && !Number.isNaN(val);
    case "object":
      return typeof val === "object" && val !== null;
    default:
      assertNever(kind);
  }
}
