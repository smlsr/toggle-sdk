// SPDX-License-Identifier: MIT
import { ToggleNodeMetrics } from "./otel.js";
import { sanitizeEvaluationContext } from "./sanitize.js";
import {
  assertNever,
  type EvaluationContext,
  type EvaluationReason,
  type FlagValue,
} from "./scopes.js";
import type { BigSegmentsStatus, SegmentReplica } from "./segments.js";
import { userAgent, VERSION } from "./version.js";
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
  readonly bigSegmentsStatus?: BigSegmentsStatus;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

const MAX_PREREQ_DEPTH = 8;

// ---------- Certified Recursive-Descent nikunjy / GOFF Query Engine ----------

type TokenKind =
  | "lparen"
  | "rparen"
  | "lbracket"
  | "rbracket"
  | "comma"
  | "string"
  | "number"
  | "semver"
  | "bool"
  | "null"
  | "op"
  | "ident"
  | "eof";

interface Token {
  readonly kind: TokenKind;
  readonly text: string;
  readonly value?: unknown;
}

type CompareOp = "eq" | "ne" | "gt" | "lt" | "ge" | "le" | "co" | "sw" | "ew" | "in";

interface SemVerValue {
  readonly __semver: true;
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
  readonly prerelease: readonly string[];
}

const SEMVER_REGEX =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

function parseSemVer(raw: string): SemVerValue | null {
  const m = SEMVER_REGEX.exec(raw.trim());
  if (!m) {
    return null;
  }
  return {
    __semver: true,
    major: Number.parseInt(m[1]!, 10),
    minor: Number.parseInt(m[2]!, 10),
    patch: Number.parseInt(m[3]!, 10),
    prerelease: m[4] ? m[4].split(".") : [],
  };
}

function isSemVerValue(v: unknown): v is SemVerValue {
  return typeof v === "object" && v !== null && "__semver" in v && (v as SemVerValue).__semver === true;
}

function compareSemVer(a: SemVerValue, b: SemVerValue): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const ai = a.prerelease[i];
    const bi = b.prerelease[i];
    if (ai === undefined) return -1;
    if (bi === undefined) return 1;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const diff = Number.parseInt(ai, 10) - Number.parseInt(bi, 10);
      if (diff !== 0) return diff;
    } else if (aNum && !bNum) {
      return -1;
    } else if (!aNum && bNum) {
      return 1;
    } else if (ai !== bi) {
      return ai < bi ? -1 : 1;
    }
  }
  return 0;
}

function isIdentStart(ch: string): boolean {
  return /[A-Za-z_$]/.test(ch);
}

function isIdentChar(ch: string): boolean {
  return /[A-Za-z0-9_.\-$:]/.test(ch);
}

function tokenizeQuery(input: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  const n = input.length;

  while (i < n) {
    const ch = input[i]!;
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === "(") {
      tokens.push({ kind: "lparen", text: "(" });
      i += 1;
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "rparen", text: ")" });
      i += 1;
      continue;
    }
    if (ch === "[") {
      tokens.push({ kind: "lbracket", text: "[" });
      i += 1;
      continue;
    }
    if (ch === "]") {
      tokens.push({ kind: "rbracket", text: "]" });
      i += 1;
      continue;
    }
    if (ch === ",") {
      tokens.push({ kind: "comma", text: "," });
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let str = "";
      let closed = false;
      while (i < n) {
        const c = input[i]!;
        if (c === "\\" && i + 1 < n) {
          const next = input[i + 1]!;
          switch (next) {
            case "n":
              str += "\n";
              break;
            case "r":
              str += "\r";
              break;
            case "t":
              str += "\t";
              break;
            case "\\":
              str += "\\";
              break;
            case '"':
              str += '"';
              break;
            case "'":
              str += "'";
              break;
            default:
              str += next;
              break;
          }
          i += 2;
          continue;
        }
        if (c === quote) {
          closed = true;
          i += 1;
          break;
        }
        str += c;
        i += 1;
      }
      if (!closed) {
        throw new Error("unterminated string literal");
      }
      tokens.push({ kind: "string", text: str, value: str });
      continue;
    }

    // Symbolic comparison operators: ==, !=, >=, <=, >, <
    const two = input.slice(i, i + 2);
    if (two === "==" || two === "!=" || two === ">=" || two === "<=") {
      tokens.push({ kind: "op", text: two });
      i += 2;
      continue;
    }
    if (ch === ">" || ch === "<") {
      tokens.push({ kind: "op", text: ch });
      i += 1;
      continue;
    }

    // Number or unquoted SemVer literal (e.g., 42, -3.14, 2.1.0-0)
    if (
      /[0-9]/.test(ch) ||
      (ch === "-" && i + 1 < n && /[0-9]/.test(input[i + 1]!))
    ) {
      let j = i;
      if (input[j] === "-") {
        j += 1;
      }
      while (j < n && /[0-9A-Za-z.\-+]/.test(input[j]!)) {
        j += 1;
      }
      const raw = input.slice(i, j);
      const sv = parseSemVer(raw);
      if (sv !== null) {
        tokens.push({ kind: "semver", text: raw, value: sv });
      } else {
        const num = Number(raw);
        if (Number.isNaN(num)) {
          throw new Error(`invalid numeric literal: ${raw}`);
        }
        tokens.push({ kind: "number", text: raw, value: num });
      }
      i = j;
      continue;
    }

    // Identifiers & keywords
    if (isIdentStart(ch)) {
      let j = i + 1;
      while (j < n && isIdentChar(input[j]!)) {
        j += 1;
      }
      const raw = input.slice(i, j);
      const lower = raw.toLowerCase();
      if (lower === "true") {
        tokens.push({ kind: "bool", text: raw, value: true });
      } else if (lower === "false") {
        tokens.push({ kind: "bool", text: raw, value: false });
      } else if (lower === "null") {
        tokens.push({ kind: "null", text: raw, value: null });
      } else {
        tokens.push({ kind: "ident", text: raw });
      }
      i = j;
      continue;
    }

    throw new Error(`unexpected character in query: ${ch}`);
  }

  tokens.push({ kind: "eof", text: "" });
  return tokens;
}

type AstNode =
  | { readonly type: "or"; readonly left: AstNode; readonly right: AstNode }
  | { readonly type: "and"; readonly left: AstNode; readonly right: AstNode }
  | { readonly type: "not"; readonly expr: AstNode }
  | { readonly type: "present"; readonly attr: string }
  | { readonly type: "compare"; readonly attr: string; readonly op: CompareOp; readonly value: unknown };

function normalizeCompareOp(tok: Token): CompareOp | null {
  if (tok.kind === "op") {
    switch (tok.text) {
      case "==":
        return "eq";
      case "!=":
        return "ne";
      case ">":
        return "gt";
      case "<":
        return "lt";
      case ">=":
        return "ge";
      case "<=":
        return "le";
      default:
        return null;
    }
  }
  if (tok.kind === "ident") {
    switch (tok.text.toLowerCase()) {
      case "eq":
        return "eq";
      case "ne":
      case "neq":
        return "ne";
      case "gt":
        return "gt";
      case "lt":
        return "lt";
      case "ge":
      case "gte":
        return "ge";
      case "le":
      case "lte":
        return "le";
      case "co":
        return "co";
      case "sw":
        return "sw";
      case "ew":
        return "ew";
      case "in":
        return "in";
      default:
        return null;
    }
  }
  return null;
}

class QueryParser {
  private readonly tokens: readonly Token[];
  private pos = 0;

  constructor(tokens: readonly Token[]) {
    this.tokens = tokens;
  }

  private peek(): Token {
    return this.tokens[this.pos] ?? { kind: "eof", text: "" };
  }

  private consume(): Token {
    const tok = this.peek();
    this.pos += 1;
    return tok;
  }

  public parse(): AstNode {
    const node = this.parseOr();
    if (this.peek().kind !== "eof") {
      throw new Error(`unexpected trailing token: ${this.peek().text}`);
    }
    return node;
  }

  private parseOr(): AstNode {
    // Matches upstream go-feature-flag/rules (JsonQuery.g4): `and` and `or` share
    // a single left-associative LOGICAL_OPERATOR precedence level.
    let left = this.parseNot();
    while (this.peek().kind === "ident") {
      const op = this.peek().text.toLowerCase();
      if (op !== "and" && op !== "or") {
        break;
      }
      this.consume();
      const right = this.parseNot();
      left = { type: op, left, right };
    }
    return left;
  }

  private parseNot(): AstNode {
    if (this.peek().kind === "ident" && this.peek().text.toLowerCase() === "not") {
      this.consume();
      return { type: "not", expr: this.parseNot() };
    }
    return this.parsePrimary();
  }

  private parsePrimary(): AstNode {
    if (this.peek().kind === "lparen") {
      this.consume();
      const expr = this.parseOr();
      if (this.peek().kind !== "rparen") {
        throw new Error("expected closing ')'");
      }
      this.consume();
      return expr;
    }
    return this.parseComparison();
  }

  private parseComparison(): AstNode {
    const attrTok = this.consume();
    if (attrTok.kind !== "ident") {
      throw new Error(`expected attribute identifier, got ${attrTok.text || attrTok.kind}`);
    }
    const opTok = this.consume();
    if (opTok.kind === "ident" && opTok.text.toLowerCase() === "pr") {
      return { type: "present", attr: attrTok.text };
    }
    const op = normalizeCompareOp(opTok);
    if (op === null) {
      throw new Error(`expected operator after "${attrTok.text}", got "${opTok.text}"`);
    }
    const value = op === "in" ? this.parseList() : this.parseScalar();
    return { type: "compare", attr: attrTok.text, op, value };
  }

  private parseList(): unknown[] {
    if (this.peek().kind !== "lbracket") {
      throw new Error("expected '[' after 'in' operator");
    }
    this.consume();
    const items: unknown[] = [];
    if (this.peek().kind !== "rbracket") {
      items.push(this.parseScalar());
      while (this.peek().kind === "comma") {
        this.consume();
        if (this.peek().kind === "rbracket") {
          break;
        }
        items.push(this.parseScalar());
      }
    }
    if (this.peek().kind !== "rbracket") {
      throw new Error("expected closing ']'");
    }
    this.consume();
    return items;
  }

  private parseScalar(): unknown {
    const tok = this.consume();
    switch (tok.kind) {
      case "string":
      case "number":
      case "semver":
      case "bool":
      case "null":
        return tok.value;
      default:
        throw new Error(`expected literal value, got ${tok.kind} ("${tok.text}")`);
    }
  }
}

class InvalidRuleOperationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidRuleOperationError";
  }
}

function resolveAttribute(
  ctx: EvaluationContext,
  attrPath: string,
): { found: boolean; value: unknown } {
  if (Object.prototype.hasOwnProperty.call(ctx, attrPath)) {
    return { found: true, value: ctx[attrPath] };
  }
  if (!attrPath.includes(".")) {
    return { found: false, value: undefined };
  }
  let cur: unknown = ctx;
  for (const seg of attrPath.split(".")) {
    if (
      cur !== null &&
      typeof cur === "object" &&
      !Array.isArray(cur) &&
      Object.prototype.hasOwnProperty.call(cur, seg)
    ) {
      cur = (cur as Record<string, unknown>)[seg];
    } else {
      return { found: false, value: undefined };
    }
  }
  return { found: true, value: cur };
}

function evaluateComparison(op: CompareOp, found: boolean, lhs: unknown, rhs: unknown): boolean {
  // Null comparisons: matches upstream nikunjy/rules NullOperation.
  if (rhs === null) {
    switch (op) {
      case "eq":
        return !found || lhs === null || lhs === undefined;
      case "ne":
        return found && lhs !== null && lhs !== undefined;
      default:
        throw new InvalidRuleOperationError(`invalid null operator: ${op}`);
    }
  }

  // Validate operator/RHS type compatibility even when LHS is missing so `not (x co 5)`
  // propagates ErrInvalidOperation to false instead of negating to true (upstream rules parity).
  if (op === "in" && !Array.isArray(rhs)) {
    throw new InvalidRuleOperationError("in operator requires a list literal");
  }
  if ((op === "co" || op === "sw" || op === "ew") && typeof rhs !== "string") {
    throw new InvalidRuleOperationError(`${op} operator requires a string literal`);
  }
  if (typeof rhs === "boolean" && op !== "eq" && op !== "ne") {
    throw new InvalidRuleOperationError(`invalid boolean operator: ${op}`);
  }

  // Missing/null LHS for all non-null comparisons returns false (including `ne` and `eq false`).
  if (!found || lhs === null || lhs === undefined) {
    return false;
  }

  // List membership (`in`): exact case-sensitive match for strings, exact value match for numbers/bools/semvers.
  if (op === "in") {
    if (!Array.isArray(rhs)) {
      throw new InvalidRuleOperationError("in operator requires a list literal");
    }
    if (typeof lhs === "string") {
      for (const item of rhs) {
        if (typeof item === "string" && lhs === item) {
          return true;
        }
        if (isSemVerValue(item)) {
          const lhsSv = parseSemVer(lhs);
          if (lhsSv !== null && compareSemVer(lhsSv, item) === 0) {
            return true;
          }
        }
      }
      return false;
    }
    if (typeof lhs === "number") {
      return rhs.some((item) => typeof item === "number" && lhs === item);
    }
    if (typeof lhs === "boolean") {
      return rhs.some((item) => typeof item === "boolean" && lhs === item);
    }
    return false;
  }

  // SemVer literal comparisons
  if (isSemVerValue(rhs)) {
    if (typeof lhs !== "string") {
      return false;
    }
    const lhsSv = parseSemVer(lhs);
    if (lhsSv === null) {
      return false;
    }
    const cmp = compareSemVer(lhsSv, rhs);
    switch (op) {
      case "eq":
        return cmp === 0;
      case "ne":
        return cmp !== 0;
      case "gt":
        return cmp > 0;
      case "lt":
        return cmp < 0;
      case "ge":
        return cmp >= 0;
      case "le":
        return cmp <= 0;
      case "co":
      case "sw":
      case "ew":
        return false;
      default:
        assertNever(op);
    }
  }

  // Boolean comparisons: both sides must be booleans.
  if (typeof rhs === "boolean") {
    if (typeof lhs !== "boolean") {
      return false;
    }
    switch (op) {
      case "eq":
        return lhs === rhs;
      case "ne":
        return lhs !== rhs;
      case "gt":
      case "lt":
      case "ge":
      case "le":
      case "co":
      case "sw":
      case "ew":
        return false;
      default:
        assertNever(op);
    }
  }

  // Numeric comparisons: both sides must be finite numbers.
  if (typeof rhs === "number") {
    if (typeof lhs !== "number" || Number.isNaN(lhs)) {
      return false;
    }
    switch (op) {
      case "eq":
        return lhs === rhs;
      case "ne":
        return lhs !== rhs;
      case "gt":
        return lhs > rhs;
      case "lt":
        return lhs < rhs;
      case "ge":
        return lhs >= rhs;
      case "le":
        return lhs <= rhs;
      case "co":
      case "sw":
      case "ew":
        return false;
      default:
        assertNever(op);
    }
  }

  // String comparisons: case-insensitive per upstream go-feature-flag/rules StringOperation.
  if (typeof rhs === "string") {
    if (typeof lhs !== "string") {
      return false;
    }
    const l = lhs.toLowerCase();
    const r = rhs.toLowerCase();
    switch (op) {
      case "eq":
        return l === r;
      case "ne":
        return l !== r;
      case "gt":
        return l > r;
      case "lt":
        return l < r;
      case "ge":
        return l >= r;
      case "le":
        return l <= r;
      case "co":
        return l.includes(r);
      case "sw":
        return l.startsWith(r);
      case "ew":
        return l.endsWith(r);
      default:
        assertNever(op);
    }
  }

  return false;
}

function evalAst(node: AstNode, ctx: EvaluationContext): boolean {
  switch (node.type) {
    case "or":
      return evalAst(node.left, ctx) || evalAst(node.right, ctx);
    case "and":
      return evalAst(node.left, ctx) && evalAst(node.right, ctx);
    case "not":
      return !evalAst(node.expr, ctx);
    case "present": {
      const { found, value } = resolveAttribute(ctx, node.attr);
      return found && value !== null && value !== undefined;
    }
    case "compare": {
      const { found, value } = resolveAttribute(ctx, node.attr);
      return evaluateComparison(node.op, found, value, node.value);
    }
    default:
      assertNever(node);
  }
}

const astCache = new Map<string, AstNode | null>();
const AST_CACHE_MAX = 2_048;

export function evaluateGOFFQuery(query: string, ctx: EvaluationContext): boolean {
  const trimmed = query.trim();
  if (!trimmed) {
    // Matches upstream GOFF modules/core/flag/rule.go: empty query matches all contexts.
    return true;
  }
  let ast = astCache.get(trimmed);
  if (ast === undefined) {
    try {
      const tokens = tokenizeQuery(trimmed);
      ast = new QueryParser(tokens).parse();
    } catch {
      ast = null;
    }
    if (astCache.size >= AST_CACHE_MAX) {
      const oldest = astCache.keys().next().value;
      if (oldest !== undefined) {
        astCache.delete(oldest);
      }
    }
    astCache.set(trimmed, ast);
  }
  if (ast === null) {
    return false;
  }
  try {
    return evalAst(ast, ctx);
  } catch (err) {
    if (err instanceof InvalidRuleOperationError) {
      return false;
    }
    throw err;
  }
}

// ---------- Deterministic Bucketing & Local Rule Evaluator ----------

const PERCENTAGE_MULTIPLIER = 1000;

/**
 * Upstream GOFF modules/core@v0.9.1 `utils.BuildHash`:
 * FNV-1a 32-bit over UTF-8 bytes of `flagName` followed directly by `bucketingKey`
 * (no separator), reduced modulo `maxPercentage`.
 */
function buildGoffHash(flagName: string, bucketingKey: string, maxPercentage: number): number {
  if (maxPercentage <= 0) {
    return 0;
  }
  let hash = 0x811c9dc5;
  const flagBytes = Buffer.from(flagName, "utf8");
  for (let i = 0; i < flagBytes.length; i += 1) {
    hash ^= flagBytes[i]!;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  const keyBytes = Buffer.from(bucketingKey, "utf8");
  for (let i = 0; i < keyBytes.length; i += 1) {
    hash ^= keyBytes[i]!;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return (hash >>> 0) % (maxPercentage >>> 0);
}

function selectRuleVariation(
  flagKey: string,
  rule: GOFFRule,
  bucketingKey: string,
): { variant?: string; reason: EvaluationReason } {
  if (rule.percentage && Object.keys(rule.percentage).length > 0) {
    let totalWeight = 0;
    for (const weight of Object.values(rule.percentage)) {
      totalWeight += weight ?? 0;
    }
    const maxPercentage = Math.trunc(totalWeight * PERCENTAGE_MULTIPLIER) >>> 0;
    if (maxPercentage === 0) {
      return { reason: "DEFAULT" };
    }
    const hashId = buildGoffHash(flagKey, bucketingKey, maxPercentage);
    // Matches upstream GOFF modules/core/flag/rule.go: sort ascending, iterate in REVERSE order.
    const names = Object.keys(rule.percentage).sort();
    let start = 0;
    for (let i = names.length - 1; i >= 0; i -= 1) {
      const name = names[i]!;
      const end = start + (rule.percentage[name] ?? 0) * PERCENTAGE_MULTIPLIER;
      if ((Math.trunc(start) >>> 0) <= hashId && (Math.trunc(end) >>> 0) > hashId) {
        return { variant: name, reason: "SPLIT" };
      }
      start = end;
    }
    return { reason: "DEFAULT" };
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
  private readonly sourceName: string;
  private readonly pollIntervalMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly metrics?: ToggleNodeMetrics;
  private readonly watcher?: WatcherTelemetry;
  private segmentReplica: SegmentReplica | null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: {
    initialFlags?: GOFFFlagDocument;
    endpoint?: string;
    apiKey?: string;
    sourceName?: string;
    pollIntervalMs?: number;
    fetchImpl?: typeof fetch;
    metrics?: ToggleNodeMetrics;
    watcher?: WatcherTelemetry;
    segmentReplica?: SegmentReplica | null;
  }) {
    this.flags = { ...(options.initialFlags ?? {}) };
    this.endpoint = (options.endpoint ?? "").trim().replace(/\/+$/, "");
    this.apiKey = (options.apiKey ?? "").trim();
    this.sourceName =
      [
        options.sourceName,
        process.env["TOGGLE_SOURCE_NAME"],
        process.env["TOGGLE_SERVICE_NAME"],
        process.env["OTEL_SERVICE_NAME"],
      ]
        .map((v) => (v ?? "").trim())
        .find((v) => v.length > 0) ?? "";
    this.pollIntervalMs = options.pollIntervalMs ?? 10_000;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.metrics = options.metrics;
    this.watcher = options.watcher;
    this.segmentReplica = options.segmentReplica ?? null;
  }

  public setSegmentReplica(replica: SegmentReplica | null): void {
    this.segmentReplica = replica;
  }

  public getSegmentReplica(): SegmentReplica | null {
    return this.segmentReplica;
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
      "X-Toggle-SDK": `toggle-node/${VERSION}`,
    };
    if (this.sourceName) {
      headers["X-Toggle-Source-Name"] = this.sourceName;
      headers["X-Toggle-Service"] = this.sourceName;
    }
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
    const { clean, stripped } = sanitizeEvaluationContext(ctx);
    if (stripped > 0) {
      this.metrics?.recordSpoofStripped(stripped, "sdk");
    }
    let evalCtx = clean;
    let bigSegmentsStatus: BigSegmentsStatus | undefined;
    if (this.segmentReplica) {
      const enriched = this.segmentReplica.enrichContext(clean);
      evalCtx = enriched.enriched;
      bigSegmentsStatus = enriched.bigSegmentsStatus;
    }
    return this.finishEvaluate(flagKey, defaultValue, evalCtx, expectedKind, bigSegmentsStatus, startNs);
  }

  public async evaluateAsync<T extends FlagValue>(
    flagKey: string,
    defaultValue: T,
    ctx: EvaluationContext,
    expectedKind?: "boolean" | "string" | "number" | "object",
  ): Promise<EvaluationDetails<T>> {
    const startNs = process.hrtime.bigint();
    const { clean, stripped } = sanitizeEvaluationContext(ctx);
    if (stripped > 0) {
      this.metrics?.recordSpoofStripped(stripped, "sdk");
    }
    let evalCtx = clean;
    let bigSegmentsStatus: BigSegmentsStatus | undefined;
    if (this.segmentReplica) {
      const enriched = this.segmentReplica.hasLookupSegments()
        ? await this.segmentReplica.enrichContextAsync(clean)
        : this.segmentReplica.enrichContext(clean);
      evalCtx = enriched.enriched;
      bigSegmentsStatus = enriched.bigSegmentsStatus;
    }
    return this.finishEvaluate(flagKey, defaultValue, evalCtx, expectedKind, bigSegmentsStatus, startNs);
  }

  private finishEvaluate<T extends FlagValue>(
    flagKey: string,
    defaultValue: T,
    evalCtx: EvaluationContext,
    expectedKind: "boolean" | "string" | "number" | "object" | undefined,
    bigSegmentsStatus: BigSegmentsStatus | undefined,
    startNs: bigint,
  ): EvaluationDetails<T> {
    let result = this.evaluateInternal(flagKey, defaultValue, evalCtx, 0) as EvaluationDetails<T>;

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

    if (bigSegmentsStatus !== undefined) {
      result = {
        ...result,
        bigSegmentsStatus,
        metadata: {
          ...(result.metadata ?? {}),
          "toggle.bigSegmentsStatus": bigSegmentsStatus,
        },
      };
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
        const parentRes = this.evaluateInternal(
          parentKey,
          null as unknown as FlagValue,
          ctx,
          depth + 1,
        );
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

    let bucketingKey = ctx.targetingKey;
    if (def.bucketingKey) {
      const resolved = resolveAttribute(ctx, def.bucketingKey);
      if (!resolved.found || typeof resolved.value !== "string" || resolved.value.length === 0) {
        return {
          flagKey,
          value: defaultValue,
          variant: "",
          reason: "ERROR",
          errorCode: "TARGETING_KEY_MISSING",
          errorMessage: `bucketingKey attribute ${def.bucketingKey} is missing or non-string`,
          version,
        };
      }
      bucketingKey = resolved.value;
    }

    const activeRules = (def.targeting ?? []).filter((r) => !r.disable);
    for (const rule of activeRules) {
      if (!rule.query || evaluateGOFFQuery(rule.query, ctx)) {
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
        // Matches upstream GOFF modules/core@v0.9.1:
        // "DEFAULT" when targeting rules existed and none matched; "STATIC" when no targeting rules exist.
        const defaultReason: EvaluationReason =
          sel.reason === "SPLIT" ? "SPLIT" : activeRules.length > 0 ? "DEFAULT" : "STATIC";
        return {
          flagKey,
          value: def.variations[sel.variant]!,
          variant: sel.variant,
          reason: defaultReason,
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
