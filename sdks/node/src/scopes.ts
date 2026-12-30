import { AsyncLocalStorage } from "node:async_hooks";
import { createHmac } from "node:crypto";

export type ToggleProviderState = "off" | "on" | "degraded" | "misconfigured";

export type EvaluationMode = "local" | "ofrep";

export type EvaluationReason =
  | "STATIC"
  | "TARGETING_MATCH"
  | "SPLIT"
  | "DEFAULT"
  | "DISABLED"
  | "PREREQUISITE_FAILED"
  | "ERROR";

export type FlagValue = boolean | string | number | Record<string, unknown> | unknown[];

export interface EvaluationContext {
  readonly targetingKey: string;
  readonly [key: string]: unknown;
}

export interface Scope {
  targetingKey(): string;
  toEvalContext(): EvaluationContext;
}

export function assertNever(value: never): never {
  throw new Error(`Unhandled discriminated union variant: ${String(value)}`);
}

/**
 * Computes a keyed HMAC-SHA256 truncated to 16 lowercase hex characters
 * (Blueprint §12.3). Returns undefined when value or pepper is empty.
 */
export function hashSensitiveValue(value: string, pepper: string): string | undefined {
  const v = value.trim();
  const p = pepper.trim();
  if (!v || !p) {
    return undefined;
  }
  return createHmac("sha256", p).update(v, "utf8").digest("hex").slice(0, 16);
}

function setNonEmpty(target: Record<string, unknown>, key: string, value?: string): void {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed) {
      target[key] = trimmed;
    }
  }
}

export interface HOSScopeInput {
  readonly tenantId: string;
  readonly subTenantId?: string;
  readonly lobId?: string;
  readonly projectId?: string;
  readonly userId?: string;
  readonly role?: string;
  readonly service?: string;
  readonly appVersion?: string;
  readonly actorId?: string;
}

export class HOSScope implements Scope {
  public readonly input: HOSScopeInput;

  constructor(input: HOSScopeInput) {
    this.input = input;
  }

  public targetingKey(): string {
    return this.input.tenantId.trim();
  }

  public toEvalContext(): EvaluationContext {
    const ctx: Record<string, unknown> = { targetingKey: this.targetingKey() };
    setNonEmpty(ctx, "tenantId", this.input.tenantId);
    setNonEmpty(ctx, "subTenantId", this.input.subTenantId);
    setNonEmpty(ctx, "lobId", this.input.lobId);
    setNonEmpty(ctx, "projectId", this.input.projectId);
    setNonEmpty(ctx, "userId", this.input.userId);
    setNonEmpty(ctx, "role", this.input.role);
    setNonEmpty(ctx, "service", this.input.service);
    setNonEmpty(ctx, "appVersion", this.input.appVersion);
    return ctx as EvaluationContext;
  }
}

export interface ADDIScopeInput {
  readonly tenantId: string;
  readonly subTenantId?: string;
  readonly directoryTn?: string;
  readonly pepper?: string;
  readonly sourceLang?: string;
  readonly targetLang?: string;
  readonly service?: string;
  readonly appVersion?: string;
}

export class ADDIScope implements Scope {
  public readonly input: ADDIScopeInput;

  constructor(input: ADDIScopeInput) {
    this.input = input;
  }

  public targetingKey(): string {
    return this.input.tenantId.trim();
  }

  public get missingPepper(): boolean {
    return Boolean(this.input.directoryTn?.trim()) && !Boolean(this.input.pepper?.trim());
  }

  public toEvalContext(): EvaluationContext {
    const ctx: Record<string, unknown> = { targetingKey: this.targetingKey() };
    setNonEmpty(ctx, "tenantId", this.input.tenantId);
    setNonEmpty(ctx, "subTenantId", this.input.subTenantId);
    if (this.input.directoryTn) {
      const hashed = hashSensitiveValue(this.input.directoryTn, this.input.pepper ?? "");
      if (hashed) {
        ctx["directoryTnHash"] = hashed;
      }
    }
    setNonEmpty(ctx, "sourceLang", this.input.sourceLang);
    setNonEmpty(ctx, "targetLang", this.input.targetLang);
    setNonEmpty(ctx, "service", this.input.service);
    setNonEmpty(ctx, "appVersion", this.input.appVersion);
    return ctx as EvaluationContext;
  }
}

export interface EdgeScopeInput {
  readonly tenantId: string;
  readonly siteId?: string;
  readonly service?: string;
  readonly appVersion?: string;
}

export class EdgeScope implements Scope {
  public readonly input: EdgeScopeInput;

  constructor(input: EdgeScopeInput) {
    this.input = input;
  }

  public targetingKey(): string {
    return this.input.tenantId.trim();
  }

  public toEvalContext(): EvaluationContext {
    const ctx: Record<string, unknown> = { targetingKey: this.targetingKey() };
    setNonEmpty(ctx, "tenantId", this.input.tenantId);
    setNonEmpty(ctx, "siteId", this.input.siteId);
    setNonEmpty(ctx, "service", this.input.service);
    setNonEmpty(ctx, "appVersion", this.input.appVersion);
    return ctx as EvaluationContext;
  }
}

export interface ProjectScopeInput {
  readonly project: string;
  readonly key: string;
  readonly attributes?: Record<string, unknown>;
  readonly sensitiveRaw?: Record<string, string>;
  readonly pepper?: string;
}

export class ProjectScope implements Scope {
  public readonly input: ProjectScopeInput;

  constructor(input: ProjectScopeInput) {
    this.input = input;
  }

  public targetingKey(): string {
    return this.input.key.trim();
  }

  public toEvalContext(): EvaluationContext {
    const ctx: Record<string, unknown> = { targetingKey: this.targetingKey() };
    setNonEmpty(ctx, "project", this.input.project);
    for (const [k, v] of Object.entries(this.input.attributes ?? {})) {
      if (typeof v === "string") {
        setNonEmpty(ctx, k, v);
      } else if (v !== undefined && v !== null) {
        ctx[k] = v;
      }
    }
    for (const [k, raw] of Object.entries(this.input.sensitiveRaw ?? {})) {
      const hashed = hashSensitiveValue(raw, this.input.pepper ?? "");
      if (hashed) {
        ctx[`${k}Hash`] = hashed;
      }
    }
    return ctx as EvaluationContext;
  }
}

export interface VerifiedClaims {
  readonly subject: string;
  readonly scope: Scope;
}

const scopeStorage = new AsyncLocalStorage<VerifiedClaims>();

export function bindScope<T>(claims: VerifiedClaims, fn: () => T): T {
  return scopeStorage.run(claims, fn);
}

export function getActiveClaims(): VerifiedClaims | undefined {
  return scopeStorage.getStore();
}

export function getActiveScope(): Scope | undefined {
  return scopeStorage.getStore()?.scope;
}
