// SPDX-License-Identifier: MIT
import type { EvaluationContext } from "./scopes.js";

export const RESERVED_TOGGLE_PREFIX = "toggle.";
export const RESERVED_TOGGLE_KEY = "toggle";
export const RESERVED_CURRENT_DATETIME = "gofeatureflag.currentdatetime";

const PROTOTYPE_POLLUTION_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/**
 * Returns true if the context attribute key is reserved by Toggle or GOFF
 * runtime internals and must never be accepted from caller-supplied contexts
 * (ADR-0030 ingress anti-spoofing).
 */
export function isReservedContextKey(key: string): boolean {
  const lower = key.trim().toLowerCase();
  return (
    PROTOTYPE_POLLUTION_KEYS.has(lower) ||
    lower === RESERVED_TOGGLE_KEY ||
    lower.startsWith(RESERVED_TOGGLE_PREFIX) ||
    lower === RESERVED_CURRENT_DATETIME
  );
}

export interface SanitizeResult {
  readonly clean: EvaluationContext;
  readonly stripped: number;
}

/**
 * Returns a shallow copy of the evaluation context with all reserved
 * `toggle`, `toggle.*`, and `gofeatureflag.currentDateTime` keys stripped.
 * Never mutates the caller's object.
 */
export function sanitizeEvaluationContext(ctx: EvaluationContext | undefined): SanitizeResult {
  if (!ctx) {
    return { clean: { targetingKey: "" }, stripped: 0 };
  }
  const clean: Record<string, unknown> = {
    targetingKey: typeof ctx.targetingKey === "string" ? ctx.targetingKey : "",
  };
  let stripped = 0;

  for (const [k, v] of Object.entries(ctx)) {
    if (k === "targetingKey") {
      continue;
    }
    if (isReservedContextKey(k)) {
      stripped += 1;
      continue;
    }
    if (
      k.trim().toLowerCase() === "gofeatureflag" &&
      v !== null &&
      typeof v === "object" &&
      !Array.isArray(v)
    ) {
      const nested: Record<string, unknown> = {};
      for (const [nk, nv] of Object.entries(v as Record<string, unknown>)) {
        if (nk.trim().toLowerCase() === "currentdatetime") {
          stripped += 1;
          continue;
        }
        nested[nk] = nv;
      }
      if (Object.keys(nested).length > 0) {
        clean[k] = nested;
      }
      continue;
    }
    clean[k] = v;
  }

  return { clean: clean as EvaluationContext, stripped };
}
