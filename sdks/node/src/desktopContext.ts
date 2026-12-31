// SPDX-License-Identifier: MIT
import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { isReservedContextKey } from "./sanitize.js";

export const DESKTOP_CONTEXT_TOKEN_TYPE = "toggle-desktop-ctx+jwt";
export const DESKTOP_CONTEXT_AUDIENCE_PREFIX = "toggle:ofrep:";
export const DEFAULT_DESKTOP_CONTEXT_TTL_SECONDS = 900;
export const MAX_DESKTOP_CONTEXT_TTL_SECONDS = 1800;
export const MIN_DESKTOP_CONTEXT_SECRET_BYTES = 32;

export interface DesktopContextTokenOptions {
  /** Shared 256-bit+ HMAC secret (desktop.ctx.<project>.<env>) managed in Toggle. */
  secret: string | Uint8Array | Buffer;
  /** Optional key version identifier (kid header) for dual-key grace rotation. */
  keyId?: string;
  /** Issuer string identifying the signing backend (default: "hos-backend"). */
  issuer?: string;
  /** Toggle project key (used for aud = "toggle:ofrep:<projectKey>:<envKey>"). */
  projectKey: string;
  /** Toggle environment key. */
  envKey: string;
  /** Verified subject/user ID (defaults to context.targetingKey). */
  subject?: string;
  /** Server-verified evaluation context attributes. Reserved ADR-0030 keys are stripped automatically. */
  context: Record<string, unknown>;
  /** Token lifetime in seconds (default: 900; hard max: 1800). */
  ttlSeconds?: number;
  /** Optional deterministic timestamp override (seconds since Unix epoch). */
  nowEpochSeconds?: number;
  /** Optional deterministic JTI override (defaults to random UUIDv4). */
  jti?: string;
}

export interface DesktopContextTokenClaims {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  ctx: Record<string, unknown>;
}

export interface DesktopContextTokenResult {
  token: string;
  jti: string;
  issuedAt: Date;
  expiresAt: Date;
  refreshAfterSeconds: number;
}

function toBuffer(secret: string | Uint8Array | Buffer): Buffer {
  if (Buffer.isBuffer(secret)) {
    return secret;
  }
  if (typeof secret === "string") {
    return Buffer.from(secret, "utf8");
  }
  return Buffer.from(secret.buffer, secret.byteOffset, secret.byteLength);
}

function base64UrlEncode(input: Buffer | string): string {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, "utf8");
  return buf.toString("base64url");
}

function sanitizeDesktopContext(input: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input)) {
    if (isReservedContextKey(k)) {
      continue;
    }
    if (v !== null && typeof v === "object" && !Array.isArray(v)) {
      out[k] = sanitizeDesktopContext(v as Record<string, unknown>);
    } else {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Mints a short-lived HS256 JWS compact token for X-Toggle-Context-Token (ADR-0031 Mode B).
 * Performs zero network calls so HOS backends can issue desktop tokens in-process.
 */
export function signDesktopContextToken(
  opts: DesktopContextTokenOptions,
): DesktopContextTokenResult {
  const secretBuf = toBuffer(opts.secret);
  if (secretBuf.length < MIN_DESKTOP_CONTEXT_SECRET_BYTES) {
    throw new Error(
      `desktop context secret must be at least ${MIN_DESKTOP_CONTEXT_SECRET_BYTES} bytes`,
    );
  }
  const projectKey = opts.projectKey.trim();
  const envKey = opts.envKey.trim();
  if (!projectKey || !envKey) {
    throw new Error("projectKey and envKey are required");
  }

  const ttlSeconds =
    opts.ttlSeconds !== undefined ? Math.floor(opts.ttlSeconds) : DEFAULT_DESKTOP_CONTEXT_TTL_SECONDS;
  if (ttlSeconds <= 0 || ttlSeconds > MAX_DESKTOP_CONTEXT_TTL_SECONDS) {
    throw new Error(
      `ttlSeconds (${ttlSeconds}) must be between 1 and ${MAX_DESKTOP_CONTEXT_TTL_SECONDS}`,
    );
  }

  const cleanCtx = sanitizeDesktopContext(opts.context ?? {});
  const ctxTk = typeof cleanCtx.targetingKey === "string" ? cleanCtx.targetingKey.trim() : "";
  const subject = (opts.subject?.trim() || ctxTk).trim();
  if (!subject) {
    throw new Error("subject or context.targetingKey is required");
  }
  if (!ctxTk) {
    cleanCtx.targetingKey = subject;
  }

  const issuer = opts.issuer?.trim() || "hos-backend";
  const iat =
    opts.nowEpochSeconds !== undefined
      ? Math.floor(opts.nowEpochSeconds)
      : Math.floor(Date.now() / 1000);
  const exp = iat + ttlSeconds;
  const jti = opts.jti?.trim() || randomUUID();

  const header: Record<string, string> = {
    alg: "HS256",
    typ: DESKTOP_CONTEXT_TOKEN_TYPE,
  };
  const kid = opts.keyId?.trim();
  if (kid) {
    header.kid = kid;
  }

  const claims: DesktopContextTokenClaims = {
    iss: issuer,
    sub: subject,
    aud: `${DESKTOP_CONTEXT_AUDIENCE_PREFIX}${projectKey}:${envKey}`,
    iat,
    exp,
    jti,
    ctx: cleanCtx,
  };

  const signingInput = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(
    JSON.stringify(claims),
  )}`;
  const sig = createHmac("sha256", secretBuf).update(signingInput).digest("base64url");

  let refreshAfterSeconds = Math.floor(ttlSeconds * 0.8);
  if (refreshAfterSeconds < 30) {
    refreshAfterSeconds = Math.max(1, Math.floor(ttlSeconds / 2));
  }

  return {
    token: `${signingInput}.${sig}`,
    jti,
    issuedAt: new Date(iat * 1000),
    expiresAt: new Date(exp * 1000),
    refreshAfterSeconds,
  };
}

/**
 * Verifies an HS256 Mode B X-Toggle-Context-Token against one or more candidate secrets
 * (supporting dual-key grace rotation) and checks typ, alg, aud, exp, and TTL bounds.
 */
export function verifyDesktopContextToken(
  token: string,
  projectKey: string,
  envKey: string,
  secrets: ReadonlyArray<string | Uint8Array | Buffer>,
  nowEpochSeconds?: number,
): DesktopContextTokenClaims {
  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    throw new Error("malformed JWS compact token");
  }
  const hdrB64 = parts[0] ?? "";
  const claimsB64 = parts[1] ?? "";
  const sigB64 = parts[2] ?? "";
  if (!hdrB64 || !claimsB64 || !sigB64) {
    throw new Error("malformed JWS compact token");
  }
  const header = JSON.parse(Buffer.from(hdrB64, "base64url").toString("utf8")) as {
    alg?: string;
    typ?: string;
    kid?: string;
  };
  if (header.alg !== "HS256") {
    throw new Error(`unsupported alg "${header.alg ?? ""}" (expected HS256)`);
  }
  if (header.typ !== DESKTOP_CONTEXT_TOKEN_TYPE) {
    throw new Error(
      `invalid typ "${header.typ ?? ""}" (expected ${DESKTOP_CONTEXT_TOKEN_TYPE})`,
    );
  }

  const providedSig = Buffer.from(sigB64, "base64url");
  const signingInput = `${hdrB64}.${claimsB64}`;
  let verified = false;
  for (const candidate of secrets) {
    const buf = toBuffer(candidate);
    if (buf.length < MIN_DESKTOP_CONTEXT_SECRET_BYTES) {
      continue;
    }
    const expected = createHmac("sha256", buf).update(signingInput).digest();
    if (expected.length === providedSig.length && timingSafeEqual(expected, providedSig)) {
      verified = true;
      break;
    }
  }
  if (!verified) {
    throw new Error("invalid HMAC signature");
  }

  const claims = JSON.parse(
    Buffer.from(claimsB64, "base64url").toString("utf8"),
  ) as DesktopContextTokenClaims;
  const expectedAud = `${DESKTOP_CONTEXT_AUDIENCE_PREFIX}${projectKey.trim()}:${envKey.trim()}`;
  if (claims.aud !== expectedAud) {
    throw new Error(`audience mismatch: got "${claims.aud}" want "${expectedAud}"`);
  }
  if (!claims.sub || !claims.jti) {
    throw new Error("missing required sub or jti claim");
  }
  const ttl = claims.exp - claims.iat;
  if (ttl <= 0 || ttl > MAX_DESKTOP_CONTEXT_TTL_SECONDS) {
    throw new Error("token ttl out of bounds");
  }

  const now =
    nowEpochSeconds !== undefined ? Math.floor(nowEpochSeconds) : Math.floor(Date.now() / 1000);
  const skew = 30;
  if (now > claims.exp + skew) {
    throw new Error("token expired");
  }
  if (claims.iat > now + skew) {
    throw new Error("token issued in the future");
  }

  claims.ctx = sanitizeDesktopContext(claims.ctx ?? {});
  return claims;
}
