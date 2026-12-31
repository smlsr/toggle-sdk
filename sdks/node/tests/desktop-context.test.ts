// SPDX-License-Identifier: MIT
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  signDesktopContextToken,
  verifyDesktopContextToken,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const corpusPath = path.resolve(
  __dirname,
  "../../conformance/desktop-context-token-vectors.json",
);

interface ConformanceVector {
  name: string;
  secret: string;
  previousSecret: string;
  keyId: string;
  issuer: string;
  projectKey: string;
  envKey: string;
  subject: string;
  jti: string;
  iat: number;
  ttlSeconds: number;
  exp: number;
  context: Record<string, unknown>;
  expectedToken: string;
}

describe("Mode B X-Toggle-Context-Token (ADR-0031)", () => {
  const corpus = JSON.parse(fs.readFileSync(corpusPath, "utf8")) as {
    vectors: ConformanceVector[];
  };

  for (const vec of corpus.vectors) {
    it(`matches golden conformance vector: ${vec.name}`, () => {
      const minted = signDesktopContextToken({
        secret: vec.secret,
        keyId: vec.keyId,
        issuer: vec.issuer,
        projectKey: vec.projectKey,
        envKey: vec.envKey,
        subject: vec.subject,
        context: vec.context,
        ttlSeconds: vec.ttlSeconds,
        nowEpochSeconds: vec.iat,
        jti: vec.jti,
      });

      expect(minted.token).toBe(vec.expectedToken);
      expect(minted.refreshAfterSeconds).toBe(720);

      // Dual-key grace verification succeeds even when active secret is second in list.
      const claims = verifyDesktopContextToken(
        vec.expectedToken,
        vec.projectKey,
        vec.envKey,
        [vec.previousSecret, vec.secret],
        vec.iat + 60,
      );
      expect(claims.sub).toBe(vec.subject);
      expect(claims.jti).toBe(vec.jti);
      expect(claims.ctx.clientId).toBe("acme-corp");

      // Cross-environment replay fails.
      expect(() =>
        verifyDesktopContextToken(
          vec.expectedToken,
          vec.projectKey,
          "staging",
          [vec.secret],
          vec.iat,
        ),
      ).toThrow(/audience mismatch/i);

      // Expired token fails.
      expect(() =>
        verifyDesktopContextToken(
          vec.expectedToken,
          vec.projectKey,
          vec.envKey,
          [vec.secret],
          vec.exp + 60,
        ),
      ).toThrow(/expired/i);
    });
  }

  it("rejects short secrets and excessive TTLs and strips ADR-0030 reserved keys", () => {
    expect(() =>
      signDesktopContextToken({
        secret: "short-key",
        projectKey: "hos",
        envKey: "production",
        subject: "u1",
        context: { targetingKey: "u1" },
      }),
    ).toThrow(/at least 32 bytes/i);

    expect(() =>
      signDesktopContextToken({
        secret: "0123456789abcdef0123456789abcdef",
        projectKey: "hos",
        envKey: "production",
        subject: "u1",
        context: { targetingKey: "u1" },
        ttlSeconds: 3600,
      }),
    ).toThrow(/between 1 and 1800/i);

    const minted = signDesktopContextToken({
      secret: "0123456789abcdef0123456789abcdef",
      projectKey: "hos",
      envKey: "production",
      subject: "u1",
      context: {
        targetingKey: "u1",
        toggle: { seg: { vip: true } },
        "toggle.seg.vip": true,
        "gofeatureflag.currentDateTime": "2099-01-01T00:00:00Z",
        clientId: "tenant-1",
      },
    });
    const verified = verifyDesktopContextToken(
      minted.token,
      "hos",
      "production",
      ["0123456789abcdef0123456789abcdef"],
    );
    expect(verified.ctx.toggle).toBeUndefined();
    expect(verified.ctx["toggle.seg.vip"]).toBeUndefined();
    expect(verified.ctx.clientId).toBe("tenant-1");
  });
});
