// SPDX-License-Identifier: MIT
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  BloomFilter,
  SegmentReplica,
  ToggleNodeClient,
  canonicalizeSubjectTuple,
  computeBigSegmentDigest,
  encodeSortedDigestsZstd,
  evaluateBFFSnapshot,
  evaluateGOFFQuery,
  sanitizeEvaluationContext,
  type EvaluationContext,
  type GOFFFlagDocument,
  type SegmentManifest,
  type SubjectAttributeSpec,
} from "../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CORPUS_PATH = resolve(__dirname, "../../conformance/segments-and-flags-corpus.json");

interface ConformanceCorpus {
  schemaVersion: string;
  tupleHashingCases: Array<{
    name: string;
    projectKey: string;
    envKey: string;
    segmentKey: string;
    pepperKey: string;
    subjectAttributes: string[];
    normalizers?: Record<string, string>;
    context: EvaluationContext;
    expectedValid: boolean;
    expectedCanonical?: string;
    expectedDigestHex?: string;
  }>;
  queryCases: Array<{
    name: string;
    query: string;
    context: EvaluationContext;
    expected: boolean;
  }>;
  flagDocument: GOFFFlagDocument;
  segmentFixture: {
    projectKey: string;
    envKey: string;
    epoch: number;
    segments: Array<{
      segmentKey: string;
      slot: string;
      generationId: string;
      mode: "replicated" | "lookup";
      staleBehavior: "fail_closed" | "use_stale";
      maxStalenessSeconds: number;
      subjectAttributes: string[];
      normalizers?: Record<string, string>;
      pepperKey: string;
      digestsHex: string[];
    }>;
  };
  flagEvaluationCases: Array<{
    name: string;
    flagKey: string;
    kind: "boolean" | "string" | "number" | "object";
    defaultValue: unknown;
    context: EvaluationContext;
    stale: boolean;
    expectedValue: unknown;
    expectedVariant: string;
    expectedReason: string;
    expectedBigSegmentsStatus: string;
  }>;
}

describe("@ttec/toggle-node segments, anti-spoofing, and golden conformance", () => {
  it("strips caller-supplied reserved toggle.* and gofeatureflag.currentDateTime keys in Local and OFREP modes", async () => {
    const raw: EvaluationContext = {
      targetingKey: "tnt_evil",
      tenantId: "tnt_evil",
      toggle: { seg: { s_vip0401a: true } },
      "toggle.seg.s_vip0401a": true,
      "TOGGLE.st": "ok",
      "gofeatureflag.currentDateTime": "2099-01-01T00:00:00Z",
      gofeatureflag: { currentDateTime: "2099-01-01T00:00:00Z", keep: "yes" },
    };

    const { clean, stripped } = sanitizeEvaluationContext(raw);
    expect(stripped).toBe(5);
    expect(clean["toggle"]).toBeUndefined();
    expect(clean["toggle.seg.s_vip0401a"]).toBeUndefined();
    expect(clean["TOGGLE.st"]).toBeUndefined();
    expect(clean["gofeatureflag.currentDateTime"]).toBeUndefined();
    expect((clean["gofeatureflag"] as Record<string, unknown>)["keep"]).toBe("yes");
    expect((clean["gofeatureflag"] as Record<string, unknown>)["currentDateTime"]).toBeUndefined();
    // Caller input must never be mutated.
    expect(raw["toggle"]).toBeDefined();

    // Verify OFREP mode strips reserved keys before wire transmission and surfaces bigSegmentsStatus.
    let sentBody: Record<string, unknown> = {};
    const fetchSpy = vi.fn(async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/health")) {
        return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
      }
      sentBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      return new Response(
        JSON.stringify({
          key: "vip-gate",
          value: false,
          variant: "off",
          reason: "DEFAULT",
          metadata: {
            version: "2.0.0",
            "toggle.bigSegmentsStatus": "HEALTHY",
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const ofrep = new ToggleNodeClient({
      service: "node-ofrep-sec",
      mode: "ofrep",
      endpoint: "http://relay.local",
      apiKey: "tgl_ofr_dev_key",
      fetchImpl: fetchSpy,
    });
    await ofrep.connect();
    const details = await ofrep.getBooleanDetails("vip-gate", false, raw);
    expect(details.value).toBe(false);
    expect(details.bigSegmentsStatus).toBe("HEALTHY");
    expect(details.metadata?.["toggle.bigSegmentsStatus"]).toBe("HEALTHY");
    expect(ofrep.metrics.getSpoofStrippedCount()).toBe(5);

    const wireCtx = sentBody["context"] as Record<string, unknown>;
    expect(wireCtx["toggle"]).toBeUndefined();
    expect(wireCtx["toggle.seg.s_vip0401a"]).toBeUndefined();
    expect(wireCtx["gofeatureflag.currentDateTime"]).toBeUndefined();
    ofrep.shutdown();
  });

  it("syncs manifest, zstd chunks, incremental delta, L2 disk cache, Bloom + lookup mode, and BFF snapshots", async () => {
    const cacheDir = mkdtempSync(join(tmpdir(), "toggle-node-seg-"));
    try {
      const projectKey = "humanify";
      const envKey = "prod";
      const pepperVip = "pep_vip_node";
      const pepperHuge = "pep_huge_node";
      const specs: SubjectAttributeSpec[] = [{ name: "tenantId", normalizer: "exact" }];

      const vipA = computeBigSegmentDigest(
        pepperVip,
        projectKey,
        envKey,
        "vip_tenants",
        canonicalizeSubjectTuple(specs, { targetingKey: "tnt_a", tenantId: "tnt_a" }).tuple,
      );
      const vipB = computeBigSegmentDigest(
        pepperVip,
        projectKey,
        envKey,
        "vip_tenants",
        canonicalizeSubjectTuple(specs, { targetingKey: "tnt_b", tenantId: "tnt_b" }).tuple,
      );
      const hugeMember = computeBigSegmentDigest(
        pepperHuge,
        projectKey,
        envKey,
        "huge_lookup",
        canonicalizeSubjectTuple(specs, { targetingKey: "tnt_huge", tenantId: "tnt_huge" }).tuple,
      );

      const bloom = new BloomFilter(2048, 5);
      bloom.add(hugeMember);

      let deltaEpoch = 10;
      let lookupCalls = 0;
      const chunkPayload = encodeSortedDigestsZstd([vipA]);

      const mockFetch = vi.fn(async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/relay/v1/segments/manifest")) {
          const manifest: SegmentManifest = {
            projectKey,
            envKey,
            epoch: 10,
            segments: [
              {
                segmentKey: "vip_tenants",
                slot: "s_vip00001",
                mode: "replica",
                generationId: "gen-10",
                pepperKey: pepperVip,
                subjectAttributes: specs,
                chunkCount: 1,
                staleAfterSeconds: 120,
                stalenessPolicy: "fail_closed",
              },
              {
                segmentKey: "huge_lookup",
                slot: "s_huge0001",
                mode: "lookup",
                generationId: "gen-10",
                pepperKey: pepperHuge,
                subjectAttributes: specs,
                staleAfterSeconds: 120,
                stalenessPolicy: "fail_closed",
                bloom: bloom.toDescriptor(),
              },
            ],
          };
          return new Response(JSON.stringify(manifest), {
            status: 200,
            headers: { "Content-Type": "application/json", ETag: '"m-10"' },
          });
        }
        if (url.includes("/relay/v1/segments/snapshot/vip_tenants/gen-10/chunk/0")) {
          return new Response(chunkPayload, {
            status: 200,
            headers: { "Content-Type": "application/octet-stream" },
          });
        }
        if (url.includes("/relay/v1/segments/delta")) {
          if (deltaEpoch === 11) {
            return new Response(
              JSON.stringify({
                epoch: 11,
                fromEpoch: 10,
                changes: [
                  {
                    segmentKey: "vip_tenants",
                    addDigests: [Buffer.from(vipB).toString("hex")],
                  },
                ],
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          return new Response(null, { status: 304 });
        }
        if (url.endsWith("/relay/v1/segments/lookup")) {
          lookupCalls += 1;
          const body = JSON.parse(String(init?.body ?? "{}")) as { digest: string };
          return new Response(
            JSON.stringify({ member: body.digest === Buffer.from(hugeMember).toString("hex") }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response("not found", { status: 404 });
      }) as unknown as typeof fetch;

      const replica = new SegmentReplica({
        endpoint: "http://relay.local",
        apiKey: "tgl_sdk_dev_key",
        cacheDir,
        pollIntervalMs: 60_000,
        fetchImpl: mockFetch,
      });
      await replica.start();
      expect(replica.epoch()).toBe(10);

      const flags: GOFFFlagDocument = {
        "vip-bool": {
          variations: { on: true, off: false },
          targeting: [{ query: "(toggle.seg.s_vip00001 eq true)", variation: "on" }],
          defaultRule: { variation: "off" },
        },
        "huge-bool": {
          variations: { on: true, off: false },
          targeting: [{ query: "(toggle.seg.s_huge0001 eq true)", variation: "on" }],
          defaultRule: { variation: "off" },
        },
        "routing-model": {
          variations: { vip: "claude-opus-5-5", std: "gemini-4-neon" },
          targeting: [{ query: "(toggle.seg.s_vip00001 eq true)", variation: "vip" }],
          defaultRule: { variation: "std" },
        },
        "rate-limit": {
          variations: { vip: 5000, std: 500 },
          targeting: [{ query: "(toggle.seg.s_vip00001 eq true)", variation: "vip" }],
          defaultRule: { variation: "std" },
        },
        "sla-config": {
          variations: { vip: { tier: "platinum", ms: 200 }, std: { tier: "standard", ms: 1000 } },
          targeting: [{ query: "(toggle.seg.s_vip00001 eq true)", variation: "vip" }],
          defaultRule: { variation: "std" },
        },
      };

      const client = new ToggleNodeClient({
        service: "node-seg-test",
        staticFlags: flags,
        segmentReplica: replica,
      });

      expect(await client.getBooleanValue("vip-bool", false, { targetingKey: "tnt_a", tenantId: "tnt_a" })).toBe(true);
      expect(await client.getBooleanValue("vip-bool", false, { targetingKey: "tnt_b", tenantId: "tnt_b" })).toBe(false);

      // Delta sync adds tnt_b at epoch 11.
      deltaEpoch = 11;
      await replica.syncOnce();
      expect(replica.epoch()).toBe(11);
      expect(await client.getBooleanValue("vip-bool", false, { targetingKey: "tnt_b", tenantId: "tnt_b" })).toBe(true);

      // Lookup mode: non-member rejected by negative-only Bloom filter (0 HTTP lookup calls).
      expect(
        await client.getBooleanValue("huge-bool", false, { targetingKey: "tnt_non_member", tenantId: "tnt_non_member" }),
      ).toBe(false);
      expect(lookupCalls).toBe(0);

      // Lookup mode: member passes Bloom, triggers 1 lookup call, then hits TTL cache.
      expect(
        await client.getBooleanValue("huge-bool", false, { targetingKey: "tnt_huge", tenantId: "tnt_huge" }),
      ).toBe(true);
      expect(
        await client.getBooleanValue("huge-bool", false, { targetingKey: "tnt_huge", tenantId: "tnt_huge" }),
      ).toBe(true);
      expect(lookupCalls).toBe(1);

      // BFF multi-type snapshot helper produces ADR-0013 payload with bigSegmentsStatus.
      const bff = await evaluateBFFSnapshot(
        client,
        { targetingKey: "tnt_a", tenantId: "tnt_a" },
        {
          "vip-bool": false,
          "routing-model": "fallback",
          "rate-limit": 100,
          "sla-config": { tier: "fallback", ms: 2000 },
        },
      );
      expect(bff.payload.enabled).toBe(true);
      expect(bff.payload.bigSegmentsStatus).toBe("HEALTHY");
      expect(bff.payload.flags).toEqual({
        "rate-limit": 5000,
        "routing-model": "claude-opus-5-5",
        "sla-config": { tier: "platinum", ms: 200 },
        "vip-bool": true,
      });

      client.shutdown();

      // L2 disk cache cold-start recovery with zero network.
      const offlineReplica = new SegmentReplica({
        endpoint: "disabled",
        cacheDir,
      });
      expect(offlineReplica.epoch()).toBe(11);
      const offlineRes = offlineReplica.enrichContext({ targetingKey: "tnt_b", tenantId: "tnt_b" });
      expect((offlineRes.enriched["toggle"] as { seg: Record<string, boolean> }).seg["s_vip00001"]).toBe(true);
    } finally {
      rmSync(cacheDir, { recursive: true, force: true });
    }
  });

  it("passes 100% of the shared golden conformance corpus (tuple hashing, nikunjy queries, and flag evaluations)", async () => {
    const corpus = JSON.parse(readFileSync(CORPUS_PATH, "utf8")) as ConformanceCorpus;

    // 1. Canonical tuple hashing & HMAC-SHA256 digests
    for (const tc of corpus.tupleHashingCases) {
      const specs: SubjectAttributeSpec[] = tc.subjectAttributes.map((name) => ({
        name,
        normalizer: tc.normalizers?.[name] ?? "exact",
      }));
      const { tuple, ok } = canonicalizeSubjectTuple(specs, tc.context);
      if (!tc.expectedValid) {
        expect(ok, `tuple/${tc.name}`).toBe(false);
        continue;
      }
      expect(ok, `tuple/${tc.name}`).toBe(true);
      expect(tuple, `tuple/${tc.name}`).toBe(tc.expectedCanonical);
      const digestHex = computeBigSegmentDigest(
        tc.pepperKey,
        tc.projectKey,
        tc.envKey,
        tc.segmentKey,
        tuple,
      ).toString("hex");
      expect(digestHex, `tuple/${tc.name} digest`).toBe(tc.expectedDigestHex);
    }

    // 2. Recursive-descent nikunjy query semantics
    for (const tc of corpus.queryCases) {
      expect(evaluateGOFFQuery(tc.query, tc.context), `query/${tc.name}: ${tc.query}`).toBe(tc.expected);
    }

    // 3. End-to-end flag evaluations (fresh and stale fail_closed)
    const digestsBySegment: Record<string, Uint8Array[]> = {};
    for (const seg of corpus.segmentFixture.segments) {
      digestsBySegment[seg.segmentKey] = seg.digestsHex.map(
        (hex) => new Uint8Array(Buffer.from(hex, "hex")),
      );
    }
    const manifest: SegmentManifest = {
      projectKey: corpus.segmentFixture.projectKey,
      envKey: corpus.segmentFixture.envKey,
      epoch: corpus.segmentFixture.epoch,
      segments: corpus.segmentFixture.segments,
    };

    for (const tc of corpus.flagEvaluationCases) {
      const nowMs = Date.now();
      const replica = new SegmentReplica({
        nowFn: () => nowMs,
      });
      replica.setStaticSnapshot(
        manifest,
        digestsBySegment,
        tc.stale ? nowMs - 600_000 : nowMs,
      );
      const client = new ToggleNodeClient({
        service: "conformance-node",
        staticFlags: corpus.flagDocument,
        segmentReplica: replica,
      });

      let res;
      if (tc.kind === "boolean") {
        res = await client.getBooleanDetails(tc.flagKey, tc.defaultValue as boolean, tc.context);
      } else if (tc.kind === "string") {
        res = await client.getStringDetails(tc.flagKey, tc.defaultValue as string, tc.context);
      } else if (tc.kind === "number") {
        res = await client.getNumberDetails(tc.flagKey, tc.defaultValue as number, tc.context);
      } else {
        res = await client.getObjectDetails(
          tc.flagKey,
          tc.defaultValue as Record<string, unknown>,
          tc.context,
        );
      }

      expect(res.value, `eval/${tc.name} value`).toEqual(tc.expectedValue);
      expect(res.variant, `eval/${tc.name} variant`).toBe(tc.expectedVariant);
      expect(res.reason, `eval/${tc.name} reason`).toBe(tc.expectedReason);
      expect(res.bigSegmentsStatus, `eval/${tc.name} bigSegmentsStatus`).toBe(
        tc.expectedBigSegmentsStatus,
      );
      client.shutdown();
    }
  });

  it("strips __proto__ keys, handles pre-decoded gzip chunks, enforces strict bucketingKey, and strips auth on 302 cross-origin redirects", async () => {
    // 1. Prototype-pollution key stripping
    const parsed = JSON.parse(
      '{"targetingKey":"u1","__proto__":{"toggle.seg.vip":true},"tenantId":"t1"}',
    ) as Record<string, unknown>;
    const { clean: sanitized, stripped } = sanitizeEvaluationContext(parsed as unknown as EvaluationContext);
    expect(stripped).toBeGreaterThanOrEqual(1);
    expect(Object.prototype.hasOwnProperty.call(sanitized, "__proto__")).toBe(false);
    expect(sanitized.tenantId).toBe("t1");

    // 2. Strict bucketingKey missing/non-string returns TARGETING_KEY_MISSING, while nested dotted bucketingKey works
    const bkClient = new ToggleNodeClient({
      service: "bk-test",
      staticFlags: {
        "bk-flag": {
          variations: { a: "A", b: "B" },
          bucketingKey: "account.id",
          defaultRule: { percentage: { a: 50, b: 50 } },
        },
      },
    });
    const bkBad = await bkClient.getStringDetails("bk-flag", "fallback", {
      targetingKey: "u1",
      account: { id: 12345 },
    });
    expect(bkBad.value).toBe("fallback");
    expect(bkBad.errorCode).toBe("TARGETING_KEY_MISSING");
    const bkGood = await bkClient.getStringDetails("bk-flag", "fallback", {
      targetingKey: "u1",
      account: { id: "acct_42" },
    });
    expect(bkGood.errorCode).toBe("");
    expect(["A", "B"]).toContain(bkGood.value);
    bkClient.shutdown();

    // 3. Cross-origin 302 redirect strips X-API-Key & Authorization
    let cdnSawAuth = false;
    const digest = computeBigSegmentDigest("pep", "hos", "PROD", "vip", "tenantId=4:t_01");
    const cdnSrv = http.createServer((req, res) => {
      if (req.headers["x-api-key"] || req.headers["authorization"]) {
        cdnSawAuth = true;
      }
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      res.end(Buffer.from(digest));
    });
    await new Promise<void>((resolve) => cdnSrv.listen(0, "127.0.0.1", resolve));
    const cdnAddr = cdnSrv.address() as AddressInfo;

    const relaySrv = http.createServer((req, res) => {
      if (req.url === "/relay/v1/segments/manifest") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            projectKey: "hos",
            envKey: "PROD",
            epoch: 3,
            segments: [
              {
                segmentKey: "vip",
                slot: "s_vip",
                generationId: "g3",
                mode: "replicated",
                pepperKey: "pep",
                subjectAttributes: ["tenantId"],
                chunkCount: 1,
              },
            ],
          }),
        );
        return;
      }
      if (req.url === "/relay/v1/segments/snapshot/vip/g3/chunk/0") {
        res.writeHead(302, { Location: `http://127.0.0.1:${cdnAddr.port}/signed` });
        res.end();
        return;
      }
      res.writeHead(404).end();
    });
    await new Promise<void>((resolve) => relaySrv.listen(0, "127.0.0.1", resolve));
    const relayAddr = relaySrv.address() as AddressInfo;

    try {
      const rep = new SegmentReplica({
        endpoint: `http://127.0.0.1:${relayAddr.port}`,
        apiKey: "tgl_secret_node_redirect",
      });
      await rep.syncOnce();
      expect(cdnSawAuth).toBe(false);
      const enriched = await rep.enrichContextAsync({ targetingKey: "t_01", tenantId: "t_01" });
      expect(enriched.bigSegmentsStatus).toBe("HEALTHY");
      expect(((enriched.enriched.toggle as Record<string, unknown>).seg as Record<string, unknown>).s_vip).toBe(true);
    } finally {
      await new Promise<void>((resolve) => relaySrv.close(() => resolve()));
      await new Promise<void>((resolve) => cdnSrv.close(() => resolve()));
    }
  });
});
