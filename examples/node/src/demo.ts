// SPDX-License-Identifier: MIT
import { metrics } from "@opentelemetry/api";
import {
  HOSScope,
  SegmentReplica,
  ToggleNodeClient,
  VERSION,
  canonicalizeSubjectTuple,
  computeBigSegmentDigest,
  createFetchSnapshotHandler,
  evaluateBFFSnapshot,
  expressSnapshotHandler,
  hashSensitiveValue,
  type EvaluationContext,
  type GOFFFlagDocument,
  type SegmentManifest,
  type TypedAllowList,
} from "@ttec/toggle-node";

export interface SLAConfig extends Record<string, unknown> {
  tier: string;
  maxLatencyMs: number;
  fallbackModel: string;
  primaryAccentHex: string;
  confidenceFloor: number;
}

export const DEFAULT_SLA_CONFIG: SLAConfig = {
  tier: "standard",
  maxLatencyMs: 1200,
  fallbackModel: "gemini-4-neon",
  primaryAccentHex: "#4F46E5",
  confidenceFloor: 0.8,
};

export interface RichContextInput {
  tenantId: string;
  lobId: string;
  userId: string;
  role: string;
  siteId: string;
  queueId: string;
  channel: string;
  rawEmail: string;
  emailPepper: string;
}

/** Build a multi-dimensional Toggle evaluation context with HMAC-hashed PII. */
export function buildRichEvalContext(input: RichContextInput): EvaluationContext {
  const emailHash = hashSensitiveValue(input.rawEmail, input.emailPepper);
  return {
    targetingKey: input.tenantId,
    tenantId: input.tenantId,
    lobId: input.lobId,
    userId: input.userId,
    role: input.role,
    siteId: input.siteId,
    queueId: input.queueId,
    channel: input.channel,
    ...(emailHash ? { emailHash } : {}),
  };
}

/**
 * Complete flag document exercising all 4 value types, kill-switches, A/B experiments,
 * prerequisites, Tier 1 Standard Segments, and Tier 2 Big Segments.
 */
export function demoFlagsDocument(): GOFFFlagDocument {
  return {
    // 1. Boolean release gate using Tier 2 Big Segment membership + exclusion
    "HOS-4101": {
      variations: { off: false, on: true },
      targeting: [
        {
          name: "vip-cohort-not-holdout",
          query: "(toggle.seg.s_vip0401a eq true) and (toggle.seg.s_hld9900b eq false)",
          variation: "on",
        },
      ],
      defaultRule: { variation: "off" },
      version: "2.0.0",
    },
    // 2. Boolean instant kill-switch
    "ops-kill-legacy-ivr": {
      variations: { allow: false, kill: true },
      defaultRule: { variation: "allow" },
      version: "1.0.0",
    },
    // 3. String flag: AI model routing (Big Segment + Tier 1 Standard Segment)
    "HOS-4102": {
      variations: {
        flagship: "claude-opus-5-5",
        balanced: "gpt-5.4",
        fast: "gemini-4-neon",
      },
      targeting: [
        {
          name: "vip-healthcare-flagship",
          query: '(toggle.seg.s_vip0401a eq true) and (lobId eq "healthcare")',
          variation: "flagship",
        },
        {
          name: "tier1-standard-segment-voice-pilot",
          query:
            '((tenantId in ["tnt_pilot_north", "tnt_pilot_west"] or (channel eq "voice" and role eq "supervisor")) and not (tenantId in ["tnt_blocked"]))',
          variation: "balanced",
        },
      ],
      defaultRule: { variation: "fast" },
      version: "2.1.0",
    },
    // 4. String flag: queue routing strategy
    "HOS-4105": {
      variations: {
        skills: "skills-based-v2",
        priority: "vip-fast-lane",
        fifo: "fifo-default",
      },
      targeting: [
        {
          name: "vip-voice-queue",
          query: '(toggle.seg.s_vip0401a eq true) and (queueId sw "q_vip_")',
          variation: "priority",
        },
        {
          name: "chat-skills-routing",
          query: 'channel eq "chat"',
          variation: "skills",
        },
      ],
      defaultRule: { variation: "fifo" },
      version: "1.3.0",
    },
    // 5. Number (int) flag: dynamic per-tenant rate limit
    "HOS-4103": {
      variations: { standard: 600, vip: 6000 },
      targeting: [
        {
          name: "vip-rate-limit",
          query: "(toggle.seg.s_vip0401a eq true)",
          variation: "vip",
        },
      ],
      defaultRule: { variation: "standard" },
      version: "1.1.0",
    },
    // 6. Number (float) flag: NLU confidence threshold
    "HOS-4106": {
      variations: { strict: 0.9, calibrated: 0.82 },
      targeting: [
        {
          name: "healthcare-strict-confidence",
          query: 'lobId eq "healthcare"',
          variation: "strict",
        },
      ],
      defaultRule: { variation: "calibrated" },
      version: "1.0.0",
    },
    // 7. Structured JSON / Object flag: multi-field SLA & UI theme config
    "HOS-4104": {
      variations: {
        standard: {
          tier: "standard",
          maxLatencyMs: 1000,
          fallbackModel: "gemini-4-neon",
          primaryAccentHex: "#4F46E5",
          confidenceFloor: 0.82,
        },
        platinum: {
          tier: "platinum",
          maxLatencyMs: 250,
          fallbackModel: "claude-opus-5-5",
          primaryAccentHex: "#10B981",
          confidenceFloor: 0.9,
        },
      },
      targeting: [
        {
          name: "vip-platinum-sla",
          query: "(toggle.seg.s_vip0401a eq true)",
          variation: "platinum",
        },
      ],
      defaultRule: { variation: "standard" },
      version: "3.0.0",
    },
    // 8. A/B/C multivariate experiment with deterministic sticky bucketing by userId
    "HOS-4107": {
      variations: {
        control: "classic-composer",
        variant_a: "copilot-inline",
        variant_b: "copilot-dock",
      },
      bucketingKey: "userId",
      defaultRule: {
        percentage: {
          control: 34,
          variant_a: 33,
          variant_b: 33,
        },
      },
      version: "1.0.0",
    },
    // 9. Feature-graph prerequisite child flag (depends on master gate HOS-4101 == true)
    "HOS-4108": {
      variations: { off: false, on: true },
      defaultRule: { variation: "on" },
      metadata: {
        dependsOn: { "HOS-4101": true },
      },
      version: "1.0.0",
    },
  };
}

/** Build an in-memory Big Segment replica populated with VIP and holdout cohorts. */
export function demoSegmentReplica(options?: { stale?: boolean }): SegmentReplica {
  const projectKey = "hos";
  const envKey = "PROD";
  const pepper = "demo-pepper-v1";
  const nowMs = Date.now();
  const syncedAtMs = options?.stale ? nowMs - 10 * 60 * 1000 : nowMs;

  const vipTuple = canonicalizeSubjectTuple(
    [{ name: "tenantId", normalizer: "exact" }],
    { targetingKey: "tnt_acmecorp", tenantId: "tnt_acmecorp" },
  );
  const holdoutTuple = canonicalizeSubjectTuple(
    [{ name: "tenantId", normalizer: "exact" }],
    { targetingKey: "tnt_sanctioned", tenantId: "tnt_sanctioned" },
  );

  const vipDigest = computeBigSegmentDigest(
    pepper,
    projectKey,
    envKey,
    "vip-enterprise-tenants",
    vipTuple.tuple,
  );
  const holdoutDigest = computeBigSegmentDigest(
    pepper,
    projectKey,
    envKey,
    "sanctioned-holdout",
    holdoutTuple.tuple,
  );

  const manifest: SegmentManifest = {
    projectKey,
    envKey,
    epoch: 42,
    segments: [
      {
        segmentKey: "vip-enterprise-tenants",
        slot: "s_vip0401a",
        generationId: "gen_vip_42",
        mode: "replicated",
        staleBehavior: "fail_closed",
        maxStalenessSeconds: 120,
        subjectAttributes: ["tenantId"],
        normalizers: { tenantId: "exact" },
        pepperKey: pepper,
      },
      {
        segmentKey: "sanctioned-holdout",
        slot: "s_hld9900b",
        generationId: "gen_hld_42",
        mode: "replicated",
        staleBehavior: "fail_closed",
        maxStalenessSeconds: 120,
        subjectAttributes: ["tenantId"],
        normalizers: { tenantId: "exact" },
        pepperKey: pepper,
      },
    ],
  };

  const replica = new SegmentReplica({ nowFn: () => nowMs });
  replica.setStaticSnapshot(
    manifest,
    {
      "vip-enterprise-tenants": [vipDigest],
      "sanctioned-holdout": [holdoutDigest],
    },
    syncedAtMs,
  );
  return replica;
}

/** Decode and schema-validate the structured JSON/Object SLA config with safe fallback. */
export async function evaluateSLAConfig(
  client: ToggleNodeClient,
  evalCtx: EvaluationContext,
): Promise<SLAConfig> {
  const raw = await client.getObjectValue<SLAConfig>("HOS-4104", { ...DEFAULT_SLA_CONFIG }, evalCtx);
  const tier = typeof raw.tier === "string" && raw.tier.length > 0 ? raw.tier : DEFAULT_SLA_CONFIG.tier;
  const maxLatencyMs =
    typeof raw.maxLatencyMs === "number" && raw.maxLatencyMs > 0
      ? raw.maxLatencyMs
      : DEFAULT_SLA_CONFIG.maxLatencyMs;
  const fallbackModel =
    typeof raw.fallbackModel === "string" && raw.fallbackModel.length > 0
      ? raw.fallbackModel
      : DEFAULT_SLA_CONFIG.fallbackModel;
  const primaryAccentHex =
    typeof raw.primaryAccentHex === "string" && raw.primaryAccentHex.startsWith("#")
      ? raw.primaryAccentHex
      : DEFAULT_SLA_CONFIG.primaryAccentHex;
  const confidenceFloor =
    typeof raw.confidenceFloor === "number" && raw.confidenceFloor > 0
      ? raw.confidenceFloor
      : DEFAULT_SLA_CONFIG.confidenceFloor;
  return { tier, maxLatencyMs, fallbackModel, primaryAccentHex, confidenceFloor };
}

/** Evaluate A/B/C experiment HOS-4107 and emit low-cardinality OTel exposure + conversion metrics. */
export async function evaluateExperimentWithTelemetry(
  client: ToggleNodeClient,
  evalCtx: EvaluationContext,
  converted: boolean,
): Promise<{ value: string; variant: string }> {
  const detail = await client.getStringDetails("HOS-4107", "classic-composer", evalCtx);
  const meter = metrics.getMeter("toggle-node-examples");
  const exposure = meter.createCounter("demo.experiment.exposures");
  const conversion = meter.createCounter("demo.experiment.conversions");

  // Always keep metric attributes low-cardinality (flag_key + variant only, never userId/tenantId).
  const attrs = { flag_key: "HOS-4107", variant: detail.variant || "default" };
  exposure.add(1, attrs);
  if (converted) {
    conversion.add(1, attrs);
  }
  return { value: detail.value, variant: detail.variant || "default" };
}

/** Typed ADR-0013 BFF allow-list exposed to @ttec/toggle-web browsers. */
export const BFF_ALLOW_LIST: TypedAllowList = {
  "HOS-4101": false,
  "HOS-4102": "gemini-4-neon",
  "HOS-4103": 600,
  "HOS-4104": { ...DEFAULT_SLA_CONFIG },
  "HOS-4107": "classic-composer",
};

/** Create an Express-compatible GET /v1/flags handler using the Toggle Node SDK. */
export function createDemoExpressBFFHandler(client: ToggleNodeClient) {
  return expressSnapshotHandler({
    client,
    allowList: {
      "HOS-4101": false,
      "ops-kill-legacy-ivr": false,
    },
    getClaims: (req) => {
      const tenantHeader = req.headers["x-tenant-id"];
      const tenantId = Array.isArray(tenantHeader) ? tenantHeader[0] : tenantHeader;
      if (!tenantId) {
        return undefined;
      }
      return {
        subject: tenantId,
        scope: new HOSScope({ tenantId }),
      };
    },
  });
}

/** Create a Fetch-standard GET /v1/flags handler for Edge/Next.js/Hono BFF routes. */
export function createDemoFetchBFFHandler(client: ToggleNodeClient) {
  return createFetchSnapshotHandler({
    client,
    allowList: { "HOS-4101": false, "ops-kill-legacy-ivr": false },
    getClaims: (req) => {
      const tenantId = req.headers.get("x-tenant-id");
      if (!tenantId) {
        return undefined;
      }
      return {
        subject: tenantId,
        scope: new HOSScope({
          tenantId,
          lobId: req.headers.get("x-lob-id") ?? undefined,
          userId: req.headers.get("x-user-id") ?? undefined,
        }),
      };
    },
  });
}

/** Run the complete Node SDK demonstration and return a structured summary. */
export async function runDemo() {
  const replica = demoSegmentReplica({ stale: false });
  const client = new ToggleNodeClient({
    service: "toggle-node-examples",
    mode: "local",
    staticFlags: demoFlagsDocument(),
    segmentReplica: replica,
  });

  try {
    const evalCtx = buildRichEvalContext({
      tenantId: "tnt_acmecorp",
      lobId: "healthcare",
      userId: "usr_agent_42",
      role: "supervisor",
      siteId: "site_denver_01",
      queueId: "q_vip_claims",
      channel: "voice",
      rawEmail: "alice@acmecorp.example",
      emailPepper: "demo-email-pepper",
    });

    const releaseGate = await client.getBooleanDetails("HOS-4101", false, evalCtx);
    const killSwitch = await client.getBooleanValue("ops-kill-legacy-ivr", false, evalCtx);
    const aiModel = await client.getStringValue("HOS-4102", "gemini-4-neon", evalCtx);
    const queueStrategy = await client.getStringValue("HOS-4105", "fifo-default", evalCtx);
    const rateLimit = await client.getNumberValue("HOS-4103", 600, evalCtx);
    const confidence = await client.getNumberValue("HOS-4106", 0.82, evalCtx);
    const slaConfig = await evaluateSLAConfig(client, evalCtx);
    const experiment = await evaluateExperimentWithTelemetry(client, evalCtx, true);
    const prereqChild = await client.getBooleanDetails("HOS-4108", false, evalCtx);
    const bffSnapshot = await evaluateBFFSnapshot(client, evalCtx, BFF_ALLOW_LIST, {
      pollAfterSeconds: 30,
    });

    return {
      sdkVersion: VERSION,
      bigSegmentsStatus: releaseGate.bigSegmentsStatus,
      booleanRelease: releaseGate.value,
      booleanKillSwitch: killSwitch,
      stringAIModel: aiModel,
      stringQueue: queueStrategy,
      intRateLimit: rateLimit,
      floatConfidence: confidence,
      objectSLAConfig: slaConfig,
      experiment,
      prerequisiteChild: { value: prereqChild.value, reason: prereqChild.reason },
      bffSnapshot: bffSnapshot.payload,
    };
  } finally {
    client.shutdown();
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const result = await runDemo();
  console.log(JSON.stringify(result, null, 2));
}
