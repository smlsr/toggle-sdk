// SPDX-License-Identifier: MIT
import { describe, expect, it } from "vitest";
import {
  ToggleNodeClient,
  VERSION,
  VERSION_HEADER,
  evaluateBFFSnapshot,
  type EvaluationContext,
} from "@ttec/toggle-node";
import {
  BFF_ALLOW_LIST,
  buildRichEvalContext,
  createDemoFetchBFFHandler,
  demoFlagsDocument,
  demoSegmentReplica,
  evaluateExperimentWithTelemetry,
  evaluateSLAConfig,
  runDemo,
} from "../src/demo.js";

describe("Toggle Node SDK comprehensive flag & segment examples", () => {
  it("evaluates all 4 flag types, multi-dimensional context, segments, prerequisites, and A/B experiments", async () => {
    const client = new ToggleNodeClient({
      service: "node-examples-test",
      mode: "local",
      staticFlags: demoFlagsDocument(),
      segmentReplica: demoSegmentReplica({ stale: false }),
    });

    const vipCtx = buildRichEvalContext({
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
    expect(vipCtx.emailHash).toMatch(/^[0-9a-f]{16}$/);

    // Boolean Big Segment gate + kill-switch
    const gate = await client.getBooleanDetails("HOS-4101", false, vipCtx);
    expect(gate.value).toBe(true);
    expect(gate.bigSegmentsStatus).toBe("HEALTHY");
    expect(await client.getBooleanValue("ops-kill-legacy-ivr", false, vipCtx)).toBe(false);

    // String AI model & queue routing
    expect(await client.getStringValue("HOS-4102", "gemini-4-neon", vipCtx)).toBe("claude-opus-5-5");
    expect(await client.getStringValue("HOS-4105", "fifo-default", vipCtx)).toBe("vip-fast-lane");

    // Tier 1 Standard Segment fallback for non-VIP pilot tenant
    const pilotCtx = buildRichEvalContext({
      tenantId: "tnt_pilot_north",
      lobId: "retail",
      userId: "usr_agent_99",
      role: "agent",
      siteId: "site_austin_02",
      queueId: "q_general",
      channel: "chat",
      rawEmail: "bob@pilot.example",
      emailPepper: "demo-email-pepper",
    });
    expect(await client.getBooleanValue("HOS-4101", false, pilotCtx)).toBe(false);
    expect(await client.getStringValue("HOS-4102", "gemini-4-neon", pilotCtx)).toBe("gpt-5.4");
    expect(await client.getStringValue("HOS-4105", "fifo-default", pilotCtx)).toBe("skills-based-v2");

    // Number (int & float) flags
    expect(await client.getNumberValue("HOS-4103", 600, vipCtx)).toBe(6000);
    expect(await client.getNumberValue("HOS-4106", 0.82, vipCtx)).toBe(0.9);
    expect(await client.getNumberValue("HOS-4106", 0.82, pilotCtx)).toBe(0.82);

    // Structured JSON / Object flag
    const sla = await evaluateSLAConfig(client, vipCtx);
    expect(sla.tier).toBe("platinum");
    expect(sla.maxLatencyMs).toBe(250);

    // Prerequisite child flag
    const childVip = await client.getBooleanDetails("HOS-4108", false, vipCtx);
    expect(childVip.value).toBe(true);
    const childNonVip = await client.getBooleanDetails("HOS-4108", false, pilotCtx);
    expect(childNonVip.value).toBe(false);
    expect(childNonVip.reason).toBe("PREREQUISITE_FAILED");

    // A/B experiment sticky bucketing
    const exp1 = await evaluateExperimentWithTelemetry(client, vipCtx, true);
    const exp2 = await evaluateExperimentWithTelemetry(client, vipCtx, false);
    expect(exp1).toEqual(exp2);

    // Ingress anti-spoofing: caller-supplied toggle.seg.* cannot bypass Big Segment membership
    const spoofedCtx: EvaluationContext = {
      ...pilotCtx,
      toggle: { seg: { s_vip0401a: true, s_hld9900b: false } },
      "toggle.seg.s_vip0401a": true,
    };
    expect(await client.getBooleanValue("HOS-4101", false, spoofedCtx)).toBe(false);

    client.shutdown();
  });

  it("handles stale Big Segments (fail-closed + BIG_SEGMENT_STALE), offline defaults, and OFREP mode", async () => {
    const staleClient = new ToggleNodeClient({
      service: "node-examples-stale",
      mode: "local",
      staticFlags: demoFlagsDocument(),
      segmentReplica: demoSegmentReplica({ stale: true }),
    });
    const staleRes = await staleClient.getBooleanDetails("HOS-4101", false, {
      targetingKey: "tnt_acmecorp",
      tenantId: "tnt_acmecorp",
    });
    expect(staleRes.value).toBe(false);
    expect(staleRes.bigSegmentsStatus).toBe("BIG_SEGMENT_STALE");
    staleClient.shutdown();

    // Offline / dormant client returns safe code defaults
    const offlineClient = new ToggleNodeClient({
      service: "node-examples-offline",
      endpoint: "",
      apiKey: "",
    });
    expect(await offlineClient.getBooleanValue("HOS-4101", false, { targetingKey: "tnt_acmecorp" })).toBe(false);
    offlineClient.shutdown();

    // OFREP mode against Toggle relay-gateway
    const ofrepClient = new ToggleNodeClient({
      service: "node-examples-ofrep",
      mode: "ofrep",
      endpoint: "https://relay.toggle.example",
      apiKey: "tgl_ofr_demo_key",
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            key: "HOS-4101",
            value: true,
            variant: "on",
            reason: "TARGETING_MATCH",
            metadata: {
              version: "2.0.0",
              "toggle.bigSegmentsStatus": "HEALTHY",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    });
    await ofrepClient.connect();
    const ofrepRes = await ofrepClient.getBooleanDetails("HOS-4101", false, {
      targetingKey: "tnt_acmecorp",
      tenantId: "tnt_acmecorp",
    });
    expect(ofrepRes.value).toBe(true);
    expect(ofrepRes.bigSegmentsStatus).toBe("HEALTHY");
    ofrepClient.shutdown();
  });

  it("produces ADR-0013 BFF /v1/flags typed and Fetch HTTP snapshots with bigSegmentsStatus", async () => {
    const client = new ToggleNodeClient({
      service: "node-examples-bff",
      mode: "local",
      staticFlags: demoFlagsDocument(),
      segmentReplica: demoSegmentReplica({ stale: false }),
    });

    const typedSnap = await evaluateBFFSnapshot(
      client,
      { targetingKey: "tnt_acmecorp", tenantId: "tnt_acmecorp", lobId: "healthcare", userId: "usr_42" },
      BFF_ALLOW_LIST,
      { pollAfterSeconds: 30 },
    );
    expect(typedSnap.payload.enabled).toBe(true);
    expect(typedSnap.payload.bigSegmentsStatus).toBe("HEALTHY");
    expect(typedSnap.payload.flags["HOS-4101"]).toBe(true);
    expect(typedSnap.payload.flags["HOS-4102"]).toBe("claude-opus-5-5");

    const fetchHandler = createDemoFetchBFFHandler(client);
    const resp = await fetchHandler(
      new Request("https://bff.example.com/v1/flags", {
        headers: {
          "x-tenant-id": "tnt_acmecorp",
          "x-lob-id": "healthcare",
          "x-user-id": "usr_42",
        },
      }),
    );
    expect(resp.status).toBe(200);
    expect(resp.headers.get(VERSION_HEADER)).toBe(VERSION);
    const body = (await resp.json()) as { enabled: boolean; bigSegmentsStatus?: string; flags: Record<string, boolean> };
    expect(body.enabled).toBe(true);
    expect(body.bigSegmentsStatus).toBe("HEALTHY");
    expect(body.flags["HOS-4101"]).toBe(true);

    const demoOut = await runDemo();
    expect(demoOut.booleanRelease).toBe(true);
    expect(demoOut.stringAIModel).toBe("claude-opus-5-5");
    expect(demoOut.intRateLimit).toBe(6000);
    expect(demoOut.floatConfidence).toBe(0.9);
    expect(demoOut.objectSLAConfig.tier).toBe("platinum");

    client.shutdown();
  });
});
