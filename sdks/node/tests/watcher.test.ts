import { describe, expect, it } from "vitest";
import {
  ToggleNodeClient,
  WATCHER_OVERFLOW_FLAG_KEY,
  WatcherTelemetry,
  type WatcherBatchPayload,
} from "../src/index.js";

describe("Toggle Node SDK Watcher Telemetry", () => {
  it("caps unknown flag keys and aggregates overflow into __cardinality_overflow__", async () => {
    const batches: WatcherBatchPayload[] = [];
    const fetchSpy: typeof fetch = async (input, init) => {
      expect(String(input)).toBe("https://toggle.example.com/ingest/v1/watcher");
      const headers = (init?.headers ?? {}) as Record<string, string>;
      expect(headers["X-Toggle-SDK"]?.startsWith("toggle-node/")).toBe(true);
      expect(headers["X-Toggle-Service"]).toBe("bff-api");
      batches.push(JSON.parse(String(init?.body ?? "{}")) as WatcherBatchPayload);
      return new Response(JSON.stringify({ accepted: true }), { status: 202 });
    };

    const wt = new WatcherTelemetry({
      endpoint: "https://toggle.example.com/ingest/v1/watcher",
      apiKey: "tgl_ing_node_test",
      serviceName: "bff-api",
      fetchImpl: fetchSpy,
      maxUnknown: 4,
    });
    for (let i = 0; i < 7; i += 1) {
      wt.record(`unknown-key-${i}`, "boolean", "miss", "FLAG_NOT_FOUND");
    }
    wt.record("known-flag", "string", "hit");

    await wt.flush();
    expect(batches).toHaveLength(1);
    const evs = batches[0]!.events;
    const overflow = evs.find((e) => e.flag_key === WATCHER_OVERFLOW_FLAG_KEY);
    expect(overflow?.count).toBe(3);
    const misses = evs.filter(
      (e) => e.outcome === "miss" && e.flag_key !== WATCHER_OVERFLOW_FLAG_KEY,
    );
    expect(misses).toHaveLength(4);
  });

  it("makes zero network calls when offline=true or unprovisioned", async () => {
    let calls = 0;
    const fetchSpy: typeof fetch = async () => {
      calls += 1;
      return new Response("{}", { status: 200 });
    };

    const client = new ToggleNodeClient({
      service: "offline-bff",
      endpoint: "https://toggle.example.com",
      apiKey: "tgl_sdk_offline",
      watcherEndpoint: "https://toggle.example.com/ingest/v1/watcher",
      offline: true,
      fetchImpl: fetchSpy,
    });
    await client.connect();
    await client.getBooleanValue("unprovisioned-key", false, { targetingKey: "user-1" });
    await client.flushWatcher();
    client.shutdown();

    expect(client.state()).toBe("off");
    expect(calls).toBe(0);
  });

  it("captures typed hits, misses, and type mismatches in local mode and flushes to /ingest/v1/watcher", async () => {
    const batches: WatcherBatchPayload[] = [];
    const fetchSpy: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/v1/flags")) {
        return new Response(
          JSON.stringify({
            "existing-bool": {
              variations: { on: true, off: false },
              defaultRule: { variation: "on" },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/ingest/v1/watcher")) {
        batches.push(JSON.parse(String(init?.body ?? "{}")) as WatcherBatchPayload);
        return new Response(JSON.stringify({ accepted: true }), { status: 202 });
      }
      return new Response("not found", { status: 404 });
    };

    const client = new ToggleNodeClient({
      service: "orders-bff",
      endpoint: "https://toggle.example.com/v1/flags",
      apiKey: "tgl_sdk_orders",
      mode: "local",
      watcherFlushIntervalMs: 3_600_000,
      fetchImpl: fetchSpy,
    });
    await client.connect();
    expect(client.state()).toBe("on");

    await client.getBooleanValue("existing-bool", false, { targetingKey: "u1" });
    await client.getBooleanValue("miss-bool", false, { targetingKey: "u1" });
    await client.getStringValue("miss-str", "fb", { targetingKey: "u1" });
    await client.getNumberValue("miss-num", 42, { targetingKey: "u1" });
    await client.getObjectDetails("miss-obj", { ok: true }, { targetingKey: "u1" });
    await client.getStringValue("existing-bool", "fb", { targetingKey: "u1" });

    await client.flushWatcher();
    client.shutdown();

    expect(batches).toHaveLength(1);
    const byKey = new Map<string, string>();
    for (const ev of batches[0]!.events) {
      byKey.set(`${ev.flag_key}:${ev.value_kind}`, ev.outcome);
    }
    expect(byKey.get("existing-bool:boolean")).toBe("hit");
    expect(byKey.get("miss-bool:boolean")).toBe("miss");
    expect(byKey.get("miss-str:string")).toBe("miss");
    expect(byKey.get("miss-num:number")).toBe("miss");
    expect(byKey.get("miss-obj:object")).toBe("miss");
    expect(byKey.get("existing-bool:string")).toBe("type_mismatch");
  });

  it("sends X-Toggle-SDK, X-Toggle-Service, and X-Toggle-Value-Kind headers in OFREP mode", async () => {
    let seenHeaders: Record<string, string> = {};
    const fetchSpy: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/health")) {
        return new Response("ok", { status: 200 });
      }
      seenHeaders = (init?.headers ?? {}) as Record<string, string>;
      return new Response(
        JSON.stringify({ key: "missing-str", errorCode: "FLAG_NOT_FOUND", errorDetails: "missing" }),
        { status: 404, headers: { "Content-Type": "application/json" } },
      );
    };

    const client = new ToggleNodeClient({
      service: "edge-bff",
      endpoint: "https://toggle.example.com",
      apiKey: "tgl_ofr_edge",
      mode: "ofrep",
      fetchImpl: fetchSpy,
    });
    await client.connect();
    await client.getStringValue("missing-str", "default", { targetingKey: "u1" });
    client.shutdown();

    expect(seenHeaders["X-Toggle-SDK"]?.startsWith("toggle-node/")).toBe(true);
    expect(seenHeaders["X-Toggle-Service"]).toBe("edge-bff");
    expect(seenHeaders["X-Toggle-Value-Kind"]).toBe("string");
  });
});
