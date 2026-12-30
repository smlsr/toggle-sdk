import { describe, expect, it } from "vitest";
import {
  ToggleWebClient,
  WATCHER_OVERFLOW_FLAG_KEY,
  WatcherTelemetry,
  type WatcherBatchPayload,
} from "../src/index.js";

describe("Toggle Web SDK Watcher Telemetry", () => {
  it("caps unknown keys and folds overflow into __cardinality_overflow__", async () => {
    const batches: WatcherBatchPayload[] = [];
    const fetchSpy: typeof fetch = async (input, init) => {
      expect(String(input)).toBe("https://toggle.example.com/ingest/v1/watcher");
      const headers = (init?.headers ?? {}) as Record<string, string>;
      expect(headers["X-Toggle-SDK"]?.startsWith("toggle-web/")).toBe(true);
      expect(headers["X-Toggle-Service"]).toBe("console-spa");
      batches.push(JSON.parse(String(init?.body ?? "{}")) as WatcherBatchPayload);
      return new Response(JSON.stringify({ accepted: true }), { status: 202 });
    };

    const wt = new WatcherTelemetry({
      endpoint: "https://toggle.example.com/ingest/v1/watcher",
      apiKey: "tgl_ing_web_test",
      serviceName: "console-spa",
      fetchImpl: fetchSpy,
      maxUnknown: 3,
    });
    for (let i = 0; i < 6; i += 1) {
      wt.record(`missing-ui-${i}`, "boolean", "miss", "FLAG_NOT_FOUND");
    }
    wt.record("known-ui-flag", "string", "hit");

    await wt.flush();
    expect(batches).toHaveLength(1);
    const evs = batches[0]!.events;
    expect(evs.find((e) => e.flag_key === WATCHER_OVERFLOW_FLAG_KEY)?.count).toBe(3);
    expect(
      evs.filter((e) => e.outcome === "miss" && e.flag_key !== WATCHER_OVERFLOW_FLAG_KEY),
    ).toHaveLength(3);
  });

  it("performs zero network calls when flagsEnabled=false or offline=true", async () => {
    let calls = 0;
    const fetchSpy: typeof fetch = async () => {
      calls += 1;
      return new Response("{}", { status: 200 });
    };

    const client = new ToggleWebClient({
      endpoint: "https://toggle.example.com/v1/flags",
      watcherEndpoint: "https://toggle.example.com/ingest/v1/watcher",
      runtimeConfig: { flagsEnabled: false },
      fetchImpl: fetchSpy,
    });
    await client.start();
    client.evaluateBoolean("missing-flag", false);
    await client.flushWatcher();
    client.stop();

    expect(client.getState()).toBe("off");
    expect(calls).toBe(0);
  });

  it("captures typed hits, misses, and type mismatches and flushes to /ingest/v1/watcher", async () => {
    const batches: WatcherBatchPayload[] = [];
    const fetchSpy: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/v1/flags")) {
        return new Response(
          JSON.stringify({
            enabled: true,
            flags: {
              "existing-bool": true,
            },
            pollAfterSeconds: 60,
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

    const client = new ToggleWebClient({
      endpoint: "https://toggle.example.com/v1/flags",
      watcherEndpoint: "https://toggle.example.com/ingest/v1/watcher",
      watcherApiKey: "tgl_ing_web",
      serviceName: "agent-desktop",
      watcherFlushIntervalMs: 3_600_000,
      fetchImpl: fetchSpy,
    });
    await client.start();
    expect(client.getState()).toBe("on");

    client.evaluateBoolean("existing-bool", false);
    client.evaluateBoolean("miss-bool", false);
    client.evaluateString("miss-str", "fb");
    client.evaluateNumber("miss-num", 10);
    client.evaluateObject("miss-obj", { a: 1 });
    client.evaluateString("existing-bool", "fb"); // type mismatch

    await client.flushWatcher();
    client.stop();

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
});
