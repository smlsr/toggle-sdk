// SPDX-License-Identifier: MIT
import { afterEach, describe, expect, it } from "vitest";
import { ToggleNodeClient } from "../src/client.js";
import { WatcherTelemetry } from "../src/watcher.js";

afterEach(() => {
  delete process.env["TOGGLE_SOURCE_NAME"];
});

describe("Node SDK sourceName & X-Toggle-Source-Name attribution", () => {
  it("resolves TOGGLE_SOURCE_NAME env var and sends X-Toggle-Source-Name + X-Toggle-Service on local FlagSet refresh and OFREP", async () => {
    process.env["TOGGLE_SOURCE_NAME"] = "env-checkout-node";
    const captured: Array<{ url: string; headers: Record<string, string> }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      const record: Record<string, string> = {};
      headers.forEach((v, k) => {
        record[k.toLowerCase()] = v;
      });
      captured.push({ url: String(input), headers: record });
      if (String(input).includes("/ofrep/v1/evaluate/flags/")) {
        return new Response(
          JSON.stringify({ key: "demo", value: true, variant: "on", reason: "STATIC" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({ demo: { variations: { on: true, off: false }, defaultRule: { variation: "on" } } }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    // 1. Local ModeLocal FlagSet polling via TOGGLE_SOURCE_NAME env fallback.
    const localClient = new ToggleNodeClient({
      service: "legacy-service",
      endpoint: "https://toggle.example.com/relay/v1/flagsets/hos/flags",
      apiKey: "tgl_sdk_dev_test",
      mode: "local",
      watcherEnabled: false,
      fetchImpl: mockFetch,
    });
    expect(localClient.sourceName).toBe("env-checkout-node");
    await localClient.connect();
    localClient.shutdown();

    // 2. Explicit sourceName overrides TOGGLE_SOURCE_NAME on OFREP.
    const ofrepClient = new ToggleNodeClient({
      service: "legacy-service",
      sourceName: "explicit-payments-node",
      endpoint: "https://toggle.example.com",
      apiKey: "tgl_ofr_dev_test",
      mode: "ofrep",
      fetchImpl: mockFetch,
    });
    expect(ofrepClient.sourceName).toBe("explicit-payments-node");
    await ofrepClient.connect();
    await ofrepClient.getBooleanValue("demo", false, { targetingKey: "u1" });
    ofrepClient.shutdown();

    const localReq = captured.find((c) => c.url.includes("/flagsets/hos/flags"));
    expect(localReq?.headers["x-toggle-source-name"]).toBe("env-checkout-node");
    expect(localReq?.headers["x-toggle-service"]).toBe("env-checkout-node");
    expect(localReq?.headers["x-toggle-sdk"]).toMatch(/^toggle-node\//);

    const ofrepReq = captured.find((c) => c.url.includes("/ofrep/v1/evaluate/flags/demo"));
    expect(ofrepReq?.headers["x-toggle-source-name"]).toBe("explicit-payments-node");
    expect(ofrepReq?.headers["x-toggle-service"]).toBe("explicit-payments-node");
  });

  it("transmits X-Toggle-Source-Name, X-Toggle-Service, and JSON source_name in WatcherTelemetry", async () => {
    let seenHeaders: Record<string, string> = {};
    let seenBody: Record<string, unknown> = {};
    const wt = new WatcherTelemetry({
      endpoint: "https://toggle.example.com/ingest/v1/watcher",
      apiKey: "tgl_sdk_dev_test",
      sourceName: "node-watcher-svc",
      fetchImpl: async (_input, init) => {
        const headers = new Headers(init?.headers);
        headers.forEach((v, k) => {
          seenHeaders[k.toLowerCase()] = v;
        });
        seenBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response("{}", { status: 202 });
      },
    });
    wt.record("demo", "boolean", "hit");
    await wt.flush();
    expect(seenHeaders["x-toggle-source-name"]).toBe("node-watcher-svc");
    expect(seenHeaders["x-toggle-service"]).toBe("node-watcher-svc");
    expect(seenBody["source_name"]).toBe("node-watcher-svc");
    expect(seenBody["service_name"]).toBe("node-watcher-svc");
  });
});
