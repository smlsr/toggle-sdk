// SPDX-License-Identifier: MIT
import { describe, expect, it } from "vitest";
import { ToggleWebClient } from "../src/client.js";
import { WatcherTelemetry } from "../src/watcher.js";

describe("Web SDK sourceName & X-Toggle-Source-Name attribution", () => {
  it("sends X-Toggle-Source-Name, X-Toggle-Service, and X-Toggle-SDK on snapshot and OFREP requests", async () => {
    const seen: Array<{ url: string; headers: Record<string, string> }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      const record: Record<string, string> = {};
      headers.forEach((v, k) => {
        record[k.toLowerCase()] = v;
      });
      seen.push({ url: String(input), headers: record });
      if (String(input).includes("/ofrep/")) {
        return new Response(JSON.stringify({ flags: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ enabled: true, flags: { demo: true } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const snap = new ToggleWebClient({
      endpoint: "https://toggle.example.com/v1/flags",
      mode: "snapshot",
      sourceName: "agent-desktop-spa",
      fetchImpl: mockFetch,
    });
    await snap.refresh();
    snap.stop();

    const ofrep = new ToggleWebClient({
      endpoint: "https://toggle.example.com/ofrep/v1/evaluate/flags",
      mode: "ofrep",
      sourceName: "portal-web-ofrep",
      fetchImpl: mockFetch,
    });
    await ofrep.refresh();
    ofrep.stop();

    const snapReq = seen.find((s) => s.url.endsWith("/v1/flags"));
    expect(snapReq?.headers["x-toggle-source-name"]).toBe("agent-desktop-spa");
    expect(snapReq?.headers["x-toggle-service"]).toBe("agent-desktop-spa");
    expect(snapReq?.headers["x-toggle-sdk"]).toMatch(/^toggle-web\//);

    const ofrepReq = seen.find((s) => s.url.includes("/ofrep/"));
    expect(ofrepReq?.headers["x-toggle-source-name"]).toBe("portal-web-ofrep");
    expect(ofrepReq?.headers["x-toggle-service"]).toBe("portal-web-ofrep");
  });

  it("sends X-Toggle-Source-Name, X-Toggle-Service, and JSON source_name in WatcherTelemetry", async () => {
    const seenHeaders: Record<string, string> = {};
    let seenBody: Record<string, unknown> = {};
    const wt = new WatcherTelemetry({
      endpoint: "https://toggle.example.com/ingest/v1/watcher",
      apiKey: "tgl_sdk_dev_test",
      sourceName: "web-watcher-spa",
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
    expect(seenHeaders["x-toggle-source-name"]).toBe("web-watcher-spa");
    expect(seenHeaders["x-toggle-service"]).toBe("web-watcher-spa");
    expect(seenBody["source_name"]).toBe("web-watcher-spa");
    expect(seenBody["service_name"]).toBe("web-watcher-spa");
  });
});
