// SPDX-License-Identifier: MIT
import { act, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
  ToggleProvider,
  ToggleWebClient,
  sanitizeEvaluationContext,
  useBigSegmentsStatus,
  useBooleanFlag,
  useToggleVersion,
  type EventSourceLike,
} from "../src/index.js";

function StatusPanel() {
  const vip = useBooleanFlag("vip-copilot-enabled", false);
  const segStatus = useBigSegmentsStatus();
  const version = useToggleVersion();
  return (
    <div>
      <span data-testid="vip">{String(vip.value)}</span>
      <span data-testid="vip-seg-status">{vip.bigSegmentsStatus ?? "none"}</span>
      <span data-testid="hook-seg-status">{segStatus}</span>
      <footer data-testid="app-version-footer" data-version={version}>
        {version}
      </footer>
    </div>
  );
}

describe("@ttec/toggle-web Big Segments metadata, SSE live updates, and OFREP anti-spoofing", () => {
  it("surfaces bigSegmentsStatus from BFF snapshots and updates live via SSE without reload", async () => {
    const sseListeners = new Map<string, Array<(ev: MessageEvent<string>) => void>>();
    const fakeEventSource: EventSourceLike = {
      addEventListener(type, listener) {
        const list = sseListeners.get(type) ?? [];
        list.push(listener);
        sseListeners.set(type, list);
      },
      removeEventListener() {},
      close() {},
      onerror: null,
    };

    const fetchSpy = vi.fn(async () =>
      new Response(
        JSON.stringify({
          enabled: true,
          flags: { "vip-copilot-enabled": true },
          pollAfterSeconds: 60,
          bigSegmentsStatus: "HEALTHY",
        }),
        { status: 200, headers: { "Content-Type": "application/json", ETag: '"snap-1"' } },
      ),
    ) as unknown as typeof fetch;

    const client = new ToggleWebClient({
      endpoint: "https://bff.example.com/v1/flags",
      sseUrl: "https://bff.example.com/v1/flags/stream",
      fetchImpl: fetchSpy,
      eventSourceFactory: () => fakeEventSource,
    });
    await client.start();

    render(
      <ToggleProvider client={client}>
        <StatusPanel />
      </ToggleProvider>,
    );

    expect(screen.getByTestId("vip").textContent).toBe("true");
    expect(screen.getByTestId("vip-seg-status").textContent).toBe("HEALTHY");
    expect(screen.getByTestId("hook-seg-status").textContent).toBe("HEALTHY");
    expect(screen.getByTestId("app-version-footer").getAttribute("data-version")).toMatch(
      /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\.[0-9a-f]{7}$/,
    );

    // Push live SSE snapshot update marking Big Segments stale and flipping VIP off.
    await act(async () => {
      const listeners = sseListeners.get("snapshot") ?? [];
      const payload = JSON.stringify({
        enabled: true,
        flags: { "vip-copilot-enabled": false },
        bigSegmentsStatus: "BIG_SEGMENT_STALE",
      });
      for (const fn of listeners) {
        fn({ data: payload } as MessageEvent<string>);
      }
    });

    expect(screen.getByTestId("vip").textContent).toBe("false");
    expect(screen.getByTestId("vip-seg-status").textContent).toBe("BIG_SEGMENT_STALE");
    expect(screen.getByTestId("hook-seg-status").textContent).toBe("BIG_SEGMENT_STALE");
    client.stop();
  });

  it("strips reserved toggle.* and gofeatureflag.currentDateTime keys in OFREP mode and emits spoof metric", async () => {
    const raw = {
      targetingKey: "usr_dev",
      toggle: { seg: { s_vip0401a: true } },
      "toggle.seg.s_vip0401a": true,
      "gofeatureflag.currentDateTime": "2099-01-01T00:00:00Z",
      gofeatureflag: { currentDateTime: "2099-01-01T00:00:00Z" },
    };
    const { clean, stripped } = sanitizeEvaluationContext(raw);
    expect(stripped).toBe(4);
    expect(clean["toggle"]).toBeUndefined();
    expect(clean["toggle.seg.s_vip0401a"]).toBeUndefined();
    expect(clean["gofeatureflag.currentDateTime"]).toBeUndefined();

    let wireCtx: Record<string, unknown> = {};
    const fetchSpy = vi.fn(async (_url: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as { context: Record<string, unknown> };
      wireCtx = body.context;
      return new Response(
        JSON.stringify({
          flags: [
            {
              key: "vip-copilot-enabled",
              value: false,
              variant: "off",
              reason: "DEFAULT",
              metadata: { "toggle.bigSegmentsStatus": "HEALTHY", version: "1.0.0" },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const client = new ToggleWebClient({
      endpoint: "http://localhost:8080/ofrep/v1/evaluate/flags",
      mode: "ofrep",
      getContext: () => raw,
      fetchImpl: fetchSpy,
    });
    await client.start();

    expect(wireCtx["toggle"]).toBeUndefined();
    expect(wireCtx["toggle.seg.s_vip0401a"]).toBeUndefined();
    expect(wireCtx["gofeatureflag.currentDateTime"]).toBeUndefined();
    expect(client.metrics.getSpoofStrippedCount()).toBe(4);
    expect(client.getBigSegmentsStatus()).toBe("HEALTHY");
    expect(client.evaluateBoolean("vip-copilot-enabled", false).bigSegmentsStatus).toBe("HEALTHY");
    client.stop();
  });

  it("preserves raw object flags containing a value field, keeps highest OFREP bigSegmentsStatus severity, and clears ETag after SSE inline snapshot", async () => {
    const sseListeners = new Map<string, Array<(e: MessageEvent<string>) => void>>();
    const seenIfNoneMatch: Array<string | null> = [];
    let pollCount = 0;

    const fetchSpy = vi.fn(async (_url: Parameters<typeof fetch>[0], init?: RequestInit) => {
      pollCount += 1;
      const headers = new Headers(init?.headers);
      seenIfNoneMatch.push(headers.get("If-None-Match"));
      if (pollCount === 1) {
        return new Response(
          JSON.stringify({
            enabled: true,
            flags: {
              "pricing-config": { value: 42, currency: "USD" },
            },
            bigSegmentsStatus: "HEALTHY",
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json", ETag: '"v1-etag"' },
          },
        );
      }
      // Second poll returns snapshot with NO bigSegmentsStatus -> must reset to NOT_CONFIGURED.
      return new Response(
        JSON.stringify({
          enabled: true,
          flags: {
            "pricing-config": { value: 99, currency: "EUR" },
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json", ETag: '"v2-etag"' } },
      );
    }) as unknown as typeof fetch;

    const client = new ToggleWebClient({
      endpoint: "http://localhost:8080/v1/flags",
      sseUrl: "http://localhost:8080/v1/flags/stream",
      fetchImpl: fetchSpy,
      eventSourceFactory: () => ({
        addEventListener: (type, cb) => {
          const arr = sseListeners.get(type) ?? [];
          arr.push(cb);
          sseListeners.set(type, arr);
        },
        removeEventListener: () => {},
        close: () => {},
        onerror: null,
      }),
    });

    await client.start();
    // Raw object flag containing `value` must NOT be unwrapped as a FlagEntry.
    const objRes = client.evaluateObject("pricing-config", { value: 0, currency: "CAD" });
    expect(objRes.reason).not.toBe("ERROR");
    expect(objRes.value).toEqual({ value: 42, currency: "USD" });
    expect(client.getBigSegmentsStatus()).toBe("HEALTHY");

    // Inline SSE snapshot clears stale ETag so next poll does not send stale '"v1-etag"'.
    for (const fn of sseListeners.get("snapshot") ?? []) {
      fn({
        data: JSON.stringify({
          enabled: true,
          flags: { "pricing-config": { value: 50, currency: "GBP" } },
          bigSegmentsStatus: "BIG_SEGMENT_STALE",
        }),
      } as MessageEvent<string>);
    }
    expect(client.getBigSegmentsStatus()).toBe("BIG_SEGMENT_STALE");

    await client.refresh();
    expect(seenIfNoneMatch[1]).toBeNull();
    expect(client.getBigSegmentsStatus()).toBe("NOT_CONFIGURED");
    client.stop();

    // OFREP bulk merge keeps BIG_SEGMENT_STALE even when a later flag reports HEALTHY.
    const ofrepFetch = vi.fn(async () =>
      new Response(
        JSON.stringify({
          flags: [
            {
              key: "flag-stale",
              value: false,
              variant: "off",
              reason: "DEFAULT",
              metadata: { "toggle.bigSegmentsStatus": "BIG_SEGMENT_STALE" },
            },
            {
              key: "flag-healthy",
              value: true,
              variant: "on",
              reason: "STATIC",
              metadata: { "toggle.bigSegmentsStatus": "HEALTHY" },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    ) as unknown as typeof fetch;

    const ofrepClient = new ToggleWebClient({
      endpoint: "http://localhost:8080/ofrep/v1/evaluate/flags",
      mode: "ofrep",
      getContext: () => ({ targetingKey: "u1" }),
      fetchImpl: ofrepFetch,
    });
    await ofrepClient.start();
    expect(ofrepClient.getBigSegmentsStatus()).toBe("BIG_SEGMENT_STALE");
    ofrepClient.stop();
  });
});
