import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ToggleProvider,
  ToggleWebClient,
  VERSION,
  resolveFlagsEnabled,
  useBooleanFlag,
  useNumberFlag,
  useObjectFlag,
  useStringFlag,
  useToggleState,
  useToggleVersion,
  validateVersion,
  type EventSourceLike,
} from "../src/index.js";
import { mockFlagSnapshot, withFlags } from "../src/testing.js";

afterEach(() => {
  cleanup();
  delete window.__APP_CONFIG__;
  delete window.__TOGGLE_BOOTSTRAP__;
});

function HookProbe() {
  const boolFlag = useBooleanFlag("HOS-1001", false);
  const strFlag = useStringFlag("exp-prompt", "control-v1");
  const numFlag = useNumberFlag("ops-retries", 1);
  const objFlag = useObjectFlag("ops-config", { mode: "default" });
  const version = useToggleVersion();
  const state = useToggleState();

  return (
    <div>
      <span data-testid="bool">{String(boolFlag.value)}</span>
      <span data-testid="str">{strFlag.value}</span>
      <span data-testid="num">{String(numFlag.value)}</span>
      <span data-testid="obj">{JSON.stringify(objFlag.value)}</span>
      <span data-testid="version">{version}</span>
      <span data-testid="state">{state}</span>
    </div>
  );
}

describe("@ttec/toggle-web", () => {
  it("exposes a valid 5-component VERSION", () => {
    expect(validateVersion(VERSION)).toBe(true);
    expect(VERSION.startsWith("1.0.0.1.")).toBe(true);
    expect(validateVersion("1.0.0")).toBe(false);
  });

  it("resolves flagsEnabled with window.__APP_CONFIG__ > runtimeConfig > snapshot precedence", () => {
    expect(resolveFlagsEnabled()).toBe(false);
    expect(resolveFlagsEnabled(undefined, { enabled: true, flags: {} })).toBe(true);
    expect(resolveFlagsEnabled({ flagsEnabled: false }, { enabled: true, flags: {} })).toBe(false);
    window.__APP_CONFIG__ = { flagsEnabled: true };
    expect(resolveFlagsEnabled({ flagsEnabled: false }, { enabled: false, flags: {} })).toBe(true);
  });

  it("renders all React 19 hooks with deterministic withFlags wrapper and emits OTel metrics", () => {
    const { client, Wrapper } = withFlags({
      "HOS-1001": true,
      "exp-prompt": "concise-v2",
      "ops-retries": 5,
      "ops-config": { mode: "stream", batch: 4 },
    });

    render(
      <Wrapper>
        <HookProbe />
      </Wrapper>,
    );

    expect(screen.getByTestId("bool").textContent).toBe("true");
    expect(screen.getByTestId("str").textContent).toBe("concise-v2");
    expect(screen.getByTestId("num").textContent).toBe("5");
    expect(screen.getByTestId("obj").textContent).toBe('{"mode":"stream","batch":4}');
    expect(screen.getByTestId("version").textContent).toBe(VERSION);
    expect(screen.getByTestId("state").textContent).toBe("on");

    const events = client.metrics.getRecordedEvents();
    expect(events.length).toBeGreaterThanOrEqual(4);
    expect(events.every((e) => e.sdkVersion === VERSION)).toBe(true);
  });

  it("supports ETag 304 conditional polling, keeps last values on error, and updates live via SSE", async () => {
    let callCount = 0;
    const mockFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      callCount += 1;
      const headers = new Headers(init?.headers);
      if (callCount === 1) {
        return new Response(
          JSON.stringify({
            enabled: true,
            flags: { "HOS-1001": true, "exp-prompt": "concise-v2" },
            pollAfterSeconds: 30,
          }),
          { status: 200, headers: { ETag: '"etag-1"', "Content-Type": "application/json" } },
        );
      }
      if (callCount === 2 && headers.get("If-None-Match") === '"etag-1"') {
        return new Response(null, { status: 304 });
      }
      return new Response("upstream error", { status: 503 });
    }) as unknown as typeof fetch;

    const sseListeners: Record<string, Array<(ev: MessageEvent<string>) => void>> = {};
    const fakeEventSource: EventSourceLike = {
      addEventListener(type, listener) {
        sseListeners[type] = sseListeners[type] ?? [];
        sseListeners[type].push(listener);
      },
      removeEventListener() {},
      close: vi.fn(),
      onerror: null,
    };

    const client = new ToggleWebClient({
      endpoint: "/v1/flags",
      sseUrl: "/api/v1/stream",
      intervalMs: 60_000,
      jitterMs: 0,
      fetchImpl: mockFetch,
      eventSourceFactory: () => fakeEventSource,
      getToken: () => "jwt-token-1",
    });

    render(
      <ToggleProvider client={client}>
        <HookProbe />
      </ToggleProvider>,
    );

    await act(async () => {
      await Promise.resolve();
    });

    expect(screen.getByTestId("bool").textContent).toBe("true");
    expect(client.getETag()).toBe('"etag-1"');

    // Second refresh returns 304 Not Modified and preserves state=on.
    await act(async () => {
      await client.refresh();
    });
    expect(client.getState()).toBe("on");
    expect(screen.getByTestId("bool").textContent).toBe("true");

    // Third refresh returns 503 -> state=degraded, last values preserved!
    await act(async () => {
      await client.refresh();
    });
    expect(client.getState()).toBe("degraded");
    expect(screen.getByTestId("bool").textContent).toBe("true");

    // SSE live update pushes new snapshot immediately.
    await act(async () => {
      const ev = new MessageEvent("snapshot", {
        data: JSON.stringify({
          enabled: true,
          flags: { "HOS-1001": false, "exp-prompt": "control-v1" },
        }),
      });
      for (const listener of sseListeners["snapshot"] ?? []) {
        listener(ev);
      }
    });
    expect(client.getState()).toBe("on");
    expect(screen.getByTestId("bool").textContent).toBe("false");
    expect(screen.getByTestId("str").textContent).toBe("control-v1");

    client.stop();
  });

  it("supports OFREP bulk evaluation mode and Playwright mockFlagSnapshot helper", async () => {
    const mockFetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          flags: [
            { key: "HOS-1001", value: true, variant: "on", reason: "TARGETING_MATCH" },
            { key: "ops-retries", value: 9, variant: "nine", reason: "STATIC" },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const client = new ToggleWebClient({
      endpoint: "/ofrep/v1/evaluate/flags",
      mode: "ofrep",
      fetchImpl: mockFetch,
      getContext: () => ({ targetingKey: "tnt_acmecorp" }),
    });
    await client.refresh();
    expect(client.evaluateBoolean("HOS-1001", false).value).toBe(true);
    expect(client.evaluateNumber("ops-retries", 1).value).toBe(9);
    client.stop();

    let fulfilledBody = "";
    await mockFlagSnapshot(
      {
        async route(_url, handler) {
          await handler({
            async fulfill(resp) {
              fulfilledBody = resp.body;
            },
          });
        },
      },
      { "HOS-1001": true },
    );
    expect(JSON.parse(fulfilledBody)).toEqual({
      enabled: true,
      flags: { "HOS-1001": true },
      pollAfterSeconds: 30,
    });
  });

  it("short-circuits network and SSE when unprovisioned, disabled, or snapshot returns enabled: false", async () => {
    const fetchSpy = vi.fn(async () => new Response("should not be called")) as unknown as typeof fetch;
    const sseFactory = vi.fn(() => ({
      addEventListener() {},
      removeEventListener() {},
      close() {},
      onerror: null,
    }));

    // 1. Empty endpoint -> zero fetch, zero SSE, safe defaults.
    const cEmpty = new ToggleWebClient({
      endpoint: "",
      sseUrl: "/api/v1/stream",
      fetchImpl: fetchSpy,
      eventSourceFactory: sseFactory,
    });
    await cEmpty.start();
    expect(cEmpty.getState()).toBe("off");
    expect(cEmpty.evaluateBoolean("demo.ui.toggle-live-badge", false).value).toBe(false);
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(sseFactory).not.toHaveBeenCalled();
    cEmpty.stop();

    // 2. runtimeConfig.flagsEnabled=false -> zero fetch, zero SSE even on manual refresh().
    const cDisabled = new ToggleWebClient({
      endpoint: "/v1/flags",
      sseUrl: "/api/v1/stream",
      runtimeConfig: { flagsEnabled: false },
      fetchImpl: fetchSpy,
      eventSourceFactory: sseFactory,
    });
    await cDisabled.start();
    await cDisabled.refresh();
    expect(cDisabled.getState()).toBe("off");
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(sseFactory).not.toHaveBeenCalled();
    cDisabled.stop();

    // 3. Snapshot returning enabled: false halts polling and skips SSE.
    const disabledSnapFetch = vi.fn(
      async () =>
        new Response(JSON.stringify({ enabled: false, flags: {}, pollAfterSeconds: 30 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    ) as unknown as typeof fetch;
    const cSnapOff = new ToggleWebClient({
      endpoint: "/v1/flags",
      sseUrl: "/api/v1/stream",
      fetchImpl: disabledSnapFetch,
      eventSourceFactory: sseFactory,
    });
    await cSnapOff.start();
    expect(cSnapOff.getState()).toBe("off");
    expect(sseFactory).not.toHaveBeenCalled();
    cSnapOff.stop();

    // 4. Unreachable endpoint degrades safely without throwing.
    const rejectFetch = vi.fn(async () => {
      throw new Error("ECONNREFUSED");
    }) as unknown as typeof fetch;
    const cDown = new ToggleWebClient({
      endpoint: "/v1/flags",
      fetchImpl: rejectFetch,
      intervalMs: 60_000,
    });
    await cDown.start();
    expect(cDown.getState()).toBe("degraded");
    expect(cDown.evaluateBoolean("ops-demo-ui-toggle-live-badge", false).value).toBe(false);
    cDown.stop();

    // 3. Server-side enabled: false closes SSE and removes visibilitychange listener.
    let closedSSE = false;
    let fetchCalls = 0;
    const fakeEs = {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      close: () => {
        closedSSE = true;
      },
      onerror: null as ((ev: Event) => void) | null,
    };
    const togglingFetch = vi.fn(async () => {
      fetchCalls += 1;
      return new Response(
        JSON.stringify({
          enabled: fetchCalls === 1,
          flags: { "ops-demo-ui-toggle-live-badge": true },
          pollAfterSeconds: 60,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    const cTurnOff = new ToggleWebClient({
      endpoint: "/v1/flags",
      sseUrl: "/v1/flags/stream",
      fetchImpl: togglingFetch,
      eventSourceFactory: () => fakeEs,
      intervalMs: 60_000,
    });
    await cTurnOff.start();
    expect(cTurnOff.getState()).toBe("on");
    expect(closedSSE).toBe(false);

    // Second refresh returns enabled: false -> must close SSE and stop reacting to visibilitychange.
    await cTurnOff.refresh();
    expect(cTurnOff.getState()).toBe("off");
    expect(closedSSE).toBe(true);
    const callsAfterOff = fetchCalls;
    Object.defineProperty(document, "visibilityState", {
      value: "visible",
      configurable: true,
    });
    document.dispatchEvent(new Event("visibilitychange"));
    await new Promise((r) => setTimeout(r, 20));
    expect(fetchCalls).toBe(callsAfterOff);
    cTurnOff.stop();

    // 4. stop() aborts an in-flight refresh and prevents late state transitions.
    let aborted = false;
    const hangFetch = vi.fn((_input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          aborted = true;
          reject(new Error("aborted by stop"));
        });
      });
    }) as unknown as typeof fetch;

    const cStopRace = new ToggleWebClient({
      endpoint: "/v1/flags",
      fetchImpl: hangFetch,
      timeoutMs: 60_000,
      intervalMs: 60_000,
    });
    const startPromise = cStopRace.start();
    cStopRace.stop();
    await startPromise;
    expect(aborted).toBe(true);
    expect(cStopRace.getState()).toBe("off");

    // 5. Overlapping refreshes do not spuriously degrade a healthy client or apply stale payloads.
    let callNum = 0;
    const statesObserved: string[] = [];
    const overlapFetch = vi.fn((_input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      callNum += 1;
      const myCall = callNum;
      if (myCall === 1) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              enabled: true,
              flags: { "ops-demo-ui-toggle-live-badge": false },
              pollAfterSeconds: 60,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (myCall === 2) {
        // Superseded in-flight request that rejects when aborted by call #3
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new Error("superseded")));
        });
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            enabled: true,
            flags: { "ops-demo-ui-toggle-live-badge": true },
            pollAfterSeconds: 60,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );
    }) as unknown as typeof fetch;

    const cOverlap = new ToggleWebClient({
      endpoint: "/v1/flags",
      fetchImpl: overlapFetch,
      intervalMs: 60_000,
    });
    cOverlap.subscribe(() => {
      statesObserved.push(cOverlap.getState());
    });
    await cOverlap.start();
    expect(cOverlap.getState()).toBe("on");
    const slowRefresh = cOverlap.refresh();
    const fastRefresh = cOverlap.refresh();
    await Promise.all([slowRefresh, fastRefresh]);
    expect(cOverlap.getState()).toBe("on");
    expect(statesObserved).not.toContain("degraded");
    expect(cOverlap.evaluateBoolean("ops-demo-ui-toggle-live-badge", false).value).toBe(true);
    cOverlap.stop();

    // 6. Overlapping refresh() during start() still connects SSE and keeps client "on".
    let startCall = 0;
    let sseConnected = false;
    const startOverlapFetch = vi.fn((_input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      startCall += 1;
      if (startCall === 1) {
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new Error("superseded initial")));
        });
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            enabled: true,
            flags: { "ops-demo-ui-toggle-live-badge": true },
            pollAfterSeconds: 60,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );
    }) as unknown as typeof fetch;

    const cStartOverlap = new ToggleWebClient({
      endpoint: "/v1/flags",
      sseUrl: "/v1/flags/stream",
      fetchImpl: startOverlapFetch,
      eventSourceFactory: () => {
        sseConnected = true;
        return {
          addEventListener: vi.fn(),
          removeEventListener: vi.fn(),
          close: vi.fn(),
          onerror: null,
        };
      },
      intervalMs: 60_000,
    });
    const pStart = cStartOverlap.start();
    const pManual = cStartOverlap.refresh();
    await Promise.all([pStart, pManual]);
    expect(cStartOverlap.getState()).toBe("on");
    expect(sseConnected).toBe(true);
    expect(cStartOverlap.evaluateBoolean("ops-demo-ui-toggle-live-badge", false).value).toBe(true);
    cStartOverlap.stop();
  });
});
