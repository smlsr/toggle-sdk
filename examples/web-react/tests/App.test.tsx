// SPDX-License-Identifier: MIT
import React from "react";
import { act, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import {
  ToggleWebClient,
  VERSION,
  type EventSourceLike,
} from "@ttec/toggle-web";
import { DemoApp } from "../src/App.js";

class MockSSE implements EventSourceLike {
  private readonly listeners = new Map<string, Set<(event: MessageEvent<string>) => void>>();
  public onerror: ((event: Event) => void) | null = null;
  public closed = false;

  addEventListener(type: string, listener: (event: MessageEvent<string>) => void): void {
    const set = this.listeners.get(type) ?? new Set();
    set.add(listener);
    this.listeners.set(type, set);
  }

  removeEventListener(type: string, listener: (event: MessageEvent<string>) => void): void {
    this.listeners.get(type)?.delete(listener);
  }

  emit(type: string, payload: unknown): void {
    const ev = new MessageEvent<string>(type, { data: JSON.stringify(payload) });
    for (const fn of this.listeners.get(type) ?? []) {
      fn(ev);
    }
  }

  close(): void {
    this.closed = true;
  }
}

describe("Toggle React / Web SDK comprehensive example", () => {
  it("renders BFF /v1/flags typed flags, Option 4 icon, 5-component footer, and reacts live to SSE updates", async () => {
    let sse: MockSSE | undefined;
    const client = new ToggleWebClient({
      endpoint: "/v1/flags",
      sseUrl: "/v1/flags/stream",
      mode: "snapshot",
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            enabled: true,
            pollAfterSeconds: 30,
            bigSegmentsStatus: "HEALTHY",
            flags: {
              "HOS-4101": { value: true, variant: "on", reason: "TARGETING_MATCH" },
              "HOS-4102": { value: "claude-opus-5-5", variant: "flagship", reason: "TARGETING_MATCH" },
              "HOS-4103": { value: 6000, variant: "vip", reason: "TARGETING_MATCH" },
              "HOS-4104": {
                value: { tier: "platinum", maxLatencyMs: 250, primaryAccentHex: "#10B981" },
                variant: "platinum",
                reason: "TARGETING_MATCH",
              },
              "HOS-4107": { value: "copilot-inline", variant: "variant_a", reason: "SPLIT" },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      eventSourceFactory: () => {
        sse = new MockSSE();
        return sse;
      },
    });

    await client.start();
    render(<DemoApp client={client} />);

    // Verify Option 4 icon & 5-component version footer
    expect(screen.getByRole("img", { name: "Toggle Icon" })).toBeTruthy();
    const footer = screen.getByTestId("app-version-footer");
    expect(footer.getAttribute("data-version")).toBe(VERSION);

    // Verify all 4 flag types + VIP Big-Segment UI + A/B variant + Big Segments health badge
    expect(screen.getByTestId("vip-workspace-panel")).toBeTruthy();
    expect(screen.getByTestId("segment-health-badge").textContent).toContain("HEALTHY");
    expect(screen.getByTestId("ai-model").textContent).toBe("claude-opus-5-5");
    expect(screen.getByTestId("rate-limit").textContent).toContain("6000");
    expect(screen.getByTestId("sla-tier").textContent).toContain("platinum (250ms)");
    expect(screen.getByTestId("experiment-variant").textContent).toContain("Variant A");

    // Push a live SSE snapshot transitioning Big Segments to STALE (fail-closed) without page reload
    expect(sse).toBeDefined();
    act(() => {
      sse!.emit("snapshot", {
        enabled: true,
        pollAfterSeconds: 30,
        bigSegmentsStatus: "BIG_SEGMENT_STALE",
        flags: {
          "HOS-4101": { value: false, variant: "off", reason: "DEFAULT" },
          "HOS-4102": { value: "gemini-4-neon", variant: "fast", reason: "DEFAULT" },
          "HOS-4103": { value: 600, variant: "standard", reason: "DEFAULT" },
          "HOS-4104": {
            value: { tier: "standard", maxLatencyMs: 1000, primaryAccentHex: "#4F46E5" },
            variant: "standard",
            reason: "DEFAULT",
          },
          "HOS-4107": { value: "copilot-dock", variant: "variant_b", reason: "SPLIT" },
        },
      });
    });

    expect(screen.getByTestId("standard-workspace-panel")).toBeTruthy();
    expect(screen.getByTestId("segment-health-badge").textContent).toContain("STALE");
    expect(screen.getByTestId("ai-model").textContent).toBe("gemini-4-neon");
    expect(screen.getByTestId("rate-limit").textContent).toContain("600");
    expect(screen.getByTestId("experiment-variant").textContent).toContain("Variant B");

    client.stop();
    expect(sse?.closed).toBe(true);
  });
});
