import type { ReactNode } from "react";
import { ToggleWebClient } from "./client.js";
import { ToggleProvider } from "./react.js";
import type { FlagEntry, FlagValue } from "./types.js";
import { VERSION, VERSION_HEADER } from "./version.js";

export interface PlaywrightPageLike {
  route(
    url: string | RegExp,
    handler: (route: {
      fulfill(response: {
        status: number;
        contentType: string;
        headers: Record<string, string>;
        body: string;
      }): Promise<void>;
    }) => Promise<void>,
  ): Promise<void>;
}

/**
 * Playwright helper that intercepts GET /v1/flags with a deterministic Toggle snapshot.
 */
export async function mockFlagSnapshot(
  page: PlaywrightPageLike,
  flags: Record<string, boolean>,
  options?: { enabled?: boolean; pollAfterSeconds?: number; routePattern?: string },
): Promise<void> {
  const body = JSON.stringify({
    enabled: options?.enabled ?? true,
    flags,
    pollAfterSeconds: options?.pollAfterSeconds ?? 30,
  });
  await page.route(options?.routePattern ?? "**/v1/flags", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      headers: {
        "Cache-Control": "private, no-cache",
        Vary: "Authorization",
        ETag: '"mock-snapshot-v1"',
        [VERSION_HEADER]: VERSION,
      },
      body,
    });
  });
}

/**
 * Vitest / React Testing Library wrapper providing deterministic in-memory flags.
 */
export function withFlags(
  flags: Record<string, FlagValue | FlagEntry>,
  options?: { enabled?: boolean },
): { client: ToggleWebClient; Wrapper: ({ children }: { children: ReactNode }) => ReactNode } {
  const client = new ToggleWebClient({
    initialSnapshot: {
      enabled: options?.enabled ?? true,
      flags,
      pollAfterSeconds: 30,
    },
  });

  function Wrapper({ children }: { children: ReactNode }): ReactNode {
    return <ToggleProvider client={client}>{children}</ToggleProvider>;
  }

  return { client, Wrapper };
}
