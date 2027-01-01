// SPDX-License-Identifier: MIT
export type FlagValue = boolean | string | number | Record<string, unknown> | unknown[];

export type ToggleProviderState = "off" | "on" | "degraded" | "misconfigured";

export type RefreshMode = "snapshot" | "ofrep";

export type BigSegmentsStatus =
  | "HEALTHY"
  | "BIG_SEGMENT_STALE"
  | "STORE_ERROR"
  | "NOT_CONFIGURED";

export type EvaluationReason =
  | "STATIC"
  | "TARGETING_MATCH"
  | "SPLIT"
  | "DEFAULT"
  | "DISABLED"
  | "PREREQUISITE_FAILED"
  | "CACHED"
  | "ERROR";

export interface FlagEntry {
  readonly value: FlagValue;
  readonly variant?: string;
  readonly reason?: EvaluationReason;
  readonly version?: string;
}

export interface FlagSnapshot {
  readonly enabled: boolean;
  readonly flags: Record<string, FlagValue | FlagEntry>;
  readonly pollAfterSeconds?: number;
  readonly etag?: string;
  readonly version?: string;
  readonly bigSegmentsStatus?: BigSegmentsStatus;
}

export interface EvaluationResult<T extends FlagValue> {
  readonly flagKey: string;
  readonly value: T;
  readonly variant: string;
  readonly reason: EvaluationReason;
  readonly errorType: string;
  readonly version: string;
  readonly bigSegmentsStatus?: BigSegmentsStatus;
}

export interface ToggleAppConfig {
  readonly flagsEnabled?: boolean;
  readonly flagsEndpoint?: string;
  readonly flagsWatcherEndpoint?: string;
}

export interface ToggleWebClientOptions {
  readonly endpoint?: string;
  readonly sseUrl?: string;
  readonly mode?: RefreshMode;
  readonly flagSet?: string;
  readonly sourceName?: string;
  readonly serviceName?: string;
  readonly getToken?: () => string | null | undefined | Promise<string | null | undefined>;
  readonly getContext?: () => Record<string, unknown>;
  readonly intervalMs?: number;
  readonly jitterMs?: number;
  readonly timeoutMs?: number;
  readonly initialSnapshot?: FlagSnapshot;
  readonly runtimeConfig?: ToggleAppConfig;
  readonly fetchImpl?: typeof fetch;
  readonly eventSourceFactory?: (url: string) => EventSourceLike;
  readonly otlpMetricsEndpoint?: string;
  readonly watcherEndpoint?: string;
  readonly watcherApiKey?: string;
  readonly watcherFlushIntervalMs?: number;
  readonly watcherEnabled?: boolean;
  readonly offline?: boolean;
}

export interface EventSourceLike {
  addEventListener(type: string, listener: (event: MessageEvent<string>) => void): void;
  removeEventListener(type: string, listener: (event: MessageEvent<string>) => void): void;
  close(): void;
  onerror: ((event: Event) => void) | null;
}

export function assertNever(value: never): never {
  throw new Error(`Unhandled discriminated union variant: ${String(value)}`);
}

export function parseBigSegmentsStatus(raw: unknown): BigSegmentsStatus | undefined {
  switch (raw) {
    case "HEALTHY":
    case "BIG_SEGMENT_STALE":
    case "STORE_ERROR":
    case "NOT_CONFIGURED":
      return raw;
    default:
      return undefined;
  }
}
