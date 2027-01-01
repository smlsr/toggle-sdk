import { VERSION } from "./version.js";

export const DEFAULT_MAX_WATCHER_UNKNOWN_KEYS = 1000;
export const WATCHER_OVERFLOW_FLAG_KEY = "__cardinality_overflow__";
export const DEFAULT_WATCHER_FLUSH_INTERVAL_MS = 15_000;

export type WatcherValueKind = "boolean" | "string" | "number" | "object" | "unknown";
export type WatcherOutcome = "hit" | "miss" | "type_mismatch" | "disabled" | "error";

export interface WatcherEvent {
  readonly flag_key: string;
  readonly value_kind: WatcherValueKind;
  readonly outcome: WatcherOutcome;
  readonly error_code?: string;
  readonly count: number;
  readonly first_seen_at: string;
  readonly last_seen_at: string;
}

export interface WatcherBatchPayload {
  readonly sdk_name: string;
  readonly sdk_version: string;
  readonly source_name: string;
  readonly service_name: string;
  readonly source: "sdk_ingest";
  readonly events: readonly WatcherEvent[];
}

export interface WatcherTelemetryOptions {
  readonly endpoint?: string;
  readonly apiKey?: string;
  readonly sourceName?: string;
  readonly serviceName?: string;
  readonly getToken?: () => string | null | undefined | Promise<string | null | undefined>;
  readonly fetchImpl?: typeof fetch;
  readonly flushIntervalMs?: number;
  readonly maxUnknown?: number;
  readonly offline?: boolean;
}

interface InternalBucket {
  flagKey: string;
  valueKind: WatcherValueKind;
  outcome: WatcherOutcome;
  errorCode: string;
  count: number;
  firstSeenIso: string;
  lastSeenIso: string;
}

function isDisabledString(raw: string | undefined): boolean {
  const trimmed = (raw ?? "").trim();
  return trimmed === "" || trimmed.toLowerCase() === "disabled";
}

export function deriveWatcherEndpoint(rawEndpoint: string | undefined): string {
  const trimmed = (rawEndpoint ?? "").trim();
  if (isDisabledString(trimmed)) {
    return "";
  }
  try {
    const base = typeof window !== "undefined" ? window.location.origin : "http://localhost";
    const u = new URL(trimmed, base);
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return "";
    }
    return `${u.origin}/ingest/v1/watcher`;
  } catch {
    return "";
  }
}

export function classifyWatcherOutcome(reason: string, errorType: string): WatcherOutcome {
  if (errorType === "FLAG_NOT_FOUND") {
    return "miss";
  }
  if (errorType === "TYPE_MISMATCH") {
    return "type_mismatch";
  }
  if (reason.toUpperCase() === "DISABLED") {
    return "disabled";
  }
  if (errorType || reason.toUpperCase() === "ERROR") {
    return "error";
  }
  return "hit";
}

export class WatcherTelemetry {
  private readonly endpoint: string;
  private readonly apiKey: string;
  private readonly serviceName: string;
  private readonly getToken?: WatcherTelemetryOptions["getToken"];
  private readonly fetchImpl: typeof fetch;
  private readonly flushIntervalMs: number;
  private readonly maxUnknown: number;
  private readonly offline: boolean;

  private buckets = new Map<string, InternalBucket>();
  private unknownKeys = new Set<string>();
  private timer: ReturnType<typeof setInterval> | null = null;
  private inFlightFlush: Promise<void> | null = null;

  constructor(options: WatcherTelemetryOptions) {
    const rawEp = (options.endpoint ?? "").trim();
    this.endpoint = isDisabledString(rawEp) ? "" : rawEp;
    this.apiKey = (options.apiKey ?? "").trim();
    this.serviceName =
      [options.sourceName, options.serviceName]
        .map((v) => (v ?? "").trim())
        .find((v) => v.length > 0) ?? "";
    this.getToken = options.getToken;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.flushIntervalMs =
      options.flushIntervalMs && options.flushIntervalMs > 0
        ? options.flushIntervalMs
        : DEFAULT_WATCHER_FLUSH_INTERVAL_MS;
    this.maxUnknown =
      options.maxUnknown && options.maxUnknown > 0
        ? options.maxUnknown
        : DEFAULT_MAX_WATCHER_UNKNOWN_KEYS;
    this.offline = Boolean(options.offline);
  }

  public canFlush(): boolean {
    const hasApiKey = this.apiKey !== "" && !isDisabledString(this.apiKey);
    const hasAuth = hasApiKey || Boolean(this.getToken);
    return !this.offline && this.endpoint !== "" && hasAuth;
  }

  public hasPending(): boolean {
    return this.buckets.size > 0;
  }

  public record(
    flagKey: string,
    valueKind: WatcherValueKind,
    outcome: WatcherOutcome,
    errorCode = "",
  ): void {
    if (!this.canFlush()) {
      return;
    }
    const trimmedKey = flagKey.trim();
    if (!trimmedKey) {
      return;
    }
    let keyFlag = trimmedKey;
    if (outcome === "miss" || outcome === "type_mismatch" || outcome === "error") {
      if (!this.unknownKeys.has(trimmedKey)) {
        if (this.unknownKeys.size >= this.maxUnknown) {
          keyFlag = WATCHER_OVERFLOW_FLAG_KEY;
        } else {
          this.unknownKeys.add(trimmedKey);
        }
      }
    }
    const nowIso = new Date().toISOString();
    const mapKey = `${keyFlag}\u0000${valueKind}\u0000${outcome}\u0000${errorCode}`;
    const existing = this.buckets.get(mapKey);
    if (existing) {
      existing.count += 1;
      existing.lastSeenIso = nowIso;
      return;
    }
    this.buckets.set(mapKey, {
      flagKey: keyFlag,
      valueKind,
      outcome,
      errorCode,
      count: 1,
      firstSeenIso: nowIso,
      lastSeenIso: nowIso,
    });
  }

  public snapshot(): readonly WatcherEvent[] {
    return this.collect();
  }

  public async flush(): Promise<void> {
    if (!this.canFlush()) {
      return;
    }
    // Wait for any already-running periodic flush so stop()/flushWatcher() drains
    // buffered events sequentially instead of silently dropping them.
    while (this.inFlightFlush !== null) {
      try {
        await this.inFlightFlush;
      } catch {
        // Prior flush error is handled by its caller; continue draining current buckets.
      }
    }
    if (this.buckets.size === 0) {
      return;
    }
    const run = this.flushOnce();
    this.inFlightFlush = run;
    try {
      await run;
    } finally {
      if (this.inFlightFlush === run) {
        this.inFlightFlush = null;
      }
    }
  }

  private async flushOnce(): Promise<void> {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timeoutId =
      controller !== null
        ? setTimeout(() => controller.abort(new Error("watcher flush timeout")), 5_000)
        : null;
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "X-Toggle-SDK": `toggle-web/${VERSION}`,
      };
      if (this.serviceName) {
        headers["X-Toggle-Source-Name"] = this.serviceName;
        headers["X-Toggle-Service"] = this.serviceName;
      }
      if (this.apiKey && !isDisabledString(this.apiKey)) {
        headers["X-API-Key"] = this.apiKey;
        headers["Authorization"] = `Bearer ${this.apiKey}`;
      } else if (this.getToken) {
        const token = (await this.getToken()) ?? null;
        if (!token) {
          return;
        }
        headers["Authorization"] = `Bearer ${token}`;
      }
      const events = this.drain();
      if (events.length === 0) {
        return;
      }
      const payload: WatcherBatchPayload = {
        sdk_name: "toggle-web",
        sdk_version: VERSION,
        source_name: this.serviceName,
        service_name: this.serviceName,
        source: "sdk_ingest",
        events,
      };
      await this.fetchImpl(this.endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: controller?.signal,
      });
    } finally {
      if (timeoutId !== null) {
        clearTimeout(timeoutId);
      }
    }
  }

  public start(): void {
    if (!this.canFlush() || this.timer !== null) {
      return;
    }
    this.timer = setInterval(() => {
      void this.flush().catch(() => {
        // Non-fatal browser telemetry flush failure.
      });
    }, this.flushIntervalMs);
  }

  public stop(): void {
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  private drain(): WatcherEvent[] {
    const events = this.collect();
    this.buckets.clear();
    this.unknownKeys.clear();
    return events;
  }

  private collect(): WatcherEvent[] {
    const out: WatcherEvent[] = [];
    for (const b of this.buckets.values()) {
      const ev: WatcherEvent = b.errorCode
        ? {
            flag_key: b.flagKey,
            value_kind: b.valueKind,
            outcome: b.outcome,
            error_code: b.errorCode,
            count: b.count,
            first_seen_at: b.firstSeenIso,
            last_seen_at: b.lastSeenIso,
          }
        : {
            flag_key: b.flagKey,
            value_kind: b.valueKind,
            outcome: b.outcome,
            count: b.count,
            first_seen_at: b.firstSeenIso,
            last_seen_at: b.lastSeenIso,
          };
      out.push(ev);
    }
    return out;
  }
}
