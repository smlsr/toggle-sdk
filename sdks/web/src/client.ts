import { ToggleWebMetrics } from "./otel.js";
import {
  assertNever,
  type EvaluationReason,
  type EvaluationResult,
  type EventSourceLike,
  type FlagEntry,
  type FlagSnapshot,
  type FlagValue,
  type RefreshMode,
  type ToggleAppConfig,
  type ToggleProviderState,
  type ToggleWebClientOptions,
} from "./types.js";
import { VERSION } from "./version.js";
import {
  DEFAULT_WATCHER_FLUSH_INTERVAL_MS,
  WatcherTelemetry,
  classifyWatcherOutcome,
  deriveWatcherEndpoint,
  type WatcherValueKind,
} from "./watcher.js";

declare global {
  interface Window {
    __APP_CONFIG__?: ToggleAppConfig;
    __TOGGLE_BOOTSTRAP__?: FlagSnapshot;
  }
}

type Listener = () => void;

function isFlagEntry(raw: FlagValue | FlagEntry): raw is FlagEntry {
  return (
    typeof raw === "object" &&
    raw !== null &&
    !Array.isArray(raw) &&
    "value" in raw &&
    typeof (raw as { value?: unknown }).value !== "undefined"
  );
}

function normalizeFlags(raw: Record<string, FlagValue | FlagEntry>): Record<string, FlagEntry> {
  const out: Record<string, FlagEntry> = {};
  for (const [key, item] of Object.entries(raw)) {
    if (isFlagEntry(item)) {
      out[key] = item;
    } else {
      out[key] = {
        value: item,
        variant: typeof item === "object" ? "object" : String(item),
        reason: "STATIC",
      };
    }
  }
  return out;
}

/**
 * Resolves flagsEnabled using Blueprint §12.4 precedence:
 * 1. window.__APP_CONFIG__.flagsEnabled
 * 2. runtimeConfig.flagsEnabled
 * 3. snapshot.enabled
 * Defaults to false (dormant) when unspecified.
 */
export function resolveFlagsEnabled(
  runtimeConfig?: ToggleAppConfig,
  snapshot?: FlagSnapshot,
): boolean {
  if (typeof window !== "undefined" && typeof window.__APP_CONFIG__?.flagsEnabled === "boolean") {
    return window.__APP_CONFIG__.flagsEnabled;
  }
  if (typeof runtimeConfig?.flagsEnabled === "boolean") {
    return runtimeConfig.flagsEnabled;
  }
  if (typeof snapshot?.enabled === "boolean") {
    return snapshot.enabled;
  }
  return false;
}

export class ToggleWebClient {
  private readonly endpoint: string;
  private readonly sseUrl: string;
  private readonly mode: RefreshMode;
  private readonly getToken?: ToggleWebClientOptions["getToken"];
  private readonly getContext?: ToggleWebClientOptions["getContext"];
  private readonly baseIntervalMs: number;
  private readonly jitterMs: number;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly eventSourceFactory?: (url: string) => EventSourceLike;
  private readonly runtimeConfig?: ToggleAppConfig;
  private readonly serviceName: string;
  private readonly offline: boolean;

  public readonly metrics: ToggleWebMetrics;
  public readonly watcher: WatcherTelemetry;

  private flags: Record<string, FlagEntry> = {};
  private state: ToggleProviderState = "off";
  private etag: string = "";
  private lastToken: string | null = null;
  private pollTimer: ReturnType<typeof setTimeout> | null = null;
  private eventSource: EventSourceLike | null = null;
  private activeRefreshController: AbortController | null = null;
  private activeRefreshTimer: ReturnType<typeof setTimeout> | null = null;
  private activeRefreshPromise: Promise<void> | null = null;
  private refreshSeq = 0;
  private listeners: Set<Listener> = new Set();
  private started = false;
  private destroyed = false;
  private hasLoadedSnapshot = false;
  private pollAfterSeconds = 30;
  private revision = 0;

  private readonly onVisibilityChange = (): void => {
    if (typeof document !== "undefined" && document.visibilityState === "visible") {
      void this.refresh();
    }
  };

  constructor(options: ToggleWebClientOptions = {}) {
    const cfgEndpoint =
      options.endpoint ??
      options.runtimeConfig?.flagsEndpoint ??
      (typeof window !== "undefined" ? window.__APP_CONFIG__?.flagsEndpoint : undefined) ??
      "";

    this.endpoint = cfgEndpoint.trim();
    this.sseUrl = (options.sseUrl ?? "").trim();
    this.mode = options.mode ?? "snapshot";
    this.getToken = options.getToken;
    this.getContext = options.getContext;
    this.baseIntervalMs = options.intervalMs ?? 30_000;
    this.jitterMs = options.jitterMs ?? 3_000;
    this.timeoutMs = options.timeoutMs ?? 3_000;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.eventSourceFactory = options.eventSourceFactory;
    this.runtimeConfig = options.runtimeConfig;
    this.serviceName = (options.serviceName ?? options.flagSet ?? "web").trim();
    this.offline = Boolean(options.offline);

    this.metrics = new ToggleWebMetrics({
      flagSet: options.flagSet ?? "web",
      otlpEndpoint: options.otlpMetricsEndpoint,
      fetchImpl: this.fetchImpl,
    });

    const explicitWatcherEp = (
      options.watcherEndpoint ??
      options.runtimeConfig?.flagsWatcherEndpoint ??
      (typeof window !== "undefined" ? window.__APP_CONFIG__?.flagsWatcherEndpoint : undefined) ??
      ""
    ).trim();
    let watcherEp = explicitWatcherEp;
    if (options.watcherEnabled === false) {
      watcherEp = "";
    } else if (!watcherEp && options.watcherEnabled === true && !this.isEndpointDisabled()) {
      watcherEp = deriveWatcherEndpoint(this.endpoint);
    }

    this.watcher = new WatcherTelemetry({
      endpoint: watcherEp,
      apiKey: options.watcherApiKey,
      serviceName: this.serviceName,
      getToken: this.getToken,
      fetchImpl: this.fetchImpl,
      flushIntervalMs: options.watcherFlushIntervalMs ?? DEFAULT_WATCHER_FLUSH_INTERVAL_MS,
      offline: this.offline || this.isConfigDisabled(),
    });

    const bootstrap =
      options.initialSnapshot ??
      (typeof window !== "undefined" ? window.__TOGGLE_BOOTSTRAP__ : undefined);

    if (bootstrap) {
      this.flags = normalizeFlags(bootstrap.flags);
      this.hasLoadedSnapshot = true;
      if (bootstrap.etag) {
        this.etag = bootstrap.etag;
      }
      if (bootstrap.pollAfterSeconds && bootstrap.pollAfterSeconds > 0) {
        this.pollAfterSeconds = bootstrap.pollAfterSeconds;
      }
      this.setState(bootstrap.enabled ? "on" : "off");
    } else if (this.isEndpointDisabled()) {
      this.setState("off");
    }
  }

  public getState(): ToggleProviderState {
    return this.state;
  }

  public getRevision(): number {
    return this.revision;
  }

  public getETag(): string {
    return this.etag;
  }

  public getVersion(): string {
    return VERSION;
  }

  public subscribe(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  public async start(): Promise<void> {
    if (this.started || this.destroyed) {
      return;
    }
    this.started = true;

    if (this.offline || this.isConfigDisabled()) {
      this.setState("off");
      return;
    }

    if (this.isEndpointDisabled()) {
      if (this.state !== "on") {
        this.setState("off");
      }
      return;
    }

    await this.refresh();
    while (!this.destroyed && this.activeRefreshPromise !== null) {
      await this.activeRefreshPromise;
    }
    if (this.destroyed || this.state === "off") {
      this.detachBackgroundWork();
      return;
    }
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", this.onVisibilityChange);
    }
    this.connectSSE();
    this.watcher.start();
    this.scheduleNextPoll();
  }

  public async flushWatcher(): Promise<void> {
    if (this.offline || this.isConfigDisabled() || this.state === "off") {
      return;
    }
    await this.watcher.flush();
  }

  public stop(): void {
    this.destroyed = true;
    this.started = false;
    this.refreshSeq += 1;
    this.watcher.stop();
    if (!this.offline && !this.isConfigDisabled() && this.state === "on" && this.watcher.canFlush() && this.watcher.hasPending()) {
      void this.watcher.flush().catch(() => {
        // Ignore shutdown telemetry flush errors.
      });
    }
    this.abortPendingRefresh();
    this.detachBackgroundWork();
  }

  private detachBackgroundWork(): void {
    this.watcher.stop();
    if (this.pollTimer !== null) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.eventSource !== null) {
      this.eventSource.close();
      this.eventSource = null;
    }
    if (typeof document !== "undefined") {
      document.removeEventListener("visibilitychange", this.onVisibilityChange);
    }
  }

  private abortPendingRefresh(): void {
    if (this.activeRefreshTimer !== null) {
      clearTimeout(this.activeRefreshTimer);
      this.activeRefreshTimer = null;
    }
    if (this.activeRefreshController !== null) {
      this.activeRefreshController.abort(new Error("toggle web client stopped"));
      this.activeRefreshController = null;
    }
  }

  public async refresh(): Promise<void> {
    if (this.destroyed || this.offline || this.isEndpointDisabled() || this.isConfigDisabled()) {
      return;
    }

    const seq = ++this.refreshSeq;
    this.abortPendingRefresh();
    if (this.destroyed || seq !== this.refreshSeq) {
      return;
    }

    const p = this.runRefresh(seq);
    if (seq === this.refreshSeq) {
      this.activeRefreshPromise = p;
    }
    try {
      await p;
    } finally {
      if (this.activeRefreshPromise === p) {
        this.activeRefreshPromise = null;
      }
    }
  }

  private async runRefresh(seq: number): Promise<void> {
    let controller: AbortController | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;

    try {
      const token = this.getToken ? (await this.getToken()) ?? null : null;
      if (this.destroyed || seq !== this.refreshSeq) {
        return;
      }
      if (token !== this.lastToken) {
        // Identity changed: drop ETag so server evaluates fresh claims.
        this.etag = "";
        this.lastToken = token;
      }

      const headers: Record<string, string> = {
        Accept: "application/json",
      };
      if (token) {
        headers["Authorization"] = `Bearer ${token}`;
      }
      if (this.etag) {
        headers["If-None-Match"] = this.etag;
      }

      controller =
        this.timeoutMs > 0 && typeof AbortController !== "undefined" ? new AbortController() : null;
      timer =
        controller !== null
          ? setTimeout(() => controller?.abort(new Error("toggle web refresh timeout")), this.timeoutMs)
          : null;
      this.activeRefreshController = controller;
      this.activeRefreshTimer = timer;

      let response: Response;
      switch (this.mode) {
        case "snapshot":
          response = await this.fetchImpl(this.endpoint, {
            method: "GET",
            headers,
            signal: controller?.signal,
          });
          break;
        case "ofrep":
          headers["Content-Type"] = "application/json";
          headers["X-Toggle-SDK"] = `toggle-web/${VERSION}`;
          if (this.serviceName) {
            headers["X-Toggle-Service"] = this.serviceName;
          }
          response = await this.fetchImpl(this.endpoint, {
            method: "POST",
            headers,
            body: JSON.stringify({ context: this.getContext ? this.getContext() : {} }),
            signal: controller?.signal,
          });
          break;
        default:
          assertNever(this.mode);
      }

      if (this.destroyed || seq !== this.refreshSeq) {
        return;
      }

      if (response.status === 304) {
        if (this.state !== "on") {
          this.setState("on");
        }
        return;
      }

      if (!response.ok) {
        // Keep last known flag values on transient error (Blueprint §12.4).
        this.setState("degraded");
        return;
      }

      const nextEtag = response.headers.get("ETag") ?? response.headers.get("etag") ?? "";
      const rawJson = (await response.json()) as unknown;
      if (this.destroyed || seq !== this.refreshSeq) {
        return;
      }

      this.applyResponsePayload(rawJson, nextEtag);
    } catch {
      if (this.destroyed || seq !== this.refreshSeq) {
        return;
      }
      // Keep last known flag values on token/network error.
      this.setState("degraded");
    } finally {
      if (timer !== null) {
        clearTimeout(timer);
      }
      if (this.activeRefreshTimer === timer) {
        this.activeRefreshTimer = null;
      }
      if (this.activeRefreshController === controller) {
        this.activeRefreshController = null;
      }
    }
  }

  public evaluateBoolean(flagKey: string, defaultValue: boolean): EvaluationResult<boolean> {
    const start = performance.now();
    const entry = this.flags[flagKey];
    let result: EvaluationResult<boolean>;

    if (this.state === "off" || !entry) {
      result = {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "DEFAULT",
        errorType: this.state === "off" ? "" : "FLAG_NOT_FOUND",
        version: "",
      };
    } else if (typeof entry.value !== "boolean") {
      result = {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "ERROR",
        errorType: "TYPE_MISMATCH",
        version: entry.version ?? "",
      };
    } else {
      result = {
        flagKey,
        value: entry.value,
        variant: entry.variant ?? String(entry.value),
        reason: entry.reason ?? "CACHED",
        errorType: "",
        version: entry.version ?? "",
      };
    }

    this.recordMetric(result, "boolean", (performance.now() - start) * 1000);
    return result;
  }

  public evaluateString(flagKey: string, defaultValue: string): EvaluationResult<string> {
    const start = performance.now();
    const entry = this.flags[flagKey];
    let result: EvaluationResult<string>;

    if (this.state === "off" || !entry) {
      result = {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "DEFAULT",
        errorType: this.state === "off" ? "" : "FLAG_NOT_FOUND",
        version: "",
      };
    } else if (typeof entry.value !== "string") {
      result = {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "ERROR",
        errorType: "TYPE_MISMATCH",
        version: entry.version ?? "",
      };
    } else {
      result = {
        flagKey,
        value: entry.value,
        variant: entry.variant ?? entry.value,
        reason: entry.reason ?? "CACHED",
        errorType: "",
        version: entry.version ?? "",
      };
    }

    this.recordMetric(result, "string", (performance.now() - start) * 1000);
    return result;
  }

  public evaluateNumber(flagKey: string, defaultValue: number): EvaluationResult<number> {
    const start = performance.now();
    const entry = this.flags[flagKey];
    let result: EvaluationResult<number>;

    if (this.state === "off" || !entry) {
      result = {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "DEFAULT",
        errorType: this.state === "off" ? "" : "FLAG_NOT_FOUND",
        version: "",
      };
    } else if (typeof entry.value !== "number" || Number.isNaN(entry.value)) {
      result = {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "ERROR",
        errorType: "TYPE_MISMATCH",
        version: entry.version ?? "",
      };
    } else {
      result = {
        flagKey,
        value: entry.value,
        variant: entry.variant ?? String(entry.value),
        reason: entry.reason ?? "CACHED",
        errorType: "",
        version: entry.version ?? "",
      };
    }

    this.recordMetric(result, "number", (performance.now() - start) * 1000);
    return result;
  }

  public evaluateObject<T extends Record<string, unknown> | unknown[]>(
    flagKey: string,
    defaultValue: T,
  ): EvaluationResult<T> {
    const start = performance.now();
    const entry = this.flags[flagKey];
    let result: EvaluationResult<T>;

    if (this.state === "off" || !entry) {
      result = {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "DEFAULT",
        errorType: this.state === "off" ? "" : "FLAG_NOT_FOUND",
        version: "",
      };
    } else if (typeof entry.value !== "object" || entry.value === null) {
      result = {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "ERROR",
        errorType: "TYPE_MISMATCH",
        version: entry.version ?? "",
      };
    } else {
      result = {
        flagKey,
        value: entry.value as T,
        variant: entry.variant ?? "object",
        reason: entry.reason ?? "CACHED",
        errorType: "",
        version: entry.version ?? "",
      };
    }

    this.recordMetric(result, "object", (performance.now() - start) * 1000);
    return result;
  }

  public setLocalSnapshot(snapshot: FlagSnapshot): void {
    this.flags = normalizeFlags(snapshot.flags);
    this.hasLoadedSnapshot = true;
    if (snapshot.etag) {
      this.etag = snapshot.etag;
    }
    this.setState(snapshot.enabled ? "on" : "off");
  }

  private applyResponsePayload(raw: unknown, etag: string): void {
    if (typeof raw !== "object" || raw === null) {
      this.setState("degraded");
      return;
    }

    const obj = raw as Record<string, unknown>;

    // Handle OFREP bulk format: { flags: [{ key, value, variant, reason, metadata }] }
    if (Array.isArray(obj["flags"])) {
      const next: Record<string, FlagEntry> = {};
      for (const item of obj["flags"]) {
        if (typeof item === "object" && item !== null && "key" in item && "value" in item) {
          const rec = item as Record<string, unknown>;
          const key = String(rec["key"]);
          const meta = (rec["metadata"] as Record<string, unknown> | undefined) ?? {};
          next[key] = {
            value: rec["value"] as FlagValue,
            variant: typeof rec["variant"] === "string" ? rec["variant"] : undefined,
            reason: (rec["reason"] as EvaluationReason | undefined) ?? "STATIC",
            version: typeof meta["version"] === "string" ? meta["version"] : undefined,
          };
        }
      }
      this.flags = next;
      this.hasLoadedSnapshot = true;
      if (etag) {
        this.etag = etag;
      }
      this.setState("on");
      return;
    }

    // Standard Toggle browser snapshot format: { enabled, flags, pollAfterSeconds }
    const enabled = typeof obj["enabled"] === "boolean" ? obj["enabled"] : true;
    const rawFlags = (obj["flags"] as Record<string, FlagValue | FlagEntry> | undefined) ?? {};
    const pollSec = obj["pollAfterSeconds"];
    if (typeof pollSec === "number" && pollSec > 0) {
      this.pollAfterSeconds = pollSec;
    }
    this.flags = normalizeFlags(rawFlags);
    this.hasLoadedSnapshot = true;
    if (etag) {
      this.etag = etag;
    }

    if (!enabled) {
      // Stop polling, SSE, and visibility refresh when snapshot reports enabled: false (Blueprint §12.4).
      this.detachBackgroundWork();
      this.setState("off");
      return;
    }

    this.setState("on");
  }

  private connectSSE(): void {
    if (!this.sseUrl || this.sseUrl.toLowerCase() === "disabled" || this.destroyed) {
      return;
    }
    const factory =
      this.eventSourceFactory ??
      (typeof EventSource !== "undefined"
        ? (url: string) => new EventSource(url) as unknown as EventSourceLike
        : undefined);
    if (!factory) {
      return;
    }

    const es = factory(this.sseUrl);
    const onMessage = (event: MessageEvent<string>): void => {
      if (this.destroyed) {
        return;
      }
      try {
        const parsed = JSON.parse(event.data) as Record<string, unknown>;
        if ("flags" in parsed) {
          this.applyResponsePayload(parsed, "");
          return;
        }
      } catch {
        // Non-JSON ping or trigger -> perform conditional ETag refresh.
      }
      void this.refresh();
    };
    es.addEventListener("snapshot", onMessage);
    es.addEventListener("flag-update", onMessage);
    es.addEventListener("message", onMessage);
    es.onerror = () => {
      // Polling remains active as fallback when SSE drops.
    };
    this.eventSource = es;
  }

  private scheduleNextPoll(): void {
    if (this.destroyed || this.state === "off") {
      return;
    }
    if (this.pollTimer !== null) {
      clearTimeout(this.pollTimer);
    }
    const configuredMs = Math.min(this.baseIntervalMs, this.pollAfterSeconds * 1000);
    const jitter = Math.floor((Math.random() * 2 - 1) * this.jitterMs);
    const delay = Math.max(50, configuredMs + jitter);
    this.pollTimer = setTimeout(() => {
      void this.refresh().finally(() => {
        if (!this.destroyed && this.state !== "off") {
          this.scheduleNextPoll();
        }
      });
    }, delay);
  }

  private setState(next: ToggleProviderState): void {
    this.state = next;
    this.revision += 1;
    this.metrics.recordState(next);
    for (const listener of this.listeners) {
      listener();
    }
  }

  private isEndpointDisabled(): boolean {
    return this.endpoint === "" || this.endpoint.toLowerCase() === "disabled";
  }

  private isConfigDisabled(): boolean {
    const appConfigEnabled =
      typeof window !== "undefined" ? window.__APP_CONFIG__?.flagsEnabled : undefined;
    return appConfigEnabled === false || this.runtimeConfig?.flagsEnabled === false;
  }

  private recordMetric<T extends FlagValue>(
    res: EvaluationResult<T>,
    valueKind: WatcherValueKind,
    durationUs: number,
  ): void {
    this.metrics.recordEvaluation({
      flagKey: res.flagKey,
      variant: res.variant,
      reason: res.reason,
      errorType: res.errorType,
      flagVersion: res.version,
      durationUs,
    });
    if (this.state !== "off") {
      // Do not emit false FLAG_NOT_FOUND watcher misses before a snapshot has ever loaded
      // (for example during a startup outage when `this.flags` is still empty and state is degraded).
      if (!this.hasLoadedSnapshot && res.errorType === "FLAG_NOT_FOUND") {
        return;
      }
      const outcome = classifyWatcherOutcome(res.reason, res.errorType);
      this.metrics.recordQuery(valueKind, outcome, res.errorType);
      this.watcher.record(res.flagKey, valueKind, outcome, res.errorType);
    }
  }
}

let defaultWebClient: ToggleWebClient | null = null;

export async function initFlags(options: ToggleWebClientOptions = {}): Promise<ToggleWebClient> {
  if (defaultWebClient) {
    defaultWebClient.stop();
  }
  const client = new ToggleWebClient(options);
  defaultWebClient = client;
  await client.start();
  return client;
}

export async function refreshFlags(): Promise<void> {
  if (defaultWebClient) {
    await defaultWebClient.refresh();
  }
}

export function getDefaultWebClient(): ToggleWebClient | null {
  return defaultWebClient;
}
