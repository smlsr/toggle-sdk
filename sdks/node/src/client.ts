// SPDX-License-Identifier: MIT
import type { MeterProvider } from "@opentelemetry/api";
import {
  LocalRuleEvaluator,
  type EvaluationDetails,
  type GOFFFlagDocument,
} from "./evaluator.js";
import { ToggleNodeMetrics } from "./otel.js";
import { sanitizeEvaluationContext } from "./sanitize.js";
import {
  assertNever,
  getActiveScope,
  type EvaluationContext,
  type EvaluationMode,
  type EvaluationReason,
  type FlagValue,
  type Scope,
  type ToggleProviderState,
} from "./scopes.js";
import {
  SegmentReplica,
  type BigSegmentsStatus,
} from "./segments.js";
import { VERSION, userAgent } from "./version.js";
import {
  DEFAULT_WATCHER_FLUSH_INTERVAL_MS,
  WatcherTelemetry,
  classifyWatcherOutcome,
  deriveWatcherEndpoint,
} from "./watcher.js";

export interface ToggleNodeClientOptions {
  readonly service: string;
  readonly sourceName?: string;
  readonly endpoint?: string;
  readonly apiKey?: string;
  readonly flagSet?: string;
  readonly mode?: EvaluationMode;
  readonly staticFlags?: GOFFFlagDocument;
  readonly pollIntervalMs?: number;
  readonly bootstrapTimeoutMs?: number;
  readonly retryInitialMs?: number;
  readonly retryMaxMs?: number;
  readonly featureFlagsEnabled?: boolean;
  readonly meterProvider?: MeterProvider;
  readonly fetchImpl?: typeof fetch;
  readonly onWarn?: (message: string) => void;
  readonly watcherEndpoint?: string;
  readonly watcherFlushIntervalMs?: number;
  readonly watcherEnabled?: boolean;
  readonly offline?: boolean;
  readonly segmentsEndpoint?: string;
  readonly segmentsCacheDir?: string;
  readonly segmentsPollIntervalMs?: number;
  readonly segmentsSseEnabled?: boolean;
  readonly segmentReplica?: SegmentReplica;
}

function isDisabled(v: string | undefined): boolean {
  const trimmed = (v ?? "").trim();
  return trimmed === "" || trimmed.toLowerCase() === "disabled";
}

function isKillSwitchOff(v: string | undefined): boolean {
  const trimmed = (v ?? "").trim().toLowerCase();
  return trimmed === "false" || trimmed === "0" || trimmed === "off" || trimmed === "no";
}

function resolveEnvFirst(...keys: string[]): string {
  for (const key of keys) {
    const trimmed = (process.env[key] ?? "").trim();
    if (trimmed) {
      return trimmed;
    }
  }
  return "";
}

function parsePositiveMs(raw: string | undefined, fallback: number): number {
  const parsed = Number.parseInt((raw ?? "").trim(), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export class ToggleNodeClient {
  public readonly service: string;
  public readonly sourceName: string;
  public readonly flagSet: string;
  public readonly metrics: ToggleNodeMetrics;
  public readonly watcher: WatcherTelemetry;

  private readonly mode: EvaluationMode;
  private readonly endpoint: string;
  private readonly apiKey: string;
  private readonly fetchImpl: typeof fetch;
  private readonly bootstrapTimeoutMs: number;
  private readonly retryInitialMs: number;
  private readonly retryMaxMs: number;
  private readonly killSwitchOff: boolean;
  private readonly offline: boolean;
  private readonly onWarn: (msg: string) => void;

  private stateValue: ToggleProviderState = "off";
  private localEvaluator: LocalRuleEvaluator | null = null;
  private segmentReplica: SegmentReplica | null = null;
  private retryTimer: ReturnType<typeof setTimeout> | null = null;
  private destroyed = false;

  constructor(options: ToggleNodeClientOptions) {
    this.service = options.service;
    this.sourceName =
      (options.sourceName ?? "").trim() ||
      resolveEnvFirst("TOGGLE_SOURCE_NAME") ||
      options.service.trim() ||
      resolveEnvFirst("TOGGLE_SERVICE_NAME", "OTEL_SERVICE_NAME");
    this.flagSet = options.flagSet ?? (process.env["TOGGLE_FLAG_SET"]?.trim() || options.service);
    this.mode = options.mode ?? "local";
    this.endpoint = (
      options.endpoint !== undefined
        ? options.endpoint
        : resolveEnvFirst("GOFF_PROXY_URL", "TOGGLE_RELAY_URL")
    )
      .trim()
      .replace(/\/+$/, "");
    this.apiKey = (
      options.apiKey !== undefined
        ? options.apiKey
        : resolveEnvFirst("GOFF_API_KEY", "TOGGLE_SERVER_SDK_KEY")
    ).trim();
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.bootstrapTimeoutMs =
      options.bootstrapTimeoutMs ?? parsePositiveMs(process.env["TOGGLE_BOOTSTRAP_TIMEOUT_MS"], 1_000);
    this.retryInitialMs = options.retryInitialMs ?? 5_000;
    this.retryMaxMs = options.retryMaxMs ?? 300_000;
    this.offline = Boolean(options.offline);
    this.onWarn = options.onWarn ?? (() => {});
    this.metrics = new ToggleNodeMetrics(this.flagSet, options.meterProvider);

    const killOff =
      options.featureFlagsEnabled !== undefined
        ? !options.featureFlagsEnabled
        : isKillSwitchOff(process.env["FEATURE_FLAGS_ENABLED"]) ||
          isKillSwitchOff(process.env["TOGGLE_ENABLED"]);
    this.killSwitchOff = killOff;

    const watcherFlushIntervalMs =
      options.watcherFlushIntervalMs ??
      parsePositiveMs(process.env["TOGGLE_WATCHER_FLUSH_INTERVAL_MS"], DEFAULT_WATCHER_FLUSH_INTERVAL_MS);
    let watcherEp = (
      options.watcherEndpoint !== undefined
        ? options.watcherEndpoint
        : resolveEnvFirst("TOGGLE_WATCHER_ENDPOINT", "TOGGLE_INGEST_URL")
    ).trim();
    // In OFREP mode, Toggle's server-side OFREP handler captures queries and misses directly
    // from X-Toggle-SDK/X-Toggle-Service/X-Toggle-Value-Kind headers; skip /ingest/v1/watcher
    // flushes to avoid double-counting.
    const watcherDisabled = options.watcherEnabled === false || this.mode === "ofrep";
    if (watcherDisabled) {
      watcherEp = "";
    } else if (!watcherEp && !this.offline && !killOff && !isDisabled(this.endpoint) && !isDisabled(this.apiKey)) {
      if (this.mode === "local") {
        watcherEp = deriveWatcherEndpoint(this.endpoint);
      }
    }

    this.watcher = new WatcherTelemetry({
      endpoint: watcherEp,
      apiKey: this.apiKey,
      sourceName: this.sourceName,
      serviceName: this.sourceName,
      fetchImpl: this.fetchImpl,
      flushIntervalMs: watcherFlushIntervalMs,
      offline: this.offline || killOff || watcherDisabled || isDisabled(this.endpoint) || isDisabled(this.apiKey),
    });

    if (options.segmentReplica) {
      this.segmentReplica = options.segmentReplica;
    } else if (!killOff && !this.offline) {
      const segEndpoint = (
        options.segmentsEndpoint !== undefined
          ? options.segmentsEndpoint
          : resolveEnvFirst("TOGGLE_SEGMENTS_URL")
      )
        .trim()
        .replace(/\/+$/, "");
      if (segEndpoint && segEndpoint.toLowerCase() !== "disabled") {
        this.segmentReplica = new SegmentReplica({
          endpoint: segEndpoint,
          apiKey: this.apiKey,
          service: this.sourceName,
          cacheDir: options.segmentsCacheDir ?? resolveEnvFirst("TOGGLE_SEGMENTS_CACHE_DIR"),
          pollIntervalMs: options.segmentsPollIntervalMs,
          enableSse: options.segmentsSseEnabled,
          fetchImpl: this.fetchImpl,
          metrics: this.metrics,
          onWarn: this.onWarn,
        });
      }
    }

    if (killOff) {
      this.setState("off");
      return;
    }

    if (options.staticFlags && (this.offline || isDisabled(this.endpoint))) {
      this.localEvaluator = new LocalRuleEvaluator({
        initialFlags: options.staticFlags,
        metrics: this.metrics,
        watcher: this.watcher,
        segmentReplica: this.segmentReplica,
      });
      this.setState("on");
      return;
    }

    if (this.offline || isDisabled(this.endpoint)) {
      this.setState("off");
      return;
    }

    if (isDisabled(this.apiKey)) {
      this.onWarn("toggle endpoint is set without an API key; remaining dormant with code defaults");
      this.setState("off");
      return;
    }

    if (this.mode === "local") {
      this.localEvaluator = new LocalRuleEvaluator({
        initialFlags: options.staticFlags,
        endpoint: this.endpoint,
        apiKey: this.apiKey,
        sourceName: this.sourceName,
        pollIntervalMs:
          options.pollIntervalMs ?? parsePositiveMs(process.env["TOGGLE_POLL_INTERVAL_MS"], 10_000),
        fetchImpl: this.fetchImpl,
        metrics: this.metrics,
        watcher: this.watcher,
        segmentReplica: this.segmentReplica,
      });
    }
  }

  public async connect(): Promise<void> {
    if (this.destroyed || this.killSwitchOff || this.offline || this.stateValue === "on") {
      return;
    }
    if (isDisabled(this.endpoint) || isDisabled(this.apiKey)) {
      return;
    }

    if (this.segmentReplica && this.mode === "local") {
      await this.segmentReplica.start(this.bootstrapTimeoutMs);
      if (this.destroyed) {
        return;
      }
    }

    switch (this.mode) {
      case "local": {
        if (!this.localEvaluator) {
          return;
        }
        try {
          await this.localEvaluator.refresh(this.bootstrapTimeoutMs);
          if (this.destroyed) {
            return;
          }
          this.localEvaluator.startPolling();
          this.watcher.start();
          this.setState("on");
        } catch {
          if (this.destroyed) {
            return;
          }
          this.setState("degraded");
          this.scheduleRetry(this.retryInitialMs);
        }
        break;
      }
      case "ofrep": {
        try {
          await this.pingOFREP(this.bootstrapTimeoutMs);
          if (this.destroyed) {
            return;
          }
          this.watcher.start();
          this.setState("on");
        } catch {
          if (this.destroyed) {
            return;
          }
          this.setState("degraded");
          this.scheduleRetry(this.retryInitialMs);
        }
        break;
      }
      default:
        assertNever(this.mode);
    }
  }

  public state(): ToggleProviderState {
    return this.stateValue;
  }

  public enabled(): boolean {
    return this.stateValue === "on";
  }

  public getSegmentReplica(): SegmentReplica | null {
    return this.segmentReplica;
  }

  public getBigSegmentsStatus(): BigSegmentsStatus {
    if (!this.segmentReplica) {
      return "NOT_CONFIGURED";
    }
    return this.segmentReplica.getStatus().bigSegmentsStatus;
  }

  public markMisconfigured(): void {
    this.setState("misconfigured");
  }

  public setLocalFlags(doc: GOFFFlagDocument): void {
    if (!this.localEvaluator) {
      this.localEvaluator = new LocalRuleEvaluator({
        initialFlags: doc,
        metrics: this.metrics,
        watcher: this.watcher,
        segmentReplica: this.segmentReplica,
      });
    } else {
      this.localEvaluator.setFlags(doc);
    }
    this.setState("on");
  }

  public async flushWatcher(): Promise<void> {
    if (this.stateValue !== "on") {
      return;
    }
    await this.watcher.flush();
  }

  public getLocalEvaluator(): LocalRuleEvaluator | null {
    return this.localEvaluator;
  }

  public async getBooleanDetails(
    flagKey: string,
    defaultValue: boolean,
    scope?: Scope | EvaluationContext,
  ): Promise<EvaluationDetails<boolean>> {
    return this.evaluate(flagKey, defaultValue, scope, "boolean");
  }

  public async getBooleanValue(
    flagKey: string,
    defaultValue: boolean,
    scope?: Scope | EvaluationContext,
  ): Promise<boolean> {
    return (await this.getBooleanDetails(flagKey, defaultValue, scope)).value;
  }

  public async getStringDetails(
    flagKey: string,
    defaultValue: string,
    scope?: Scope | EvaluationContext,
  ): Promise<EvaluationDetails<string>> {
    return this.evaluate(flagKey, defaultValue, scope, "string");
  }

  public async getStringValue(
    flagKey: string,
    defaultValue: string,
    scope?: Scope | EvaluationContext,
  ): Promise<string> {
    return (await this.getStringDetails(flagKey, defaultValue, scope)).value;
  }

  public async getNumberDetails(
    flagKey: string,
    defaultValue: number,
    scope?: Scope | EvaluationContext,
  ): Promise<EvaluationDetails<number>> {
    return this.evaluate(flagKey, defaultValue, scope, "number");
  }

  public async getNumberValue(
    flagKey: string,
    defaultValue: number,
    scope?: Scope | EvaluationContext,
  ): Promise<number> {
    return (await this.getNumberDetails(flagKey, defaultValue, scope)).value;
  }

  public async getObjectDetails<T extends Record<string, unknown> | unknown[]>(
    flagKey: string,
    defaultValue: T,
    scope?: Scope | EvaluationContext,
  ): Promise<EvaluationDetails<T>> {
    return this.evaluate(flagKey, defaultValue, scope, "object");
  }

  public async getObjectValue<T extends Record<string, unknown> | unknown[]>(
    flagKey: string,
    defaultValue: T,
    scope?: Scope | EvaluationContext,
  ): Promise<T> {
    return (await this.getObjectDetails(flagKey, defaultValue, scope)).value;
  }

  public shutdown(): void {
    this.destroyed = true;
    this.watcher.stop();
    if (this.stateValue === "on" && this.watcher.canFlush() && this.watcher.hasPending()) {
      void this.watcher.flush().catch(() => {
        // Ignore shutdown flush errors.
      });
    }
    if (this.retryTimer !== null) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    this.segmentReplica?.stop();
    this.localEvaluator?.shutdown();
  }

  private async evaluate<T extends FlagValue>(
    flagKey: string,
    defaultValue: T,
    scope: Scope | EvaluationContext | undefined,
    expectedKind: "boolean" | "string" | "number" | "object",
  ): Promise<EvaluationDetails<T>> {
    if (this.stateValue !== "on") {
      return {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "DEFAULT",
        errorCode: "",
        errorMessage: "",
        version: "",
      };
    }

    const evalCtx = this.resolveContext(scope);
    switch (this.mode) {
      case "local":
        if (!this.localEvaluator) {
          return {
            flagKey,
            value: defaultValue,
            variant: "",
            reason: "DEFAULT",
            errorCode: "PROVIDER_NOT_READY",
            errorMessage: "local evaluator not initialized",
            version: "",
          };
        }
        return this.localEvaluator.evaluateAsync(flagKey, defaultValue, evalCtx, expectedKind);
      case "ofrep":
        return this.evaluateOFREP(flagKey, defaultValue, evalCtx, expectedKind);
      default:
        assertNever(this.mode);
    }
  }

  private resolveContext(scope?: Scope | EvaluationContext): EvaluationContext {
    if (!scope) {
      const active = getActiveScope();
      return active ? active.toEvalContext() : { targetingKey: "" };
    }
    if ("toEvalContext" in scope && typeof scope.toEvalContext === "function") {
      return scope.toEvalContext();
    }
    return scope as EvaluationContext;
  }

  private async pingOFREP(timeoutMs?: number): Promise<void> {
    const controller = timeoutMs && timeoutMs > 0 ? new AbortController() : null;
    const timer =
      controller !== null
        ? setTimeout(() => controller.abort(new Error("OFREP ping timeout")), timeoutMs)
        : null;
    timer?.unref?.();
    try {
      const resp = await this.fetchImpl(`${this.endpoint}/health`, {
        method: "GET",
        headers: this.ofrepHeaders(),
        signal: controller?.signal,
      });
      if (resp.status >= 500) {
        throw new Error(`OFREP health check failed with status ${resp.status}`);
      }
    } finally {
      if (timer !== null) {
        clearTimeout(timer);
      }
    }
  }

  private async evaluateOFREP<T extends FlagValue>(
    flagKey: string,
    defaultValue: T,
    ctx: EvaluationContext,
    expectedKind: "boolean" | "string" | "number" | "object",
  ): Promise<EvaluationDetails<T>> {
    const startNs = process.hrtime.bigint();
    const { clean, stripped } = sanitizeEvaluationContext(ctx);
    if (stripped > 0) {
      this.metrics.recordSpoofStripped(stripped, "sdk");
    }

    let details: EvaluationDetails<T>;

    if (!clean.targetingKey || !clean.targetingKey.trim()) {
      details = {
        flagKey,
        value: defaultValue,
        variant: "",
        reason: "DEFAULT",
        errorCode: "TARGETING_KEY_MISSING",
        errorMessage: "targetingKey is required",
        version: "",
      };
    } else {
      try {
        const resp = await this.fetchImpl(
          `${this.endpoint}/ofrep/v1/evaluate/flags/${encodeURIComponent(flagKey)}`,
          {
            method: "POST",
            headers: this.ofrepHeaders(expectedKind),
            body: JSON.stringify({ context: clean }),
          },
        );
        const parsed = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
        if (!resp.ok || parsed["errorCode"]) {
          const code = String(
            parsed["errorCode"] ?? (resp.status === 404 ? "FLAG_NOT_FOUND" : "GENERAL"),
          );
          details = {
            flagKey,
            value: defaultValue,
            variant: "",
            reason: code === "FLAG_NOT_FOUND" ? "DEFAULT" : "ERROR",
            errorCode: code,
            errorMessage: String(parsed["errorDetails"] ?? `HTTP ${resp.status}`),
            version: "",
          };
        } else {
          const val = parsed["value"] as T;
          const ok =
            (expectedKind === "boolean" && typeof val === "boolean") ||
            (expectedKind === "string" && typeof val === "string") ||
            (expectedKind === "number" && typeof val === "number") ||
            (expectedKind === "object" && typeof val === "object" && val !== null);
          const meta = (parsed["metadata"] as Record<string, unknown> | undefined) ?? {};
          const rawBigSeg = meta["toggle.bigSegmentsStatus"];
          const bigSegmentsStatus: BigSegmentsStatus | undefined =
            rawBigSeg === "HEALTHY" ||
            rawBigSeg === "BIG_SEGMENT_STALE" ||
            rawBigSeg === "STORE_ERROR" ||
            rawBigSeg === "NOT_CONFIGURED"
              ? rawBigSeg
              : undefined;
          if (!ok) {
            details = {
              flagKey,
              value: defaultValue,
              variant: "",
              reason: "ERROR",
              errorCode: "TYPE_MISMATCH",
              errorMessage: `OFREP returned unexpected type for "${flagKey}"`,
              version: typeof meta["version"] === "string" ? meta["version"] : "",
              bigSegmentsStatus,
              metadata: Object.keys(meta).length > 0 ? meta : undefined,
            };
          } else {
            details = {
              flagKey,
              value: val,
              variant: typeof parsed["variant"] === "string" ? parsed["variant"] : "",
              reason: (parsed["reason"] as EvaluationReason | undefined) ?? "STATIC",
              errorCode: "",
              errorMessage: "",
              version: typeof meta["version"] === "string" ? meta["version"] : "",
              bigSegmentsStatus,
              metadata: Object.keys(meta).length > 0 ? meta : undefined,
            };
          }
        }
      } catch (err) {
        details = {
          flagKey,
          value: defaultValue,
          variant: "",
          reason: "ERROR",
          errorCode: "GENERAL",
          errorMessage: err instanceof Error ? err.message : String(err),
          version: "",
        };
      }
    }

    const durationUs = Number(process.hrtime.bigint() - startNs) / 1000;
    const outcome = classifyWatcherOutcome(details.reason, details.errorCode);
    this.metrics.recordEvaluation({
      flagKey,
      variant: details.variant,
      reason: details.reason,
      errorType: details.errorCode,
      flagVersion: details.version,
      durationUs,
    });
    this.metrics.recordQuery(expectedKind, outcome, details.errorCode);
    return details;
  }

  private ofrepHeaders(valueKind?: string): Record<string, string> {
    const h: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
      "User-Agent": userAgent(),
      "X-Toggle-SDK": `toggle-node/${VERSION}`,
    };
    if (this.sourceName) {
      h["X-Toggle-Source-Name"] = this.sourceName;
      h["X-Toggle-Service"] = this.sourceName;
    }
    if (valueKind) {
      h["X-Toggle-Value-Kind"] = valueKind;
    }
    if (this.apiKey) {
      h["X-API-Key"] = this.apiKey;
      h["Authorization"] = `Bearer ${this.apiKey}`;
    }
    return h;
  }

  private setState(next: ToggleProviderState): void {
    this.stateValue = next;
    this.metrics.recordState(next);
  }

  private scheduleRetry(delayMs: number): void {
    if (this.destroyed) {
      return;
    }
    this.retryTimer = setTimeout(() => {
      void (async () => {
        if (this.destroyed) {
          return;
        }
        try {
          if (this.mode === "local" && this.localEvaluator) {
            await this.localEvaluator.refresh(this.bootstrapTimeoutMs);
            if (this.destroyed) {
              return;
            }
            this.localEvaluator.startPolling();
          } else {
            await this.pingOFREP(this.bootstrapTimeoutMs);
            if (this.destroyed) {
              return;
            }
          }
          this.watcher.start();
          this.setState("on");
        } catch {
          if (this.destroyed) {
            return;
          }
          this.scheduleRetry(Math.min(this.retryMaxMs, delayMs * 2));
        }
      })();
    }, delayMs);
    this.retryTimer.unref?.();
  }
}

let defaultNodeClient: ToggleNodeClient | null = null;

export async function initFlags(
  service: string,
  options: Omit<ToggleNodeClientOptions, "service"> = {},
): Promise<ToggleNodeClient> {
  if (defaultNodeClient) {
    defaultNodeClient.shutdown();
  }
  const client = new ToggleNodeClient({ service, ...options });
  await client.connect();
  defaultNodeClient = client;
  return client;
}

export function state(): ToggleProviderState {
  return defaultNodeClient ? defaultNodeClient.state() : "off";
}

export function getDefaultNodeClient(): ToggleNodeClient | null {
  return defaultNodeClient;
}
