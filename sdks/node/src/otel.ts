// SPDX-License-Identifier: MIT
import { metrics, type Counter, type Histogram, type MeterProvider } from "@opentelemetry/api";
import { assertNever, type EvaluationReason, type ToggleProviderState } from "./scopes.js";
import { INSTRUMENTATION_SCOPE_NAME, VERSION } from "./version.js";

export const METRIC_EVALUATIONS = "toggle.sdk.evaluations";
export const METRIC_EVALUATION_DURATION = "toggle.sdk.evaluation.duration";
export const METRIC_PROVIDER_STATE = "toggle.sdk.provider.state";
export const METRIC_FLAG_QUERIES = "toggle.sdk.flag.queries";
export const METRIC_FLAG_MISSES = "toggle.sdk.flag.misses";
export const METRIC_SEGMENTS_SPOOF_STRIPPED = "toggle.segments.spoof.stripped";
export const METRIC_SEGMENTS_LOOKUP_COUNT = "toggle.segments.lookup.count";
export const METRIC_SEGMENTS_LOOKUP_DURATION = "toggle.segments.lookup.duration";
export const METRIC_SEGMENTS_REPLICA_LAG = "toggle.segments.replica.lag_seconds";
export const METRIC_SEGMENTS_STATUS = "toggle.segments.status";

/** Default periodic OTel metric flush interval in milliseconds (5s, <= 10s for live telemetry). */
export const DEFAULT_OTEL_FLUSH_INTERVAL_MS = 5000;

function parseFlushIntervalMs(raw: string | undefined): number | undefined {
  if (!raw) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return undefined;
  }
  if (/^\d+$/.test(trimmed)) {
    const ms = Number.parseInt(trimmed, 10);
    return Number.isFinite(ms) && ms > 0 ? ms : undefined;
  }
  const dur = /^(\d+(?:\.\d+)?)(ms|s|m)$/.exec(trimmed);
  if (dur && dur[1] !== undefined && dur[2] !== undefined) {
    const num = Number.parseFloat(dur[1]);
    if (!Number.isFinite(num) || num <= 0) {
      return undefined;
    }
    const unit = dur[2];
    const mult = unit === "ms" ? 1 : unit === "s" ? 1000 : 60000;
    const ms = Math.round(num * mult);
    return ms > 0 ? ms : undefined;
  }
  return undefined;
}

/**
 * Resolves the configured OTel metric flush interval in milliseconds from
 * `TOGGLE_OTEL_FLUSH_INTERVAL_MS`, `TOGGLE_OTEL_FLUSH_INTERVAL`, or
 * `OTEL_METRIC_EXPORT_INTERVAL` (supporting integer ms or durations like `5s`),
 * defaulting to 5000ms.
 */
export function resolveOtelFlushIntervalMs(
  overrideMs?: number,
  env: Record<string, string | undefined> = typeof process !== "undefined" ? process.env : {},
): number {
  if (typeof overrideMs === "number" && Number.isFinite(overrideMs) && overrideMs > 0) {
    return Math.round(overrideMs);
  }
  for (const key of [
    "TOGGLE_OTEL_FLUSH_INTERVAL_MS",
    "TOGGLE_OTEL_FLUSH_INTERVAL",
    "OTEL_METRIC_EXPORT_INTERVAL",
  ]) {
    const parsed = parseFlushIntervalMs(env[key]);
    if (parsed !== undefined) {
      return parsed;
    }
  }
  return DEFAULT_OTEL_FLUSH_INTERVAL_MS;
}

export type SegmentHealthStatus = "ok" | "stale" | "unavailable" | "not_configured";

export interface RecordedNodeMetric {
  readonly flagKey: string;
  readonly flagSet: string;
  readonly variant: string;
  readonly reason: EvaluationReason;
  readonly errorType: string;
  readonly flagVersion: string;
  readonly durationUs: number;
  readonly sdkVersion: string;
}

export class ToggleNodeMetrics {
  private readonly flagSet: string;
  private readonly evaluations: Counter;
  private readonly duration: Histogram;
  private readonly flagQueries: Counter;
  private readonly flagMisses: Counter;
  private readonly spoofStripped: Counter;
  private readonly segmentLookupCount: Counter;
  private readonly segmentLookupDuration: Histogram;
  private readonly recorded: RecordedNodeMetric[] = [];
  private stateCode = 0;
  private segmentStatusCode = 3; // 3 = not_configured
  private segmentLagSeconds = 0;
  private spoofStrippedTotal = 0;

  constructor(flagSet: string, meterProvider?: MeterProvider) {
    this.flagSet = flagSet;
    const provider = meterProvider ?? metrics.getMeterProvider();
    const meter = provider.getMeter(INSTRUMENTATION_SCOPE_NAME, VERSION);

    this.evaluations = meter.createCounter(METRIC_EVALUATIONS, {
      description: "Total Node BFF feature flag evaluations",
      unit: "{evaluation}",
    });
    this.duration = meter.createHistogram(METRIC_EVALUATION_DURATION, {
      description: "Node BFF feature flag evaluation latency in microseconds",
      unit: "us",
    });
    this.flagQueries = meter.createCounter(METRIC_FLAG_QUERIES, {
      description: "Total typed feature flag queries evaluated by the Toggle Node SDK",
      unit: "{query}",
    });
    this.flagMisses = meter.createCounter(METRIC_FLAG_MISSES, {
      description: "Total unprovisioned or type-mismatched flag query misses in the Toggle Node SDK",
      unit: "{miss}",
    });
    this.spoofStripped = meter.createCounter(METRIC_SEGMENTS_SPOOF_STRIPPED, {
      description: "Total reserved toggle.* or currentDateTime keys stripped from caller contexts",
      unit: "{key}",
    });
    this.segmentLookupCount = meter.createCounter(METRIC_SEGMENTS_LOOKUP_COUNT, {
      description: "Total Big Segment membership lookups by outcome and mode",
      unit: "{lookup}",
    });
    this.segmentLookupDuration = meter.createHistogram(METRIC_SEGMENTS_LOOKUP_DURATION, {
      description: "Big Segment membership lookup duration in milliseconds",
      unit: "ms",
    });

    const stateGauge = meter.createObservableGauge(METRIC_PROVIDER_STATE, {
      description: "Current Toggle Node SDK provider state",
    });
    stateGauge.addCallback((obs) => {
      obs.observe(this.stateCode, {
        "feature_flag.set.id": this.flagSet,
        "toggle.sdk.version": VERSION,
      });
    });

    const lagGauge = meter.createObservableGauge(METRIC_SEGMENTS_REPLICA_LAG, {
      description: "Age in seconds since the local Big Segment replica last synced",
      unit: "s",
    });
    lagGauge.addCallback((obs) => {
      obs.observe(this.segmentLagSeconds, {
        "feature_flag.set.id": this.flagSet,
        "toggle.sdk.version": VERSION,
      });
    });

    const segStatusGauge = meter.createObservableGauge(METRIC_SEGMENTS_STATUS, {
      description: "Current Big Segment replica status (0=ok, 1=stale, 2=unavailable, 3=not_configured)",
    });
    segStatusGauge.addCallback((obs) => {
      obs.observe(this.segmentStatusCode, {
        "feature_flag.set.id": this.flagSet,
        "toggle.sdk.version": VERSION,
      });
    });
  }

  public recordState(state: ToggleProviderState): void {
    switch (state) {
      case "off":
        this.stateCode = 0;
        break;
      case "on":
        this.stateCode = 1;
        break;
      case "degraded":
        this.stateCode = 2;
        break;
      case "misconfigured":
        this.stateCode = 3;
        break;
      default:
        assertNever(state);
    }
  }

  public recordSpoofStripped(count = 1, entry = "sdk"): void {
    if (count <= 0) {
      return;
    }
    this.spoofStrippedTotal += count;
    this.spoofStripped.add(count, {
      entry: entry || "sdk",
      "feature_flag.set.id": this.flagSet,
      "toggle.sdk.version": VERSION,
    });
  }

  public recordSegmentLookup(outcome: string, mode: string, durationMs: number): void {
    const attrs: Record<string, string> = {
      outcome: outcome || "unknown",
      mode: mode || "replica",
      "feature_flag.set.id": this.flagSet,
      "toggle.sdk.version": VERSION,
    };
    this.segmentLookupCount.add(1, attrs);
    this.segmentLookupDuration.record(durationMs, {
      mode: mode || "replica",
      "feature_flag.set.id": this.flagSet,
      "toggle.sdk.version": VERSION,
    });
  }

  public recordSegmentHealth(status: SegmentHealthStatus, lagSeconds: number): void {
    this.segmentLagSeconds = Math.max(0, lagSeconds);
    switch (status) {
      case "ok":
        this.segmentStatusCode = 0;
        break;
      case "stale":
        this.segmentStatusCode = 1;
        break;
      case "unavailable":
        this.segmentStatusCode = 2;
        break;
      case "not_configured":
        this.segmentStatusCode = 3;
        break;
      default:
        assertNever(status);
    }
  }

  public recordEvaluation(ev: Omit<RecordedNodeMetric, "flagSet" | "sdkVersion">): void {
    const attrs: Record<string, string> = {
      "feature_flag.key": ev.flagKey,
      "feature_flag.set.id": this.flagSet,
      "feature_flag.result.variant": ev.variant,
      "feature_flag.result.reason": ev.reason,
      "toggle.sdk.version": VERSION,
    };
    if (ev.errorType) {
      attrs["error.type"] = ev.errorType;
    }
    if (ev.flagVersion) {
      attrs["feature_flag.version"] = ev.flagVersion;
    }

    this.evaluations.add(1, attrs);
    this.duration.record(ev.durationUs, attrs);

    this.recorded.push({
      ...ev,
      flagSet: this.flagSet,
      sdkVersion: VERSION,
    });
    if (this.recorded.length > 500) {
      this.recorded.shift();
    }
  }

  public recordQuery(valueKind: string, outcome: string, errorType = ""): void {
    const qAttrs: Record<string, string> = {
      "feature_flag.set.id": this.flagSet,
      value_kind: valueKind || "unknown",
      outcome: outcome || "hit",
      "toggle.sdk.version": VERSION,
    };
    this.flagQueries.add(1, qAttrs);
    if (outcome === "miss" || outcome === "type_mismatch") {
      const mAttrs: Record<string, string> = { ...qAttrs };
      if (errorType) {
        mAttrs["error.type"] = errorType;
      }
      this.flagMisses.add(1, mAttrs);
    }
  }

  public getRecorded(): readonly RecordedNodeMetric[] {
    return [...this.recorded];
  }

  public getStateCode(): number {
    return this.stateCode;
  }

  public getSpoofStrippedCount(): number {
    return this.spoofStrippedTotal;
  }

  public getSegmentStatusCode(): number {
    return this.segmentStatusCode;
  }

  public getSegmentLagSeconds(): number {
    return this.segmentLagSeconds;
  }
}

export type CloudLogSeverity = "DEBUG" | "INFO" | "WARNING" | "ERROR" | "CRITICAL";

export interface CloudLogInput {
  readonly severity: CloudLogSeverity;
  readonly message: string;
  readonly trace?: string;
  readonly requestId?: string;
  readonly playwrightRunId?: string;
  readonly playwrightTestId?: string;
  readonly fields?: Record<string, unknown>;
}

/**
 * Formats a structured Google Cloud Logging JSON line per Blueprint §13.5.
 */
export function formatCloudLogEntry(input: CloudLogInput): string {
  const labels: Record<string, string> = {
    version: VERSION,
  };
  if (input.requestId) {
    labels["request_id"] = input.requestId;
  }
  if (input.playwrightRunId) {
    labels["playwright_run_id"] = input.playwrightRunId;
  }
  if (input.playwrightTestId) {
    labels["playwright_test_id"] = input.playwrightTestId;
  }

  const entry: Record<string, unknown> = {
    severity: input.severity,
    message: input.message,
    time: new Date().toISOString(),
    "logging.googleapis.com/labels": labels,
    ...(input.fields ?? {}),
  };
  if (input.trace) {
    entry["logging.googleapis.com/trace"] = input.trace;
  }
  return JSON.stringify(entry);
}
