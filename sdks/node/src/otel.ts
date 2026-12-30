import { metrics, type Counter, type Histogram, type MeterProvider } from "@opentelemetry/api";
import { assertNever, type EvaluationReason, type ToggleProviderState } from "./scopes.js";
import { INSTRUMENTATION_SCOPE_NAME, VERSION } from "./version.js";

export const METRIC_EVALUATIONS = "toggle.sdk.evaluations";
export const METRIC_EVALUATION_DURATION = "toggle.sdk.evaluation.duration";
export const METRIC_PROVIDER_STATE = "toggle.sdk.provider.state";
export const METRIC_FLAG_QUERIES = "toggle.sdk.flag.queries";
export const METRIC_FLAG_MISSES = "toggle.sdk.flag.misses";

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
  private readonly recorded: RecordedNodeMetric[] = [];
  private stateCode = 0;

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
    const gauge = meter.createObservableGauge(METRIC_PROVIDER_STATE, {
      description: "Current Toggle Node SDK provider state",
    });
    gauge.addCallback((obs) => {
      obs.observe(this.stateCode, {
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
