import { metrics, type Counter, type Histogram, type MeterProvider } from "@opentelemetry/api";
import { assertNever, type EvaluationReason, type ToggleProviderState } from "./types.js";
import { INSTRUMENTATION_SCOPE_NAME, VERSION } from "./version.js";

export const METRIC_EVALUATIONS = "toggle.sdk.evaluations";
export const METRIC_EVALUATION_DURATION = "toggle.sdk.evaluation.duration";
export const METRIC_PROVIDER_STATE = "toggle.sdk.provider.state";
export const METRIC_FLAG_QUERIES = "toggle.sdk.flag.queries";
export const METRIC_FLAG_MISSES = "toggle.sdk.flag.misses";
export const METRIC_SEGMENTS_SPOOF_STRIPPED = "toggle.segments.spoof.stripped";

/** Default periodic OTel metric flush interval in milliseconds (5s, <= 10s for live telemetry). */
export const DEFAULT_OTEL_FLUSH_INTERVAL_MS = 5000;

/** Resolves the OTel metric flush interval in milliseconds (default 5000ms). */
export function resolveOtelFlushIntervalMs(overrideMs?: number): number {
  if (typeof overrideMs === "number" && Number.isFinite(overrideMs) && overrideMs > 0) {
    return Math.round(overrideMs);
  }
  return DEFAULT_OTEL_FLUSH_INTERVAL_MS;
}

export interface RecordedWebMetricEvent {
  readonly flagKey: string;
  readonly flagSet: string;
  readonly variant: string;
  readonly reason: EvaluationReason;
  readonly errorType: string;
  readonly flagVersion: string;
  readonly durationUs: number;
  readonly sdkVersion: string;
}

export class ToggleWebMetrics {
  private readonly flagSet: string;
  private readonly sourceName: string;
  private readonly evaluations: Counter;
  private readonly duration: Histogram;
  private readonly flagQueries: Counter;
  private readonly flagMisses: Counter;
  private readonly spoofStripped: Counter;
  private readonly otlpEndpoint: string | undefined;
  private readonly fetchImpl: typeof fetch | undefined;
  private readonly recentEvents: RecordedWebMetricEvent[] = [];
  private stateCode = 0;
  private spoofStrippedTotal = 0;

  constructor(options: {
    flagSet: string;
    sourceName?: string;
    meterProvider?: MeterProvider;
    otlpEndpoint?: string;
    fetchImpl?: typeof fetch;
  }) {
    this.flagSet = options.flagSet;
    this.sourceName = (options.sourceName ?? "").trim();
    this.otlpEndpoint = options.otlpEndpoint;
    this.fetchImpl = options.fetchImpl;
    const provider = options.meterProvider ?? metrics.getMeterProvider();
    const meter = provider.getMeter(INSTRUMENTATION_SCOPE_NAME, VERSION);
    this.evaluations = meter.createCounter(METRIC_EVALUATIONS, {
      description: "Total browser feature flag evaluations",
      unit: "{evaluation}",
    });
    this.duration = meter.createHistogram(METRIC_EVALUATION_DURATION, {
      description: "Browser feature flag evaluation latency in microseconds",
      unit: "us",
    });
    this.flagQueries = meter.createCounter(METRIC_FLAG_QUERIES, {
      description: "Total typed browser feature flag queries",
      unit: "{query}",
    });
    this.flagMisses = meter.createCounter(METRIC_FLAG_MISSES, {
      description: "Total unprovisioned or type-mismatched browser flag misses",
      unit: "{miss}",
    });
    this.spoofStripped = meter.createCounter(METRIC_SEGMENTS_SPOOF_STRIPPED, {
      description: "Total reserved toggle.* or currentDateTime keys stripped from browser OFREP contexts",
      unit: "{key}",
    });
    const stateGauge = meter.createObservableGauge(METRIC_PROVIDER_STATE, {
      description: "Current Toggle Web SDK state (0=off, 1=on, 2=degraded, 3=misconfigured)",
    });
    stateGauge.addCallback((observable) => {
      observable.observe(this.stateCode, {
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

  public recordEvaluation(event: Omit<RecordedWebMetricEvent, "flagSet" | "sdkVersion">): void {
    const attrs: Record<string, string> = {
      "feature_flag.key": event.flagKey,
      "feature_flag.set.id": this.flagSet,
      "feature_flag.result.variant": event.variant,
      "feature_flag.result.reason": event.reason,
      "toggle.sdk.version": VERSION,
    };
    if (event.errorType) {
      attrs["error.type"] = event.errorType;
    }
    if (event.flagVersion) {
      attrs["feature_flag.version"] = event.flagVersion;
    }

    this.evaluations.add(1, attrs);
    this.duration.record(event.durationUs, attrs);

    const fullEvent: RecordedWebMetricEvent = {
      ...event,
      flagSet: this.flagSet,
      sdkVersion: VERSION,
    };
    this.recentEvents.push(fullEvent);
    if (this.recentEvents.length > 200) {
      this.recentEvents.shift();
    }

    if (this.otlpEndpoint && this.fetchImpl) {
      void this.emitOTLPBeacon(attrs, event.durationUs);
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

  public getSpoofStrippedCount(): number {
    return this.spoofStrippedTotal;
  }

  public getRecordedEvents(): readonly RecordedWebMetricEvent[] {
    return [...this.recentEvents];
  }

  public getStateCode(): number {
    return this.stateCode;
  }

  private async emitOTLPBeacon(attrs: Record<string, string>, durationUs: number): Promise<void> {
    if (!this.otlpEndpoint || !this.fetchImpl) {
      return;
    }
    const nowNs = `${Date.now()}000000`;
    const otlpAttributes = Object.entries(attrs).map(([key, value]) => ({
      key,
      value: { stringValue: value },
    }));
    const resourceAttrs: Array<{ key: string; value: { stringValue: string } }> = [
      { key: "telemetry.sdk.name", value: { stringValue: "toggle-web" } },
      { key: "toggle.sdk.version", value: { stringValue: VERSION } },
    ];
    if (this.sourceName) {
      resourceAttrs.push(
        { key: "service.name", value: { stringValue: this.sourceName } },
        { key: "toggle.source_name", value: { stringValue: this.sourceName } },
      );
    }
    const payload = {
      resourceMetrics: [
        {
          resource: {
            attributes: resourceAttrs,
          },
          scopeMetrics: [
            {
              scope: { name: INSTRUMENTATION_SCOPE_NAME, version: VERSION },
              metrics: [
                {
                  name: METRIC_EVALUATIONS,
                  sum: {
                    dataPoints: [{ asInt: "1", timeUnixNano: nowNs, attributes: otlpAttributes }],
                    isMonotonic: true,
                  },
                },
                {
                  name: METRIC_EVALUATION_DURATION,
                  unit: "us",
                  gauge: {
                    dataPoints: [{ asDouble: durationUs, timeUnixNano: nowNs, attributes: otlpAttributes }],
                  },
                },
              ],
            },
          ],
        },
      ],
    };
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "X-Toggle-SDK": `toggle-web/${VERSION}`,
      };
      if (this.sourceName) {
        headers["X-Toggle-Source-Name"] = this.sourceName;
        headers["X-Toggle-Service"] = this.sourceName;
      }
      await this.fetchImpl(this.otlpEndpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
      });
    } catch {
      // Telemetry export failures must never disrupt flag evaluation.
    }
  }
}
