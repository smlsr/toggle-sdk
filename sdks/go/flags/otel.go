package flags

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdkresource "go.opentelemetry.io/otel/sdk/resource"
)

const (
	// MetricEvaluations counts flag evaluations by key, flag set, variant, reason, error type, and version.
	MetricEvaluations = "toggle.sdk.evaluations"
	// MetricEvaluationDuration records evaluation latency in microseconds (buckets starting at 1us).
	MetricEvaluationDuration = "toggle.sdk.evaluation.duration"
	// MetricProviderState records the current SDK provider state as a numeric gauge value.
	MetricProviderState = "toggle.sdk.provider.state"
	// MetricFlagQueries counts typed flag queries with bounded cardinality attributes.
	MetricFlagQueries = "toggle.sdk.flag.queries"
	// MetricFlagMisses counts unprovisioned/missed/type-mismatched flag queries with bounded attributes.
	MetricFlagMisses = "toggle.sdk.flag.misses"
	// MetricSegmentsSpoofStripped counts caller-supplied reserved toggle.* or currentDateTime keys stripped on ingress.
	MetricSegmentsSpoofStripped = "toggle.segments.spoof.stripped"
	// MetricSegmentsLookupCount counts Big Segment membership lookups by outcome and mode.
	MetricSegmentsLookupCount = "toggle.segments.lookup.count"
	// MetricSegmentsLookupDuration records Big Segment lookup latency in milliseconds.
	MetricSegmentsLookupDuration = "toggle.segments.lookup.duration"
	// MetricSegmentsReplicaLag records Big Segment replica staleness lag in seconds.
	MetricSegmentsReplicaLag = "toggle.segments.replica.lag_seconds"
	// MetricSegmentsStatus records Big Segment replica status (0=ok, 1=stale, 2=unavailable, 3=not_configured).
	MetricSegmentsStatus = "toggle.segments.status"
)

// DurationBucketsUS defines explicit histogram boundaries in microseconds starting at 1us.
var DurationBucketsUS = []float64{
	1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 50000, 100000,
}

// Metrics holds the OpenTelemetry metric instruments emitted by the Toggle Go SDK.
type Metrics struct {
	flagSet          string
	sourceName       string
	evaluations      metric.Int64Counter
	durationUS       metric.Float64Histogram
	stateGauge       metric.Int64Gauge
	flagQueries      metric.Int64Counter
	flagMisses       metric.Int64Counter
	spoofStripped    metric.Int64Counter
	segLookupCount   metric.Int64Counter
	segLookupDurMS   metric.Float64Histogram
	segReplicaLagSec metric.Float64Gauge
	segStatusGauge   metric.Int64Gauge
}

// NewMetrics constructs the SDK's OpenTelemetry metric instruments using the given MeterProvider.
// If mp is nil, the global otel.GetMeterProvider() is used.
func NewMetrics(mp metric.MeterProvider, flagSet string) (*Metrics, error) {
	return NewMetricsWithSourceName(mp, flagSet, ResolveSourceName("", "", ""))
}

// NewMetricsWithSourceName constructs the SDK's OpenTelemetry metric instruments with an explicit
// caller source name stamped onto instrumentation scope and evaluation attributes.
func NewMetricsWithSourceName(mp metric.MeterProvider, flagSet, sourceName string) (*Metrics, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	sourceName = strings.TrimSpace(sourceName)
	scopeAttrs := []attribute.KeyValue{attribute.String("toggle.sdk.version", Version)}
	if sourceName != "" {
		scopeAttrs = append(scopeAttrs,
			attribute.String("toggle.source_name", sourceName),
			attribute.String("service.name", sourceName),
		)
	}
	meter := mp.Meter(
		InstrumentationScopeName,
		metric.WithInstrumentationVersion(Version),
		metric.WithInstrumentationAttributes(scopeAttrs...),
	)

	evaluations, err := meter.Int64Counter(
		MetricEvaluations,
		metric.WithDescription("Total feature flag evaluations performed by the Toggle SDK"),
		metric.WithUnit("{evaluation}"),
	)
	if err != nil {
		return nil, err
	}

	durationUS, err := meter.Float64Histogram(
		MetricEvaluationDuration,
		metric.WithDescription("Feature flag evaluation duration in microseconds"),
		metric.WithUnit("us"),
		metric.WithExplicitBucketBoundaries(DurationBucketsUS...),
	)
	if err != nil {
		return nil, err
	}

	stateGauge, err := meter.Int64Gauge(
		MetricProviderState,
		metric.WithDescription("Current Toggle SDK provider state (0=off, 1=on, 2=degraded, 3=misconfigured)"),
	)
	if err != nil {
		return nil, err
	}

	flagQueries, err := meter.Int64Counter(
		MetricFlagQueries,
		metric.WithDescription("Total typed flag queries evaluated by the Toggle Go SDK"),
		metric.WithUnit("{query}"),
	)
	if err != nil {
		return nil, err
	}

	flagMisses, err := meter.Int64Counter(
		MetricFlagMisses,
		metric.WithDescription("Total unprovisioned or type-mismatched flag query misses in the Toggle Go SDK"),
		metric.WithUnit("{miss}"),
	)
	if err != nil {
		return nil, err
	}

	spoofStripped, err := meter.Int64Counter(
		MetricSegmentsSpoofStripped,
		metric.WithDescription("Total caller-supplied reserved toggle.* or currentDateTime keys stripped on SDK ingress"),
		metric.WithUnit("{key}"),
	)
	if err != nil {
		return nil, err
	}

	segLookupCount, err := meter.Int64Counter(
		MetricSegmentsLookupCount,
		metric.WithDescription("Total Big Segment lookups performed by the Toggle Go SDK"),
		metric.WithUnit("{lookup}"),
	)
	if err != nil {
		return nil, err
	}

	segLookupDurMS, err := meter.Float64Histogram(
		MetricSegmentsLookupDuration,
		metric.WithDescription("Big Segment lookup latency in milliseconds"),
		metric.WithUnit("ms"),
	)
	if err != nil {
		return nil, err
	}

	segReplicaLagSec, err := meter.Float64Gauge(
		MetricSegmentsReplicaLag,
		metric.WithDescription("Big Segment replica age since last successful sync in seconds"),
		metric.WithUnit("s"),
	)
	if err != nil {
		return nil, err
	}

	segStatusGauge, err := meter.Int64Gauge(
		MetricSegmentsStatus,
		metric.WithDescription("Big Segment replica status (0=ok, 1=stale, 2=unavailable, 3=not_configured)"),
	)
	if err != nil {
		return nil, err
	}

	return &Metrics{
		flagSet:          flagSet,
		sourceName:       sourceName,
		evaluations:      evaluations,
		durationUS:       durationUS,
		stateGauge:       stateGauge,
		flagQueries:      flagQueries,
		flagMisses:       flagMisses,
		spoofStripped:    spoofStripped,
		segLookupCount:   segLookupCount,
		segLookupDurMS:   segLookupDurMS,
		segReplicaLagSec: segReplicaLagSec,
		segStatusGauge:   segStatusGauge,
	}, nil
}

// RecordSpoofStripped increments toggle.segments.spoof.stripped for stripped reserved context keys.
func (m *Metrics) RecordSpoofStripped(ctx context.Context, entry string, count int64) {
	if m == nil || m.spoofStripped == nil || count <= 0 {
		return
	}
	if entry == "" {
		entry = "sdk"
	}
	m.spoofStripped.Add(ctx, count, metric.WithAttributes(
		attribute.String("entry", entry),
		attribute.String("feature_flag.set.id", m.flagSet),
		attribute.String("toggle.sdk.version", Version),
	))
}

// RecordSegmentLookup records a Big Segment membership lookup outcome and latency in milliseconds.
func (m *Metrics) RecordSegmentLookup(ctx context.Context, outcome, mode string, elapsed time.Duration) {
	if m == nil {
		return
	}
	if outcome == "" {
		outcome = "unknown"
	}
	if mode == "" {
		mode = "replica"
	}
	if m.segLookupCount != nil {
		m.segLookupCount.Add(ctx, 1, metric.WithAttributes(
			attribute.String("outcome", outcome),
			attribute.String("mode", mode),
			attribute.String("feature_flag.set.id", m.flagSet),
			attribute.String("toggle.sdk.version", Version),
		))
	}
	if m.segLookupDurMS != nil {
		m.segLookupDurMS.Record(ctx, float64(elapsed.Nanoseconds())/1e6, metric.WithAttributes(
			attribute.String("mode", mode),
			attribute.String("feature_flag.set.id", m.flagSet),
			attribute.String("toggle.sdk.version", Version),
		))
	}
}

// RecordSegmentReplicaHealth records Big Segment replica lag and status gauge values.
func (m *Metrics) RecordSegmentReplicaHealth(ctx context.Context, status string, lagSeconds float64) {
	if m == nil {
		return
	}
	var code int64
	switch status {
	case SegmentStatusOK:
		code = 0
	case SegmentStatusStale:
		code = 1
	case SegmentStatusUnavailable:
		code = 2
	default:
		status = SegmentStatusNotConfigured
		code = 3
	}
	if m.segReplicaLagSec != nil {
		if lagSeconds < 0 {
			lagSeconds = 0
		}
		m.segReplicaLagSec.Record(ctx, lagSeconds, metric.WithAttributes(
			attribute.String("feature_flag.set.id", m.flagSet),
			attribute.String("toggle.sdk.version", Version),
		))
	}
	if m.segStatusGauge != nil {
		m.segStatusGauge.Record(ctx, code, metric.WithAttributes(
			attribute.String("status", status),
			attribute.String("feature_flag.set.id", m.flagSet),
			attribute.String("toggle.sdk.version", Version),
		))
	}
}

// RecordQuery emits bounded-cardinality SDK query and miss OTel counters.
func (m *Metrics) RecordQuery(ctx context.Context, valueKind, outcome, errorType string) {
	if m == nil {
		return
	}
	if valueKind == "" {
		valueKind = "unknown"
	}
	if outcome == "" {
		outcome = "hit"
	}
	qAttrs := []attribute.KeyValue{
		attribute.String("feature_flag.set.id", m.flagSet),
		attribute.String("value_kind", valueKind),
		attribute.String("outcome", outcome),
		attribute.String("toggle.sdk.version", Version),
	}
	if m.flagQueries != nil {
		m.flagQueries.Add(ctx, 1, metric.WithAttributes(qAttrs...))
	}
	if (outcome == "miss" || outcome == "type_mismatch") && m.flagMisses != nil {
		mAttrs := []attribute.KeyValue{
			attribute.String("feature_flag.set.id", m.flagSet),
			attribute.String("value_kind", valueKind),
			attribute.String("outcome", outcome),
			attribute.String("toggle.sdk.version", Version),
		}
		if errorType != "" {
			mAttrs = append(mAttrs, attribute.String("error.type", errorType))
		}
		m.flagMisses.Add(ctx, 1, metric.WithAttributes(mAttrs...))
	}
}

// RecordEvaluation records a single evaluation counter and latency sample.
// Per Blueprint §13.1, targetingKey, tenant, user, email, hash, and flag value are NEVER emitted.
func (m *Metrics) RecordEvaluation(
	ctx context.Context,
	flagKey string,
	variant string,
	reason string,
	errorType string,
	flagVersion string,
	duration time.Duration,
) {
	if m == nil {
		return
	}
	attrs := []attribute.KeyValue{
		attribute.String("feature_flag.key", flagKey),
		attribute.String("feature_flag.set.id", m.flagSet),
		attribute.String("feature_flag.result.variant", variant),
		attribute.String("feature_flag.result.reason", reason),
		attribute.String("toggle.sdk.version", Version),
	}
	if m.sourceName != "" {
		attrs = append(attrs, attribute.String("toggle.source_name", m.sourceName))
	}
	if errorType != "" {
		attrs = append(attrs, attribute.String("error.type", errorType))
	}
	if flagVersion != "" {
		attrs = append(attrs, attribute.String("feature_flag.version", flagVersion))
	}
	opt := metric.WithAttributes(attrs...)
	m.evaluations.Add(ctx, 1, opt)
	m.durationUS.Record(ctx, float64(duration.Nanoseconds())/1000.0, opt)
}

// RecordState emits the current SDK provider state metric.
func (m *Metrics) RecordState(ctx context.Context, s State) {
	if m == nil {
		return
	}
	var code int64
	switch s {
	case StateOff:
		code = 0
	case StateOn:
		code = 1
	case StateDegraded:
		code = 2
	case StateMisconfigured:
		code = 3
	default:
		code = -1
	}
	m.stateGauge.Record(ctx, code, metric.WithAttributes(
		attribute.String("feature_flag.set.id", m.flagSet),
		attribute.String("toggle.sdk.state", string(s)),
		attribute.String("toggle.sdk.version", Version),
	))
}

// DefaultOTelFlushInterval is the default periodic OTel metric export interval (5s, <= 10s for live telemetry).
const DefaultOTelFlushInterval = 5 * time.Second

// ResolveOTelFlushInterval reads TOGGLE_OTEL_FLUSH_INTERVAL, TOGGLE_OTEL_FLUSH_INTERVAL_MS,
// or OTEL_METRIC_EXPORT_INTERVAL (accepting Go durations like "5s" or integer milliseconds like "5000")
// and defaults to 5s.
func ResolveOTelFlushInterval() time.Duration {
	for _, key := range []string{"TOGGLE_OTEL_FLUSH_INTERVAL", "TOGGLE_OTEL_FLUSH_INTERVAL_MS", "OTEL_METRIC_EXPORT_INTERVAL"} {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			continue
		}
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			return d
		}
		if ms, err := strconv.Atoi(raw); err == nil && ms > 0 {
			return time.Duration(ms) * time.Millisecond
		}
	}
	return DefaultOTelFlushInterval
}

// NewOTLPMeterProvider creates an OTLP/HTTP OpenTelemetry MeterProvider pointed at endpoint
// using the configured OTel flush interval (default 5s).
func NewOTLPMeterProvider(ctx context.Context, endpoint string, headers map[string]string) (*sdkmetric.MeterProvider, error) {
	return NewOTLPMeterProviderWithInterval(ctx, endpoint, headers, ResolveOTelFlushInterval())
}

// NewOTLPMeterProviderWithInterval creates an OTLP/HTTP OpenTelemetry MeterProvider with an explicit periodic flush interval.
func NewOTLPMeterProviderWithInterval(ctx context.Context, endpoint string, headers map[string]string, interval time.Duration) (*sdkmetric.MeterProvider, error) {
	if interval <= 0 {
		interval = ResolveOTelFlushInterval()
	}
	opts := []otlpmetrichttp.Option{
		otlpmetrichttp.WithEndpointURL(endpoint),
	}
	if len(headers) > 0 {
		opts = append(opts, otlpmetrichttp.WithHeaders(headers))
	}
	exp, err := otlpmetrichttp.New(ctx, opts...)
	if err != nil {
		return nil, err
	}
	mpOpts := []sdkmetric.Option{
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp, sdkmetric.WithInterval(interval))),
	}
	resAttrs := []attribute.KeyValue{
		attribute.String("telemetry.sdk.name", "toggle-go"),
		attribute.String("toggle.sdk.version", Version),
	}
	if src := ResolveSourceName("", "", ""); src != "" {
		resAttrs = append(resAttrs,
			attribute.String("service.name", src),
			attribute.String("toggle.source_name", src),
		)
	}
	mpOpts = append(mpOpts, sdkmetric.WithResource(sdkresource.NewSchemaless(resAttrs...)))
	return sdkmetric.NewMeterProvider(mpOpts...), nil
}

type hookStartKey struct{}

// OTelHook is an OpenFeature Hook that records toggle.sdk.evaluations and
// toggle.sdk.evaluation.duration for every flag evaluation.
type OTelHook struct {
	openfeature.UnimplementedHook
	metrics *Metrics
}

// NewOTelHook creates an OpenFeature hook backed by the provided Metrics.
func NewOTelHook(m *Metrics) *OTelHook {
	return &OTelHook{metrics: m}
}

func (h *OTelHook) Before(ctx context.Context, _ openfeature.HookContext, _ openfeature.HookHints) (*openfeature.EvaluationContext, error) {
	return nil, nil
}

func (h *OTelHook) Finally(ctx context.Context, hookCtx openfeature.HookContext, details openfeature.InterfaceEvaluationDetails, _ openfeature.HookHints) {
	if h == nil || h.metrics == nil {
		return
	}
	var elapsed time.Duration
	if started, ok := ctx.Value(hookStartKey{}).(time.Time); ok {
		elapsed = time.Since(started)
	}
	flagVersion := ""
	if v, ok := details.FlagMetadata["version"].(string); ok {
		flagVersion = v
	}
	h.metrics.RecordEvaluation(
		ctx,
		hookCtx.FlagKey(),
		details.Variant,
		string(details.Reason),
		string(details.ErrorCode),
		flagVersion,
		elapsed,
	)
}

// CorrelationLabels holds Playwright and request correlation fields propagated into Cloud Logging.
type CorrelationLabels struct {
	RequestID        string
	Trace            string
	PlaywrightRunID  string
	PlaywrightTestID string
}

type correlationKey struct{}

// WithCorrelationLabels attaches Cloud Logging correlation labels to ctx.
func WithCorrelationLabels(ctx context.Context, labels CorrelationLabels) context.Context {
	return context.WithValue(ctx, correlationKey{}, labels)
}

// CorrelationLabelsFromContext retrieves Cloud Logging correlation labels from ctx.
func CorrelationLabelsFromContext(ctx context.Context) CorrelationLabels {
	if v, ok := ctx.Value(correlationKey{}).(CorrelationLabels); ok {
		return v
	}
	return CorrelationLabels{}
}

// CloudLoggingHandler formats slog records as Google Cloud Logging structured JSON.
type CloudLoggingHandler struct {
	mu    *sync.Mutex
	w     io.Writer
	level slog.Leveler
	attrs []slog.Attr
}

// NewCloudLoggingHandler returns a slog.Handler emitting Google Cloud Logging JSON.
func NewCloudLoggingHandler(w io.Writer, level slog.Leveler) *CloudLoggingHandler {
	if level == nil {
		level = slog.LevelInfo
	}
	return &CloudLoggingHandler{
		mu:    &sync.Mutex{},
		w:     w,
		level: level,
	}
}

func (h *CloudLoggingHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

func (h *CloudLoggingHandler) Handle(ctx context.Context, r slog.Record) error {
	entry := map[string]any{
		"severity": cloudSeverity(r.Level),
		"message":  r.Message,
		"time":     r.Time.UTC().Format(time.RFC3339Nano),
	}
	labels := map[string]string{
		"version": Version,
	}
	corr := CorrelationLabelsFromContext(ctx)
	if corr.Trace != "" {
		entry["logging.googleapis.com/trace"] = corr.Trace
	}
	if corr.RequestID != "" {
		labels["request_id"] = corr.RequestID
	}
	if corr.PlaywrightRunID != "" {
		labels["playwright_run_id"] = corr.PlaywrightRunID
	}
	if corr.PlaywrightTestID != "" {
		labels["playwright_test_id"] = corr.PlaywrightTestID
	}
	entry["logging.googleapis.com/labels"] = labels

	for _, a := range h.attrs {
		entry[a.Key] = a.Value.Any()
	}
	r.Attrs(func(a slog.Attr) bool {
		entry[a.Key] = a.Value.Any()
		return true
	})

	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err = h.w.Write(data)
	return err
}

func (h *CloudLoggingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	merged = append(merged, attrs...)
	return &CloudLoggingHandler{
		mu:    h.mu,
		w:     h.w,
		level: h.level,
		attrs: merged,
	}
}

func (h *CloudLoggingHandler) WithGroup(_ string) slog.Handler {
	return h
}

func cloudSeverity(level slog.Level) string {
	switch {
	case level >= slog.LevelError:
		return "ERROR"
	case level >= slog.LevelWarn:
		return "WARNING"
	case level >= slog.LevelInfo:
		return "INFO"
	default:
		return "DEBUG"
	}
}
