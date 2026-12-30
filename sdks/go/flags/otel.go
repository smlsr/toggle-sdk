package flags

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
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
)

// DurationBucketsUS defines explicit histogram boundaries in microseconds starting at 1us.
var DurationBucketsUS = []float64{
	1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 50000, 100000,
}

// Metrics holds the OpenTelemetry metric instruments emitted by the Toggle Go SDK.
type Metrics struct {
	flagSet     string
	evaluations metric.Int64Counter
	durationUS  metric.Float64Histogram
	stateGauge  metric.Int64Gauge
	flagQueries metric.Int64Counter
	flagMisses  metric.Int64Counter
}

// NewMetrics constructs the SDK's OpenTelemetry metric instruments using the given MeterProvider.
// If mp is nil, the global otel.GetMeterProvider() is used.
func NewMetrics(mp metric.MeterProvider, flagSet string) (*Metrics, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	meter := mp.Meter(
		InstrumentationScopeName,
		metric.WithInstrumentationVersion(Version),
		metric.WithInstrumentationAttributes(attribute.String("toggle.sdk.version", Version)),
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

	return &Metrics{
		flagSet:     flagSet,
		evaluations: evaluations,
		durationUS:  durationUS,
		stateGauge:  stateGauge,
		flagQueries: flagQueries,
		flagMisses:  flagMisses,
	}, nil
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

// NewOTLPMeterProvider creates an OTLP/HTTP OpenTelemetry MeterProvider pointed at endpoint.
func NewOTLPMeterProvider(ctx context.Context, endpoint string, headers map[string]string) (*sdkmetric.MeterProvider, error) {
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
	return sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp)),
	), nil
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
