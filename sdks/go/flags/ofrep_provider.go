package flags

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
)

// OFREPProvider evaluates flags remotely against an OpenFeature Remote Evaluation
// Protocol (OFREP v1) endpoint such as Toggle's /ofrep/v1/evaluate/flags or a GOFF relay.
type OFREPProvider struct {
	baseURL     string
	apiKey      string
	serviceName string
	httpClient  *http.Client
	metrics     *Metrics
	watcher     *WatcherTelemetry
}

// OFREPProviderConfig configures an OFREPProvider.
type OFREPProviderConfig struct {
	Endpoint    string
	APIKey      string
	SourceName  string
	ServiceName string
	HTTPClient  *http.Client
	Metrics     *Metrics
	Watcher     *WatcherTelemetry
}

type ofrepEvalRequest struct {
	Context map[string]any `json:"context"`
}

type ofrepEvalResponse struct {
	Key          string         `json:"key"`
	Value        any            `json:"value"`
	Reason       string         `json:"reason"`
	Variant      string         `json:"variant"`
	Metadata     map[string]any `json:"metadata"`
	ErrorCode    string         `json:"errorCode"`
	ErrorDetails string         `json:"errorDetails"`
}

type ofrepBulkResponse struct {
	Flags []ofrepEvalResponse `json:"flags"`
}

// NewOFREPProvider creates a new OFREP v1 OpenFeature provider.
func NewOFREPProvider(cfg OFREPProviderConfig) *OFREPProvider {
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &OFREPProvider{
		baseURL:     strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/"),
		apiKey:      strings.TrimSpace(cfg.APIKey),
		serviceName: ResolveSourceName(cfg.SourceName, cfg.ServiceName, ""),
		httpClient:  client,
		metrics:     cfg.Metrics,
		watcher:     cfg.Watcher,
	}
}

func (p *OFREPProvider) Metadata() openfeature.Metadata {
	return openfeature.Metadata{Name: "toggle-ofrep-v1"}
}

func (p *OFREPProvider) Hooks() []openfeature.Hook {
	return nil
}

// Ping checks reachability of the OFREP relay or Toggle server.
func (p *OFREPProvider) Ping(ctx context.Context) error {
	if isDisabledValue(p.baseURL) {
		return fmt.Errorf("ofrep endpoint is empty or disabled")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/health", nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent())
	if p.apiKey != "" {
		req.Header.Set("X-API-Key", p.apiKey)
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("ofrep health check returned %d", resp.StatusCode)
	}
	return nil
}

// EvaluateBulk evaluates all flags for the given context via POST /ofrep/v1/evaluate/flags.
func (p *OFREPProvider) EvaluateBulk(ctx context.Context, flatCtx openfeature.FlattenedContext) (map[string]ofrepEvalResponse, error) {
	if isDisabledValue(p.baseURL) {
		return map[string]ofrepEvalResponse{}, nil
	}
	cleanCtx, stripped := SanitizeEvaluationContext(flatCtx)
	if stripped > 0 && p.metrics != nil {
		p.metrics.RecordSpoofStripped(ctx, "sdk", int64(stripped))
	}
	payload, err := json.Marshal(ofrepEvalRequest{Context: cleanCtx})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/ofrep/v1/evaluate/flags", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	p.applyHeaders(req, "")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ofrep bulk evaluation failed with status %d", resp.StatusCode)
	}
	var parsed ofrepBulkResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&parsed); err != nil {
		return nil, err
	}
	out := make(map[string]ofrepEvalResponse, len(parsed.Flags))
	for _, f := range parsed.Flags {
		out[f.Key] = f
	}
	return out, nil
}

func (p *OFREPProvider) BooleanEvaluation(ctx context.Context, flagKey string, defaultValue bool, flatCtx openfeature.FlattenedContext) openfeature.BoolResolutionDetail {
	start := time.Now()
	val, detail := p.evaluateSingle(ctx, flagKey, "boolean", defaultValue, flatCtx)
	b, ok := val.(bool)
	if !ok {
		detail = openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewTypeMismatchResolutionError(fmt.Sprintf("ofrep flag %q returned %T", flagKey, val)),
			Reason:          openfeature.ErrorReason,
			FlagMetadata:    detail.FlagMetadata,
		}
		b = defaultValue
	}
	p.record(ctx, flagKey, "boolean", detail, time.Since(start))
	return openfeature.BoolResolutionDetail{Value: b, ProviderResolutionDetail: detail}
}

func (p *OFREPProvider) StringEvaluation(ctx context.Context, flagKey string, defaultValue string, flatCtx openfeature.FlattenedContext) openfeature.StringResolutionDetail {
	start := time.Now()
	val, detail := p.evaluateSingle(ctx, flagKey, "string", defaultValue, flatCtx)
	s, ok := val.(string)
	if !ok {
		detail = openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewTypeMismatchResolutionError(fmt.Sprintf("ofrep flag %q returned %T", flagKey, val)),
			Reason:          openfeature.ErrorReason,
			FlagMetadata:    detail.FlagMetadata,
		}
		s = defaultValue
	}
	p.record(ctx, flagKey, "string", detail, time.Since(start))
	return openfeature.StringResolutionDetail{Value: s, ProviderResolutionDetail: detail}
}

func (p *OFREPProvider) FloatEvaluation(ctx context.Context, flagKey string, defaultValue float64, flatCtx openfeature.FlattenedContext) openfeature.FloatResolutionDetail {
	start := time.Now()
	val, detail := p.evaluateSingle(ctx, flagKey, "number", defaultValue, flatCtx)
	f, ok := toFloat64(val)
	if !ok {
		detail = openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewTypeMismatchResolutionError(fmt.Sprintf("ofrep flag %q returned %T", flagKey, val)),
			Reason:          openfeature.ErrorReason,
			FlagMetadata:    detail.FlagMetadata,
		}
		f = defaultValue
	}
	p.record(ctx, flagKey, "number", detail, time.Since(start))
	return openfeature.FloatResolutionDetail{Value: f, ProviderResolutionDetail: detail}
}

func (p *OFREPProvider) IntEvaluation(ctx context.Context, flagKey string, defaultValue int64, flatCtx openfeature.FlattenedContext) openfeature.IntResolutionDetail {
	start := time.Now()
	val, detail := p.evaluateSingle(ctx, flagKey, "number", defaultValue, flatCtx)
	n, ok := toInt64(val)
	if !ok {
		detail = openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewTypeMismatchResolutionError(fmt.Sprintf("ofrep flag %q returned %T", flagKey, val)),
			Reason:          openfeature.ErrorReason,
			FlagMetadata:    detail.FlagMetadata,
		}
		n = defaultValue
	}
	p.record(ctx, flagKey, "number", detail, time.Since(start))
	return openfeature.IntResolutionDetail{Value: n, ProviderResolutionDetail: detail}
}

func (p *OFREPProvider) ObjectEvaluation(ctx context.Context, flagKey string, defaultValue any, flatCtx openfeature.FlattenedContext) openfeature.InterfaceResolutionDetail {
	start := time.Now()
	val, detail := p.evaluateSingle(ctx, flagKey, "object", defaultValue, flatCtx)
	p.record(ctx, flagKey, "object", detail, time.Since(start))
	return openfeature.InterfaceResolutionDetail{Value: val, ProviderResolutionDetail: detail}
}

func (p *OFREPProvider) evaluateSingle(ctx context.Context, flagKey, valueKind string, defaultValue any, flatCtx openfeature.FlattenedContext) (any, openfeature.ProviderResolutionDetail) {
	if isDisabledValue(p.baseURL) {
		return defaultValue, openfeature.ProviderResolutionDetail{
			Reason: openfeature.DefaultReason,
		}
	}
	cleanCtx, stripped := SanitizeEvaluationContext(flatCtx)
	if stripped > 0 && p.metrics != nil {
		p.metrics.RecordSpoofStripped(ctx, "sdk", int64(stripped))
	}
	targetingKey, _ := cleanCtx[openfeature.TargetingKey].(string)
	if strings.TrimSpace(targetingKey) == "" {
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewTargetingKeyMissingResolutionError("targetingKey is required"),
			Reason:          openfeature.DefaultReason,
		}
	}

	payload, err := json.Marshal(ofrepEvalRequest{Context: cleanCtx})
	if err != nil {
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewParseErrorResolutionError(err.Error()),
			Reason:          openfeature.ErrorReason,
		}
	}

	endpoint := fmt.Sprintf("%s/ofrep/v1/evaluate/flags/%s", p.baseURL, url.PathEscape(flagKey))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewGeneralResolutionError(err.Error()),
			Reason:          openfeature.ErrorReason,
		}
	}
	p.applyHeaders(req, valueKind)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewGeneralResolutionError(err.Error()),
			Reason:          openfeature.ErrorReason,
		}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewGeneralResolutionError(err.Error()),
			Reason:          openfeature.ErrorReason,
		}
	}

	var parsed ofrepEvalResponse
	_ = json.Unmarshal(body, &parsed)

	if resp.StatusCode == http.StatusNotFound || parsed.ErrorCode == string(openfeature.FlagNotFoundCode) {
		msg := parsed.ErrorDetails
		if msg == "" {
			msg = fmt.Sprintf("flag %q not found", flagKey)
		}
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewFlagNotFoundResolutionError(msg),
			Reason:          openfeature.DefaultReason,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || parsed.ErrorCode != "" {
		msg := parsed.ErrorDetails
		if msg == "" {
			msg = fmt.Sprintf("ofrep evaluation returned HTTP %d", resp.StatusCode)
		}
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: mapOFREPError(parsed.ErrorCode, msg),
			Reason:          openfeature.ErrorReason,
		}
	}

	meta := openfeature.FlagMetadata{}
	for k, v := range parsed.Metadata {
		meta[k] = v
	}
	if _, exists := meta[BigSegmentsMetadataKey]; !exists {
		if alias, ok := meta["toggleBigSegmentsStatus"].(string); ok && alias != "" {
			meta[BigSegmentsMetadataKey] = alias
		}
	}
	reason := openfeature.Reason(parsed.Reason)
	if reason == "" {
		reason = openfeature.StaticReason
	}
	val := parsed.Value
	if val == nil {
		val = defaultValue
	}
	return val, openfeature.ProviderResolutionDetail{
		Variant:      parsed.Variant,
		Reason:       reason,
		FlagMetadata: meta,
	}
}

func (p *OFREPProvider) applyHeaders(req *http.Request, valueKind string) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("X-Toggle-SDK", "toggle-go/"+Version)
	if p.serviceName != "" {
		req.Header.Set("X-Toggle-Source-Name", p.serviceName)
		req.Header.Set("X-Toggle-Service", p.serviceName)
	}
	if valueKind != "" {
		req.Header.Set("X-Toggle-Value-Kind", valueKind)
	}
	if p.apiKey != "" {
		req.Header.Set("X-API-Key", p.apiKey)
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}
}

func (p *OFREPProvider) record(ctx context.Context, flagKey, valueKind string, detail openfeature.ProviderResolutionDetail, elapsed time.Duration) {
	flagVersion := ""
	if v, ok := detail.FlagMetadata["version"].(string); ok {
		flagVersion = v
	}
	errCode := resolutionErrorCode(detail.ResolutionError)
	outcome := classifyOutcome(string(detail.Reason), errCode)
	if p.metrics != nil {
		p.metrics.RecordEvaluation(ctx, flagKey, detail.Variant, string(detail.Reason), errCode, flagVersion, elapsed)
		p.metrics.RecordQuery(ctx, valueKind, outcome, errCode)
	}
	if p.watcher != nil {
		p.watcher.Record(flagKey, valueKind, outcome, errCode)
	}
}

func mapOFREPError(code, msg string) openfeature.ResolutionError {
	switch openfeature.ErrorCode(code) {
	case openfeature.FlagNotFoundCode:
		return openfeature.NewFlagNotFoundResolutionError(msg)
	case openfeature.TypeMismatchCode:
		return openfeature.NewTypeMismatchResolutionError(msg)
	case openfeature.TargetingKeyMissingCode:
		return openfeature.NewTargetingKeyMissingResolutionError(msg)
	case openfeature.ParseErrorCode:
		return openfeature.NewParseErrorResolutionError(msg)
	case openfeature.ProviderNotReadyCode:
		return openfeature.NewProviderNotReadyResolutionError(msg)
	default:
		return openfeature.NewGeneralResolutionError(msg)
	}
}
