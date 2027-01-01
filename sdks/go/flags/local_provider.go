package flags

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/thomaspoignant/go-feature-flag/modules/core/ffcontext"
	goffflag "github.com/thomaspoignant/go-feature-flag/modules/core/flag"
)

// FlagDocument maps flag keys to GOFF InternalFlag definitions.
type FlagDocument map[string]*goffflag.InternalFlag

type flagSnapshot struct {
	flags map[string]*goffflag.InternalFlag
	etag  string
}

// LocalProvider evaluates GOFF flag rules completely in-process from an
// atomically swapped cached flag document. No network I/O occurs on the request path.
type LocalProvider struct {
	snap         atomic.Pointer[flagSnapshot]
	segments     atomic.Pointer[SegmentReplica]
	metrics      *Metrics
	watcher      *WatcherTelemetry
	logger       *slog.Logger
	endpoint     string
	apiKey       string
	sourceName   string
	httpClient   *http.Client
	pollInterval time.Duration

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// LocalProviderConfig configures an in-process LocalProvider.
type LocalProviderConfig struct {
	InitialFlags FlagDocument
	Endpoint     string
	APIKey       string
	SourceName   string
	ServiceName  string
	HTTPClient   *http.Client
	PollInterval time.Duration
	Metrics      *Metrics
	Watcher      *WatcherTelemetry
	Segments     *SegmentReplica
	Logger       *slog.Logger
}

// NewLocalProvider creates an in-process GOFF evaluator backed by InitialFlags
// and optionally refreshed from Endpoint via ETag-conditional polling.
func NewLocalProvider(cfg LocalProviderConfig) *LocalProvider {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = 10 * time.Second
	}

	copied := cloneFlagDoc(cfg.InitialFlags)
	p := &LocalProvider{
		metrics:      cfg.Metrics,
		watcher:      cfg.Watcher,
		logger:       logger,
		endpoint:     strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/"),
		apiKey:       strings.TrimSpace(cfg.APIKey),
		sourceName:   ResolveSourceName(cfg.SourceName, cfg.ServiceName, ""),
		httpClient:   client,
		pollInterval: poll,
		stopCh:       make(chan struct{}),
	}
	p.snap.Store(&flagSnapshot{flags: copied})
	if cfg.Segments != nil {
		p.segments.Store(cfg.Segments)
	}
	return p
}

// SetSegmentReplica attaches or replaces the Big Segment replica used during local evaluation.
func (p *LocalProvider) SetSegmentReplica(replica *SegmentReplica) {
	p.segments.Store(replica)
}

// SegmentReplica returns the configured Big Segment replica, if any.
func (p *LocalProvider) SegmentReplica() *SegmentReplica {
	return p.segments.Load()
}

// Metadata returns OpenFeature provider metadata.
func (p *LocalProvider) Metadata() openfeature.Metadata {
	return openfeature.Metadata{Name: "toggle-local-goff"}
}

// Hooks returns provider-attached OpenFeature hooks (metrics are recorded inline
// on the evaluation hot path to avoid extra allocations and double-counting).
func (p *LocalProvider) Hooks() []openfeature.Hook {
	return nil
}

// SetFlags atomically replaces the cached flag document.
func (p *LocalProvider) SetFlags(doc FlagDocument, etag string) {
	p.snap.Store(&flagSnapshot{
		flags: cloneFlagDoc(doc),
		etag:  etag,
	})
}

// ParseFlagDocument unmarshals a GOFF JSON flag document.
func ParseFlagDocument(raw []byte) (FlagDocument, error) {
	var doc FlagDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse GOFF flag document: %w", err)
	}
	if doc == nil {
		doc = make(FlagDocument)
	}
	return doc, nil
}

// Refresh fetches the latest GOFF flag document from Endpoint using If-None-Match.
// A 304 Not Modified response leaves the cached snapshot untouched.
func (p *LocalProvider) Refresh(ctx context.Context) error {
	if isDisabledValue(p.endpoint) {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Toggle-SDK", "toggle-go/"+Version)
	if p.sourceName != "" {
		req.Header.Set("X-Toggle-Source-Name", p.sourceName)
		req.Header.Set("X-Toggle-Service", p.sourceName)
	}
	if p.apiKey != "" {
		req.Header.Set("X-API-Key", p.apiKey)
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}
	if cur := p.snap.Load(); cur != nil && cur.etag != "" {
		req.Header.Set("If-None-Match", cur.etag)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("flag document fetch failed with status %d", resp.StatusCode)
	}

	const maxDocBytes = 2 << 20 // 2 MiB guard
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocBytes))
	if err != nil {
		return err
	}
	doc, err := ParseFlagDocument(body)
	if err != nil {
		return err
	}
	p.SetFlags(doc, resp.Header.Get("ETag"))
	return nil
}

// StartPolling starts a background goroutine that refreshes flags on PollInterval.
// Consecutive poll errors are rate-limited to prevent log storms while retaining
// the last-known-good cached snapshot.
func (p *LocalProvider) StartPolling(ctx context.Context) {
	if isDisabledValue(p.endpoint) {
		return
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		ticker := time.NewTicker(p.pollInterval)
		defer ticker.Stop()
		const warnCooldown = time.Minute
		var lastWarn time.Time
		failing := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-p.stopCh:
				return
			case <-ticker.C:
				reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				err := p.Refresh(reqCtx)
				cancel()
				if err != nil {
					now := time.Now()
					if !failing || now.Sub(lastWarn) >= warnCooldown {
						p.logger.Warn("toggle local flag refresh failed; serving last-known-good snapshot", "error", err.Error())
						lastWarn = now
					}
					failing = true
				} else if failing {
					p.logger.Info("toggle local flag refresh recovered")
					failing = false
				}
			}
		}
	}()
}

// Shutdown stops background polling and any attached Big Segment replica.
func (p *LocalProvider) Shutdown() {
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
	p.wg.Wait()
	if seg := p.segments.Load(); seg != nil {
		seg.Stop()
	}
}

// BooleanEvaluation evaluates a boolean flag in-process via GOFF core.
func (p *LocalProvider) BooleanEvaluation(ctx context.Context, flagKey string, defaultValue bool, flatCtx openfeature.FlattenedContext) openfeature.BoolResolutionDetail {
	start := time.Now()
	val, detail := p.evaluate(ctx, flagKey, defaultValue, flatCtx, 0, "")
	b, ok := val.(bool)
	if !ok {
		detail = openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewTypeMismatchResolutionError(fmt.Sprintf("flag %q returned non-boolean %T", flagKey, val)),
			Reason:          openfeature.ErrorReason,
			FlagMetadata:    detail.FlagMetadata,
		}
		b = defaultValue
	}
	p.record(ctx, flagKey, "boolean", detail, time.Since(start))
	return openfeature.BoolResolutionDetail{
		Value:                    b,
		ProviderResolutionDetail: detail,
	}
}

// StringEvaluation evaluates a string flag in-process via GOFF core.
func (p *LocalProvider) StringEvaluation(ctx context.Context, flagKey string, defaultValue string, flatCtx openfeature.FlattenedContext) openfeature.StringResolutionDetail {
	start := time.Now()
	val, detail := p.evaluate(ctx, flagKey, defaultValue, flatCtx, 0, "")
	s, ok := val.(string)
	if !ok {
		detail = openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewTypeMismatchResolutionError(fmt.Sprintf("flag %q returned non-string %T", flagKey, val)),
			Reason:          openfeature.ErrorReason,
			FlagMetadata:    detail.FlagMetadata,
		}
		s = defaultValue
	}
	p.record(ctx, flagKey, "string", detail, time.Since(start))
	return openfeature.StringResolutionDetail{
		Value:                    s,
		ProviderResolutionDetail: detail,
	}
}

// FloatEvaluation evaluates a float64 flag in-process via GOFF core.
func (p *LocalProvider) FloatEvaluation(ctx context.Context, flagKey string, defaultValue float64, flatCtx openfeature.FlattenedContext) openfeature.FloatResolutionDetail {
	start := time.Now()
	val, detail := p.evaluate(ctx, flagKey, defaultValue, flatCtx, 0, "")
	f, ok := toFloat64(val)
	if !ok {
		detail = openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewTypeMismatchResolutionError(fmt.Sprintf("flag %q returned non-float %T", flagKey, val)),
			Reason:          openfeature.ErrorReason,
			FlagMetadata:    detail.FlagMetadata,
		}
		f = defaultValue
	}
	p.record(ctx, flagKey, "number", detail, time.Since(start))
	return openfeature.FloatResolutionDetail{
		Value:                    f,
		ProviderResolutionDetail: detail,
	}
}

// IntEvaluation evaluates an int64 flag in-process via GOFF core.
func (p *LocalProvider) IntEvaluation(ctx context.Context, flagKey string, defaultValue int64, flatCtx openfeature.FlattenedContext) openfeature.IntResolutionDetail {
	start := time.Now()
	val, detail := p.evaluate(ctx, flagKey, defaultValue, flatCtx, 0, "")
	n, ok := toInt64(val)
	if !ok {
		detail = openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewTypeMismatchResolutionError(fmt.Sprintf("flag %q returned non-int %T", flagKey, val)),
			Reason:          openfeature.ErrorReason,
			FlagMetadata:    detail.FlagMetadata,
		}
		n = defaultValue
	}
	p.record(ctx, flagKey, "number", detail, time.Since(start))
	return openfeature.IntResolutionDetail{
		Value:                    n,
		ProviderResolutionDetail: detail,
	}
}

// ObjectEvaluation evaluates an object/JSON flag in-process via GOFF core.
func (p *LocalProvider) ObjectEvaluation(ctx context.Context, flagKey string, defaultValue any, flatCtx openfeature.FlattenedContext) openfeature.InterfaceResolutionDetail {
	start := time.Now()
	val, detail := p.evaluate(ctx, flagKey, defaultValue, flatCtx, 0, "")
	p.record(ctx, flagKey, "object", detail, time.Since(start))
	return openfeature.InterfaceResolutionDetail{
		Value:                    val,
		ProviderResolutionDetail: detail,
	}
}

const maxPrereqDepth = 8

func (p *LocalProvider) evaluate(ctx context.Context, flagKey string, defaultValue any, flatCtx openfeature.FlattenedContext, depth int, bigStatus string) (any, openfeature.ProviderResolutionDetail) {
	if depth > maxPrereqDepth {
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewGeneralResolutionError("prerequisite cycle or max depth exceeded"),
			Reason:          openfeature.ErrorReason,
		}
	}

	evalFlatCtx := flatCtx
	if depth == 0 {
		var stripped int
		evalFlatCtx, stripped = SanitizeEvaluationContext(flatCtx)
		if stripped > 0 && p.metrics != nil {
			p.metrics.RecordSpoofStripped(ctx, "sdk", int64(stripped))
		}
		if seg := p.segments.Load(); seg != nil {
			var toggleObj map[string]any
			toggleObj, bigStatus = seg.Enrich(ctx, evalFlatCtx)
			evalFlatCtx[reservedToggleNamespace] = toggleObj
		}
	}

	snap := p.snap.Load()
	if snap == nil || snap.flags == nil {
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewProviderNotReadyResolutionError("flag snapshot not loaded"),
			Reason:          openfeature.ErrorReason,
			FlagMetadata:    withBigStatusMeta(nil, bigStatus),
		}
	}

	targetingKey, _ := evalFlatCtx[openfeature.TargetingKey].(string)
	if strings.TrimSpace(targetingKey) == "" {
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewTargetingKeyMissingResolutionError("targetingKey is required"),
			Reason:          openfeature.DefaultReason,
			FlagMetadata:    withBigStatusMeta(nil, bigStatus),
		}
	}

	def, exists := snap.flags[flagKey]
	if !exists || def == nil {
		return defaultValue, openfeature.ProviderResolutionDetail{
			ResolutionError: openfeature.NewFlagNotFoundResolutionError(fmt.Sprintf("flag %q not found", flagKey)),
			Reason:          openfeature.DefaultReason,
			FlagMetadata:    withBigStatusMeta(nil, bigStatus),
		}
	}

	// Enforce Toggle Feature Graph prerequisites encoded in flag metadata ("dependsOn").
	if def.Metadata != nil {
		if rawDeps, ok := (*def.Metadata)["dependsOn"]; ok {
			if !p.prerequisitesSatisfied(ctx, rawDeps, evalFlatCtx, depth+1, bigStatus) {
				meta := withBigStatusMeta(openfeature.FlagMetadata{
					"prerequisite_failed": true,
				}, bigStatus)
				if def.Version != nil {
					meta["version"] = *def.Version
				}
				return defaultValue, openfeature.ProviderResolutionDetail{
					Reason:       openfeature.Reason("PREREQUISITE_FAILED"),
					FlagMetadata: meta,
				}
			}
		}
	}

	evalCtx := toFFContext(targetingKey, evalFlatCtx)
	val, res := def.Value(flagKey, evalCtx, goffflag.Context{
		DefaultSdkValue: defaultValue,
	})

	meta := withBigStatusMeta(openfeature.FlagMetadata{}, bigStatus)
	if def.Version != nil {
		meta["version"] = *def.Version
	}
	for k, v := range res.Metadata {
		meta[k] = v
	}

	detail := openfeature.ProviderResolutionDetail{
		Variant:      res.Variant,
		Reason:       mapGOFFReason(res.Reason),
		FlagMetadata: meta,
	}
	if res.ErrorCode != "" {
		detail.ResolutionError = mapGOFFError(res.ErrorCode, res.ErrorMessage)
	}
	if val == nil {
		val = defaultValue
	}
	return val, detail
}

func withBigStatusMeta(meta openfeature.FlagMetadata, bigStatus string) openfeature.FlagMetadata {
	if meta == nil {
		if bigStatus == "" {
			return nil
		}
		meta = openfeature.FlagMetadata{}
	}
	if bigStatus != "" {
		meta[BigSegmentsMetadataKey] = bigStatus
	}
	return meta
}

func (p *LocalProvider) prerequisitesSatisfied(ctx context.Context, rawDeps any, flatCtx openfeature.FlattenedContext, depth int, bigStatus string) bool {
	switch deps := rawDeps.(type) {
	case map[string]any:
		for parentKey, expected := range deps {
			val, detail := p.evaluate(ctx, parentKey, nil, flatCtx, depth, bigStatus)
			if resolutionErrorCode(detail.ResolutionError) != "" || detail.Reason == openfeature.Reason("PREREQUISITE_FAILED") {
				return false
			}
			if !valuesEqual(val, expected) && detail.Variant != fmt.Sprint(expected) {
				return false
			}
		}
	case map[string]string:
		for parentKey, expected := range deps {
			val, detail := p.evaluate(ctx, parentKey, nil, flatCtx, depth, bigStatus)
			if resolutionErrorCode(detail.ResolutionError) != "" || detail.Reason == openfeature.Reason("PREREQUISITE_FAILED") {
				return false
			}
			if fmt.Sprint(val) != expected && detail.Variant != expected {
				return false
			}
		}
	}
	return true
}

func (p *LocalProvider) record(ctx context.Context, flagKey, valueKind string, detail openfeature.ProviderResolutionDetail, elapsed time.Duration) {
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

func resolutionErrorCode(err openfeature.ResolutionError) string {
	s := err.Error()
	if s == "" || s == ": " {
		return ""
	}
	if idx := strings.Index(s, ":"); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return strings.TrimSpace(s)
}

func toFFContext(targetingKey string, flatCtx openfeature.FlattenedContext) ffcontext.Context {
	builder := ffcontext.NewEvaluationContextBuilder(targetingKey)
	for k, v := range flatCtx {
		if k == openfeature.TargetingKey {
			continue
		}
		builder.AddCustom(k, v)
	}
	return builder.Build()
}

func mapGOFFReason(r goffflag.ResolutionReason) openfeature.Reason {
	switch r {
	case goffflag.ReasonTargetingMatch:
		return openfeature.TargetingMatchReason
	case goffflag.ReasonSplit:
		return openfeature.SplitReason
	case goffflag.ReasonDisabled:
		return openfeature.DisabledReason
	case goffflag.ReasonDefault:
		return openfeature.DefaultReason
	case goffflag.ReasonStatic:
		return openfeature.StaticReason
	case goffflag.ReasonError:
		return openfeature.ErrorReason
	default:
		if r == "" {
			return openfeature.UnknownReason
		}
		return openfeature.Reason(r)
	}
}

func mapGOFFError(code goffflag.ErrorCode, msg string) openfeature.ResolutionError {
	switch code {
	case goffflag.ErrorCodeFlagNotFound:
		return openfeature.NewFlagNotFoundResolutionError(msg)
	case goffflag.ErrorCodeTypeMismatch:
		return openfeature.NewTypeMismatchResolutionError(msg)
	case goffflag.ErrorCodeParseError:
		return openfeature.NewParseErrorResolutionError(msg)
	case goffflag.ErrorCodeTargetingKeyMissing:
		return openfeature.NewTargetingKeyMissingResolutionError(msg)
	case goffflag.ErrorCodeProviderNotReady:
		return openfeature.NewProviderNotReadyResolutionError(msg)
	default:
		return openfeature.NewGeneralResolutionError(msg)
	}
}

func cloneFlagDoc(src FlagDocument) map[string]*goffflag.InternalFlag {
	dst := make(map[string]*goffflag.InternalFlag, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
		return 0, false
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

func valuesEqual(a, b any) bool {
	if a == b {
		return true
	}
	fa, okA := toFloat64(a)
	fb, okB := toFloat64(b)
	if okA && okB {
		return fa == fb
	}
	return false
}
