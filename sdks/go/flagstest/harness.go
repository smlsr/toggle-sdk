package flagstest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/smlsr/toggle-sdk/sdks/go/flags"
	"github.com/open-feature/go-sdk/openfeature"
)

// EvalRecord captures one deterministic flag evaluation made against Provider.
type EvalRecord struct {
	FlagKey      string
	TargetingKey string
	Value        any
	DefaultValue any
	Found        bool
}

// Provider is a deterministic in-memory OpenFeature FeatureProvider for unit tests.
type Provider struct {
	mu      sync.RWMutex
	initial map[string]any
	values  map[string]any
	history []EvalRecord
}

// NewProvider returns a deterministic OpenFeature provider seeded with values.
func NewProvider(values map[string]any) *Provider {
	initCopy := make(map[string]any, len(values))
	valCopy := make(map[string]any, len(values))
	for k, v := range values {
		initCopy[k] = v
		valCopy[k] = v
	}
	return &Provider{
		initial: initCopy,
		values:  valCopy,
	}
}

// NewClient registers p on an isolated OpenFeature domain and returns a Client bound to it.
func NewClient(domain string, p *Provider) *openfeature.Client {
	_ = openfeature.SetNamedProviderAndWait(domain, p)
	return openfeature.NewClient(domain)
}

func (p *Provider) Metadata() openfeature.Metadata {
	return openfeature.Metadata{Name: "toggle-flagstest"}
}

func (p *Provider) Hooks() []openfeature.Hook {
	return nil
}

// Set overrides a flag value deterministically for subsequent evaluations.
func (p *Provider) Set(key string, value any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.values[key] = value
}

// Delete removes a flag override so evaluations fall back to the caller's code default.
func (p *Provider) Delete(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.values, key)
}

// Reset restores the initial flag map and clears evaluation history.
func (p *Provider) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.values = make(map[string]any, len(p.initial))
	for k, v := range p.initial {
		p.values[k] = v
	}
	p.history = nil
}

// History returns a copy of every evaluation recorded by this provider.
func (p *Provider) History() []EvalRecord {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]EvalRecord, len(p.history))
	copy(out, p.history)
	return out
}

func (p *Provider) lookup(flagKey string, defaultValue any, flatCtx openfeature.FlattenedContext) (any, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	tk, _ := flatCtx[openfeature.TargetingKey].(string)
	val, ok := p.values[flagKey]
	res := val
	if !ok {
		res = defaultValue
	}
	p.history = append(p.history, EvalRecord{
		FlagKey:      flagKey,
		TargetingKey: tk,
		Value:        res,
		DefaultValue: defaultValue,
		Found:        ok,
	})
	return val, ok
}

func (p *Provider) BooleanEvaluation(_ context.Context, flagKey string, defaultValue bool, flatCtx openfeature.FlattenedContext) openfeature.BoolResolutionDetail {
	val, ok := p.lookup(flagKey, defaultValue, flatCtx)
	if !ok {
		return openfeature.BoolResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				ResolutionError: openfeature.NewFlagNotFoundResolutionError(fmt.Sprintf("flag %q not set", flagKey)),
				Reason:          openfeature.DefaultReason,
			},
		}
	}
	b, castOK := val.(bool)
	if !castOK {
		return openfeature.BoolResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				ResolutionError: openfeature.NewTypeMismatchResolutionError("expected bool"),
				Reason:          openfeature.ErrorReason,
			},
		}
	}
	return openfeature.BoolResolutionDetail{
		Value: b,
		ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
			Variant: fmt.Sprintf("%t", b),
			Reason:  openfeature.StaticReason,
		},
	}
}

func (p *Provider) StringEvaluation(_ context.Context, flagKey string, defaultValue string, flatCtx openfeature.FlattenedContext) openfeature.StringResolutionDetail {
	val, ok := p.lookup(flagKey, defaultValue, flatCtx)
	if !ok {
		return openfeature.StringResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				ResolutionError: openfeature.NewFlagNotFoundResolutionError(fmt.Sprintf("flag %q not set", flagKey)),
				Reason:          openfeature.DefaultReason,
			},
		}
	}
	s, castOK := val.(string)
	if !castOK {
		return openfeature.StringResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				ResolutionError: openfeature.NewTypeMismatchResolutionError("expected string"),
				Reason:          openfeature.ErrorReason,
			},
		}
	}
	return openfeature.StringResolutionDetail{
		Value: s,
		ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
			Variant: s,
			Reason:  openfeature.StaticReason,
		},
	}
}

func (p *Provider) FloatEvaluation(_ context.Context, flagKey string, defaultValue float64, flatCtx openfeature.FlattenedContext) openfeature.FloatResolutionDetail {
	val, ok := p.lookup(flagKey, defaultValue, flatCtx)
	if !ok {
		return openfeature.FloatResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				ResolutionError: openfeature.NewFlagNotFoundResolutionError(fmt.Sprintf("flag %q not set", flagKey)),
				Reason:          openfeature.DefaultReason,
			},
		}
	}
	f, castOK := val.(float64)
	if !castOK {
		return openfeature.FloatResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				ResolutionError: openfeature.NewTypeMismatchResolutionError("expected float64"),
				Reason:          openfeature.ErrorReason,
			},
		}
	}
	return openfeature.FloatResolutionDetail{
		Value: f,
		ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
			Variant: fmt.Sprintf("%g", f),
			Reason:  openfeature.StaticReason,
		},
	}
}

func (p *Provider) IntEvaluation(_ context.Context, flagKey string, defaultValue int64, flatCtx openfeature.FlattenedContext) openfeature.IntResolutionDetail {
	val, ok := p.lookup(flagKey, defaultValue, flatCtx)
	if !ok {
		return openfeature.IntResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				ResolutionError: openfeature.NewFlagNotFoundResolutionError(fmt.Sprintf("flag %q not set", flagKey)),
				Reason:          openfeature.DefaultReason,
			},
		}
	}
	switch n := val.(type) {
	case int64:
		return openfeature.IntResolutionDetail{
			Value: n,
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				Variant: fmt.Sprintf("%d", n),
				Reason:  openfeature.StaticReason,
			},
		}
	case int:
		return openfeature.IntResolutionDetail{
			Value: int64(n),
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				Variant: fmt.Sprintf("%d", n),
				Reason:  openfeature.StaticReason,
			},
		}
	default:
		return openfeature.IntResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				ResolutionError: openfeature.NewTypeMismatchResolutionError("expected int64"),
				Reason:          openfeature.ErrorReason,
			},
		}
	}
}

func (p *Provider) ObjectEvaluation(_ context.Context, flagKey string, defaultValue any, flatCtx openfeature.FlattenedContext) openfeature.InterfaceResolutionDetail {
	val, ok := p.lookup(flagKey, defaultValue, flatCtx)
	if !ok {
		return openfeature.InterfaceResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
				ResolutionError: openfeature.NewFlagNotFoundResolutionError(fmt.Sprintf("flag %q not set", flagKey)),
				Reason:          openfeature.DefaultReason,
			},
		}
	}
	return openfeature.InterfaceResolutionDetail{
		Value: val,
		ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
			Variant: "object",
			Reason:  openfeature.StaticReason,
		},
	}
}

// AssertSnapshotContract verifies that an HTTP GET /v1/flags handler complies with
// Toggle Blueprint §12.4: JSON schema, ETag, 304 Not Modified on If-None-Match,
// Cache-Control: private, no-cache, Vary: Authorization, and X-Toggle-Version.
func AssertSnapshotContract(t *testing.T, handler http.Handler, makeReq func() *http.Request) flags.SnapshotResponse {
	t.Helper()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, makeReq())

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from snapshot handler, got %d: %s", rec.Code, rec.Body.String())
	}

	cc := rec.Header().Get("Cache-Control")
	if !strings.Contains(cc, "private") || !strings.Contains(cc, "no-cache") {
		t.Errorf("expected Cache-Control to include private, no-cache; got %q", cc)
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Authorization") {
		t.Errorf("expected Vary header to include Authorization; got %q", rec.Header().Get("Vary"))
	}
	ver := rec.Header().Get(flags.VersionHeader)
	if !flags.ValidateVersion(ver) {
		t.Errorf("expected valid 5-component %s header; got %q", flags.VersionHeader, ver)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatalf("expected non-empty ETag header")
	}

	var snap flags.SnapshotResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("invalid snapshot JSON: %v", err)
	}
	if snap.Flags == nil {
		t.Errorf("expected non-nil flags map in snapshot response")
	}
	if snap.PollAfterSeconds <= 0 {
		t.Errorf("expected positive pollAfterSeconds, got %d", snap.PollAfterSeconds)
	}

	// Verify 304 Not Modified when sending ETag back in If-None-Match.
	req304 := makeReq()
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	handler.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Errorf("expected 304 Not Modified for matching ETag %s, got %d", etag, rec304.Code)
	}

	return snap
}
