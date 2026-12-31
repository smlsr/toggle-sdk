// SPDX-License-Identifier: MIT
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/smlsr/toggle-sdk/sdks/go/flags"
	"github.com/open-feature/go-sdk/openfeature"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// SLAConfig is a typed Go struct decoded from a structured JSON/Object feature flag.
type SLAConfig struct {
	Tier             string  `json:"tier"`
	MaxLatencyMs     int     `json:"maxLatencyMs"`
	FallbackModel    string  `json:"fallbackModel"`
	PrimaryAccentHex string  `json:"primaryAccentHex"`
	ConfidenceFloor  float64 `json:"confidenceFloor"`
}

// DefaultSLAConfig returns the schema-safe code fallback when Toggle is offline or degraded.
func DefaultSLAConfig() SLAConfig {
	return SLAConfig{
		Tier:             "standard",
		MaxLatencyMs:     1200,
		FallbackModel:    "gemini-4-neon",
		PrimaryAccentHex: "#4F46E5",
		ConfidenceFloor:  0.80,
	}
}

// RichContextInput demonstrates multi-dimensional targeting attributes across HOS/ADDI/Edge.
type RichContextInput struct {
	TenantID  string
	LobID     string
	UserID    string
	Role      string
	SiteID    string
	QueueID   string
	Channel   string
	RawEmail  string
	EmailPep  string
}

// BuildRichEvalContext creates a sanitized OpenFeature EvaluationContext with HMAC-hashed email.
func BuildRichEvalContext(in RichContextInput) openfeature.EvaluationContext {
	attrs := map[string]any{
		"tenantId": in.TenantID,
		"lobId":    in.LobID,
		"userId":   in.UserID,
		"role":     in.Role,
		"siteId":   in.SiteID,
		"queueId":  in.QueueID,
		"channel":  in.Channel,
	}
	if h, ok := flags.Hash(in.RawEmail, in.EmailPep); ok {
		attrs["emailHash"] = h
	}
	return openfeature.NewEvaluationContext(in.TenantID, attrs)
}

// DemoFlagsDocument returns a complete GOFF flag configuration exercising all 4 value types,
// kill-switches, A/B multivariate experiments, prerequisites, Tier 1 Standard Segments, and
// Tier 2 Big Segments (`toggle.seg.<slot>`).
func DemoFlagsDocument() flags.FlagDocument {
	raw, err := json.Marshal(map[string]any{
		// 1. Boolean release gate using Tier 2 Big Segment membership + exclusion (fail-closed on unknown)
		"HOS-4101": map[string]any{
			"variations": map[string]any{"off": false, "on": true},
			"targeting": []map[string]any{
				{
					"name":      "vip-cohort-not-holdout",
					"query":     "(toggle.seg.s_vip0401a eq true) and (toggle.seg.s_hld9900b eq false)",
					"variation": "on",
				},
			},
			"defaultRule": map[string]any{"variation": "off"},
			"version":     "2.0.0",
		},
		// 2. Boolean instant kill-switch (permanent ops flag)
		"ops-kill-legacy-ivr": map[string]any{
			"variations":  map[string]any{"allow": false, "kill": true},
			"defaultRule": map[string]any{"variation": "allow"},
			"version":     "1.0.0",
		},
		// 3. String flag: AI model routing using Tier 2 Big Segment + Tier 1 Standard Segment
		"HOS-4102": map[string]any{
			"variations": map[string]any{
				"flagship": "claude-opus-5-5",
				"balanced": "gpt-5.4",
				"fast":     "gemini-4-neon",
			},
			"targeting": []map[string]any{
				{
					"name":      "vip-healthcare-flagship",
					"query":     `(toggle.seg.s_vip0401a eq true) and (lobId eq "healthcare")`,
					"variation": "flagship",
				},
				{
					"name":      "tier1-standard-segment-voice-pilot",
					"query":     `((tenantId in ["tnt_pilot_north", "tnt_pilot_west"] or (channel eq "voice" and role eq "supervisor")) and not (tenantId in ["tnt_blocked"]))`,
					"variation": "balanced",
				},
			},
			"defaultRule": map[string]any{"variation": "fast"},
			"version":     "2.1.0",
		},
		// 4. String flag: queue routing strategy
		"HOS-4105": map[string]any{
			"variations": map[string]any{
				"skills":   "skills-based-v2",
				"priority": "vip-fast-lane",
				"fifo":     "fifo-default",
			},
			"targeting": []map[string]any{
				{
					"name":      "vip-voice-queue",
					"query":     `(toggle.seg.s_vip0401a eq true) and (queueId sw "q_vip_")`,
					"variation": "priority",
				},
				{
					"name":      "chat-skills-routing",
					"query":     `channel eq "chat"`,
					"variation": "skills",
				},
			},
			"defaultRule": map[string]any{"variation": "fifo"},
			"version":     "1.3.0",
		},
		// 5. Int number flag: dynamic per-tenant rate limit (requests/min)
		"HOS-4103": map[string]any{
			"variations": map[string]any{"standard": 600, "vip": 6000},
			"targeting": []map[string]any{
				{
					"name":      "vip-rate-limit",
					"query":     "(toggle.seg.s_vip0401a eq true)",
					"variation": "vip",
				},
			},
			"defaultRule": map[string]any{"variation": "standard"},
			"version":     "1.1.0",
		},
		// 6. Float number flag: NLU intent confidence threshold (0.82)
		"HOS-4106": map[string]any{
			"variations": map[string]any{"strict": 0.90, "calibrated": 0.82},
			"targeting": []map[string]any{
				{
					"name":      "healthcare-strict-confidence",
					"query":     `lobId eq "healthcare"`,
					"variation": "strict",
				},
			},
			"defaultRule": map[string]any{"variation": "calibrated"},
			"version":     "1.0.0",
		},
		// 7. Structured JSON / Object flag: multi-field SLA + UI theme payload
		"HOS-4104": map[string]any{
			"variations": map[string]any{
				"standard": map[string]any{
					"tier":             "standard",
					"maxLatencyMs":     1000,
					"fallbackModel":    "gemini-4-neon",
					"primaryAccentHex": "#4F46E5",
					"confidenceFloor":  0.82,
				},
				"platinum": map[string]any{
					"tier":             "platinum",
					"maxLatencyMs":     250,
					"fallbackModel":    "claude-opus-5-5",
					"primaryAccentHex": "#10B981",
					"confidenceFloor":  0.90,
				},
			},
			"targeting": []map[string]any{
				{
					"name":      "vip-platinum-sla",
					"query":     "(toggle.seg.s_vip0401a eq true)",
					"variation": "platinum",
				},
			},
			"defaultRule": map[string]any{"variation": "standard"},
			"version":     "3.0.0",
		},
		// 8. A/B/C multivariate experiment with deterministic sticky bucketing by userId
		"HOS-4107": map[string]any{
			"variations": map[string]any{
				"control": "classic-composer",
				"variant_a": "copilot-inline",
				"variant_b": "copilot-dock",
			},
			"bucketingKey": "userId",
			"defaultRule": map[string]any{
				"percentage": map[string]any{
					"control":   34,
					"variant_a": 33,
					"variant_b": 33,
				},
			},
			"version": "1.0.0",
		},
		// 9. Feature-graph prerequisite child flag (depends on master gate HOS-4101 == true)
		"HOS-4108": map[string]any{
			"variations":  map[string]any{"off": false, "on": true},
			"defaultRule": map[string]any{"variation": "on"},
			"metadata": map[string]any{
				"dependsOn": map[string]any{"HOS-4101": true},
			},
			"version": "1.0.0",
		},
	})
	if err != nil {
		panic(fmt.Sprintf("marshal demo flags: %v", err))
	}
	doc, err := flags.ParseFlagDocument(raw)
	if err != nil {
		panic(fmt.Sprintf("parse demo flags: %v", err))
	}
	return doc
}

// DemoSegmentReplica builds an in-memory Big Segment replica populated with VIP and holdout cohorts.
// Pass stale=true to simulate an expired replica triggering fail-closed + BIG_SEGMENT_STALE.
func DemoSegmentReplica(stale bool) (*flags.SegmentReplica, error) {
	const (
		projectKey = "hos"
		envKey     = "PROD"
		pepper     = "demo-pepper-v1"
	)
	vipTuple, ok := flags.CanonicalizeSubjectTuple([]string{"tenantId"}, map[string]string{"tenantId": "exact"}, map[string]any{"tenantId": "tnt_acmecorp"})
	if !ok {
		return nil, fmt.Errorf("failed to canonicalize vip tenant")
	}
	vipDigest := flags.ComputeBigSegmentDigest(pepper, projectKey, envKey, "vip-enterprise-tenants", vipTuple)

	holdoutTuple, ok := flags.CanonicalizeSubjectTuple([]string{"tenantId"}, map[string]string{"tenantId": "exact"}, map[string]any{"tenantId": "tnt_sanctioned"})
	if !ok {
		return nil, fmt.Errorf("failed to canonicalize holdout tenant")
	}
	holdoutDigest := flags.ComputeBigSegmentDigest(pepper, projectKey, envKey, "sanctioned-holdout", holdoutTuple)

	now := time.Now().UTC()
	replica := flags.NewSegmentReplica(flags.SegmentReplicaConfig{
		NowFn: func() time.Time { return now },
	})
	syncedAt := now
	if stale {
		syncedAt = now.Add(-10 * time.Minute)
	}
	replica.SetStaticSnapshot(projectKey, envKey, 42, syncedAt, []flags.StaticSegmentSeed{
		{
			Entry: flags.SegmentManifestEntry{
				SegmentKey:          "vip-enterprise-tenants",
				Slot:                "s_vip0401a",
				GenerationID:        "gen_vip_42",
				Mode:                flags.SegmentModeReplicated,
				StaleBehavior:       flags.StaleBehaviorFailClosed,
				MaxStalenessSeconds: 120,
				SubjectAttributes:   []string{"tenantId"},
				Normalizers:         map[string]string{"tenantId": flags.NormalizerExact},
				PepperKey:           pepper,
			},
			Digests: [][32]byte{vipDigest},
		},
		{
			Entry: flags.SegmentManifestEntry{
				SegmentKey:          "sanctioned-holdout",
				Slot:                "s_hld9900b",
				GenerationID:        "gen_hld_42",
				Mode:                flags.SegmentModeReplicated,
				StaleBehavior:       flags.StaleBehaviorFailClosed,
				MaxStalenessSeconds: 120,
				SubjectAttributes:   []string{"tenantId"},
				Normalizers:         map[string]string{"tenantId": flags.NormalizerExact},
				PepperKey:           pepper,
			},
			Digests: [][32]byte{holdoutDigest},
		},
	})
	return replica, nil
}

// EvaluateSLAConfig decodes the structured JSON/Object flag HOS-4104 into a typed Go struct
// with schema-safe fallback on missing or malformed payloads.
func EvaluateSLAConfig(ctx context.Context, client *openfeature.Client, evalCtx openfeature.EvaluationContext) (SLAConfig, openfeature.InterfaceEvaluationDetails) {
	fallback := DefaultSLAConfig()
	details, err := client.ObjectValueDetails(ctx, "HOS-4104", fallback, evalCtx)
	if err != nil || details.Value == nil {
		return fallback, details
	}
	raw, err := json.Marshal(details.Value)
	if err != nil {
		return fallback, details
	}
	var decoded SLAConfig
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded.Tier == "" {
		return fallback, details
	}
	return decoded, details
}

// EvaluateExperimentWithTelemetry evaluates multivariate experiment HOS-4107 and correlates
// bounded-cardinality OTel exposure and conversion counters (zero PII attributes).
func EvaluateExperimentWithTelemetry(
	ctx context.Context,
	client *openfeature.Client,
	evalCtx openfeature.EvaluationContext,
	meter metric.Meter,
	converted bool,
) (string, string, error) {
	details, err := client.StringValueDetails(ctx, "HOS-4107", "classic-composer", evalCtx)
	if err != nil {
		return "classic-composer", "", err
	}
	exposureCounter, err := meter.Int64Counter("demo.experiment.exposures")
	if err != nil {
		return details.Value, details.Variant, err
	}
	attrs := metric.WithAttributes(
		attribute.String("experiment.key", "HOS-4107"),
		attribute.String("experiment.variant", details.Variant),
		attribute.String("feature_flag.reason", string(details.Reason)),
	)
	exposureCounter.Add(ctx, 1, attrs)

	if converted {
		conversionCounter, cErr := meter.Int64Counter("demo.experiment.conversions")
		if cErr != nil {
			return details.Value, details.Variant, cErr
		}
		conversionCounter.Add(ctx, 1, attrs)
	}
	return details.Value, details.Variant, nil
}

// SSEBroadcaster fans out lightweight invalidation signals (never cross-tenant flag payloads)
// so each authenticated /v1/flags/stream subscriber re-evaluates strictly for its own verified claims.
type SSEBroadcaster struct {
	mu      sync.Mutex
	clients map[chan struct{}]struct{}
}

func NewSSEBroadcaster() *SSEBroadcaster {
	return &SSEBroadcaster{clients: make(map[chan struct{}]struct{})}
}

func (b *SSEBroadcaster) Notify() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.clients {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (b *SSEBroadcaster) Subscribe() (chan struct{}, func()) {
	ch := make(chan struct{}, 4)
	b.mu.Lock()
	b.clients[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.clients, ch)
		close(ch)
		b.mu.Unlock()
	}
}

// NewBFFMux creates an HTTP router exposing ADR-0013 GET /v1/flags and GET /v1/flags/stream (SSE)
// for @ttec/toggle-web browser clients.
func NewBFFMux(rt *flags.Runtime, broadcaster *SSEBroadcaster) *http.ServeMux {
	allowList := flags.TypedAllowList{
		{Key: "HOS-4101", Kind: flags.BFFFlagKindBoolean, DefaultValue: false},
		{Key: "HOS-4102", Kind: flags.BFFFlagKindString, DefaultValue: "gemini-4-neon"},
		{Key: "HOS-4103", Kind: flags.BFFFlagKindInt, DefaultValue: int64(600)},
		{Key: "HOS-4104", Kind: flags.BFFFlagKindObject, DefaultValue: DefaultSLAConfig()},
		{Key: "HOS-4107", Kind: flags.BFFFlagKindString, DefaultValue: "classic-composer"},
	}

	claimsFromReq := func(r *http.Request) (flags.Claims, bool) {
		tenantID := r.Header.Get("X-Tenant-ID")
		if tenantID == "" {
			return flags.Claims{}, false
		}
		return flags.Claims{
			Subject: tenantID,
			Scope: flags.HOSScope{
				TenantID: tenantID,
				LOBID:    r.Header.Get("X-Lob-ID"),
				UserID:   r.Header.Get("X-User-ID"),
				Role:     r.Header.Get("X-Role"),
			},
		}, true
	}

	mux := http.NewServeMux()
	mux.Handle("/v1/flags", flags.BFFSnapshotHandler(
		rt.Client(),
		claimsFromReq,
		allowList,
		flags.WithSnapshotPollAfter(30),
		flags.WithSnapshotEnabledFunc(rt.Enabled),
	))

	mux.HandleFunc("/v1/flags/stream", func(w http.ResponseWriter, r *http.Request) {
		claims, ok := claimsFromReq(r)
		if !ok || claims.Scope == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set(flags.VersionHeader, flags.Version)

		evalCtx := claims.Scope.EvalCtx()
		sendSnapshot := func() {
			snap := flags.EvaluateTypedBFFSnapshot(
				r.Context(),
				rt.Client(),
				evalCtx,
				allowList,
				flags.WithSnapshotPollAfter(30),
				flags.WithSnapshotEnabledFunc(rt.Enabled),
			)
			if raw, err := json.Marshal(snap); err == nil {
				_, _ = fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", raw)
				flusher.Flush()
			}
		}

		ch, unsub := broadcaster.Subscribe()
		defer unsub()

		// Push initial tenant-isolated snapshot immediately upon connect.
		sendSnapshot()

		for {
			select {
			case <-r.Context().Done():
				return
			case _, open := <-ch:
				if !open {
					return
				}
				// Re-evaluate strictly for this authenticated subscriber's verified claims.
				sendSnapshot()
			}
		}
	})

	return mux
}
