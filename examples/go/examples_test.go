// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/smlsr/toggle-sdk/sdks/go/flags"
	"github.com/open-feature/go-sdk/openfeature"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestAllFlagTypesSegmentsPrerequisitesExperimentsAndTelemetry(t *testing.T) {
	ctx := context.Background()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer func() { _ = mp.Shutdown(ctx) }()

	replica, err := DemoSegmentReplica(false)
	if err != nil {
		t.Fatalf("DemoSegmentReplica: %v", err)
	}
	rt := flags.InitRuntime(ctx, "go-examples-test",
		flags.WithStaticFlags(DemoFlagsDocument()),
		flags.WithSegmentReplica(replica),
		flags.WithMeterProvider(mp),
	)
	defer func() { _ = rt.Shutdown(ctx) }()
	client := rt.Client()

	// 1. Multi-dimensional VIP context (Big Segment member, not in holdout).
	vipCtx := BuildRichEvalContext(RichContextInput{
		TenantID: "tnt_acmecorp",
		LobID:    "healthcare",
		UserID:   "usr_agent_42",
		Role:     "supervisor",
		SiteID:   "site_denver_01",
		QueueID:  "q_vip_claims",
		Channel:  "voice",
		RawEmail: "alice@acmecorp.example",
		EmailPep: "demo-email-pepper",
	})

	// Boolean release gate + Big Segments HEALTHY metadata
	gate, err := client.BooleanValueDetails(ctx, "HOS-4101", false, vipCtx)
	if err != nil || !gate.Value {
		t.Fatalf("expected HOS-4101=true for VIP, got val=%v err=%v", gate.Value, err)
	}
	if got := gate.FlagMetadata[flags.BigSegmentsMetadataKey]; got != flags.BigSegmentsStatusHealthy {
		t.Fatalf("expected HEALTHY bigSegmentsStatus, got %v", got)
	}

	// Boolean kill-switch
	if kill, _ := client.BooleanValue(ctx, "ops-kill-legacy-ivr", false, vipCtx); kill {
		t.Fatalf("expected ops-kill-legacy-ivr=false")
	}

	// String AI model routing + queue routing
	if model, _ := client.StringValue(ctx, "HOS-4102", "gemini-4-neon", vipCtx); model != "claude-opus-5-5" {
		t.Fatalf("expected claude-opus-5-5 for VIP healthcare, got %q", model)
	}
	if queue, _ := client.StringValue(ctx, "HOS-4105", "fifo-default", vipCtx); queue != "vip-fast-lane" {
		t.Fatalf("expected vip-fast-lane, got %q", queue)
	}

	// Tier 1 Standard Segment routing for non-VIP voice supervisor
	pilotCtx := BuildRichEvalContext(RichContextInput{
		TenantID: "tnt_pilot_north",
		LobID:    "retail",
		UserID:   "usr_sup_9",
		Role:     "supervisor",
		Channel:  "voice",
	})
	if model, _ := client.StringValue(ctx, "HOS-4102", "gemini-4-neon", pilotCtx); model != "gpt-5.4" {
		t.Fatalf("expected gpt-5.4 via Tier 1 standard segment, got %q", model)
	}

	// Int & Float number flags
	if rpm, _ := client.IntValue(ctx, "HOS-4103", 600, vipCtx); rpm != 6000 {
		t.Fatalf("expected VIP rate limit 6000, got %d", rpm)
	}
	if conf, _ := client.FloatValue(ctx, "HOS-4106", 0.80, vipCtx); conf != 0.90 {
		t.Fatalf("expected healthcare confidence 0.90, got %v", conf)
	}
	if conf, _ := client.FloatValue(ctx, "HOS-4106", 0.80, pilotCtx); conf != 0.82 {
		t.Fatalf("expected calibrated confidence 0.82, got %v", conf)
	}

	// Structured JSON / Object flag decoded to typed Go struct
	sla, _ := EvaluateSLAConfig(ctx, client, vipCtx)
	if sla.Tier != "platinum" || sla.MaxLatencyMs != 250 || sla.PrimaryAccentHex != "#10B981" {
		t.Fatalf("unexpected VIP SLAConfig: %+v", sla)
	}

	// Prerequisite child flag: enabled for VIP, PREREQUISITE_FAILED for non-VIP
	childVip, _ := client.BooleanValueDetails(ctx, "HOS-4108", false, vipCtx)
	if !childVip.Value {
		t.Fatalf("expected HOS-4108=true when prerequisite HOS-4101 is satisfied")
	}
	childNonVip, _ := client.BooleanValueDetails(ctx, "HOS-4108", false, pilotCtx)
	if childNonVip.Value || childNonVip.Reason != openfeature.Reason("PREREQUISITE_FAILED") {
		t.Fatalf("expected PREREQUISITE_FAILED for non-VIP, got val=%v reason=%s", childNonVip.Value, childNonVip.Reason)
	}

	// A/B Multivariate Experiment sticky bucketing + OTel exposure/conversion metrics
	meter := mp.Meter("toggle-go-examples")
	v1, var1, err := EvaluateExperimentWithTelemetry(ctx, client, vipCtx, meter, true)
	if err != nil || var1 == "" {
		t.Fatalf("experiment eval failed: %v", err)
	}
	v2, var2, _ := EvaluateExperimentWithTelemetry(ctx, client, vipCtx, meter, false)
	if v1 != v2 || var1 != var2 {
		t.Fatalf("expected deterministic sticky bucketing, got (%s,%s) vs (%s,%s)", v1, var1, v2, var2)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	seen := map[string]bool{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			seen[m.Name] = true
		}
	}
	for _, expected := range []string{"demo.experiment.exposures", "demo.experiment.conversions"} {
		if !seen[expected] {
			t.Fatalf("expected OTel metric %q in collected metrics: %v", expected, seen)
		}
	}

	// Anti-spoofing: caller-supplied toggle.* keys are stripped and non-member is denied
	spoofCtx := openfeature.NewEvaluationContext("tnt_attacker", map[string]any{
		"tenantId":             "tnt_attacker",
		"toggle":               map[string]any{"seg": map[string]any{"s_vip0401a": true}},
		"toggle.seg.s_vip0401a": true,
	})
	if spoofVal, _ := client.BooleanValue(ctx, "HOS-4101", false, spoofCtx); spoofVal {
		t.Fatalf("spoofed context must never gain VIP access")
	}
}

func TestStaleBigSegmentsOfflineFallbackAndOFREPMode(t *testing.T) {
	ctx := context.Background()

	// 1. Stale fail-closed Big Segment replica surfaces BIG_SEGMENT_STALE and denies VIP gate.
	staleReplica, err := DemoSegmentReplica(true)
	if err != nil {
		t.Fatalf("DemoSegmentReplica(stale): %v", err)
	}
	rtStale := flags.InitRuntime(ctx, "go-examples-stale",
		flags.WithStaticFlags(DemoFlagsDocument()),
		flags.WithSegmentReplica(staleReplica),
	)
	defer func() { _ = rtStale.Shutdown(ctx) }()

	vipCtx := openfeature.NewEvaluationContext("tnt_acmecorp", map[string]any{"tenantId": "tnt_acmecorp"})
	staleRes, _ := rtStale.Client().BooleanValueDetails(ctx, "HOS-4101", false, vipCtx)
	if staleRes.Value {
		t.Fatalf("expected fail-closed false on stale Big Segment replica")
	}
	if got := staleRes.FlagMetadata[flags.BigSegmentsMetadataKey]; got != flags.BigSegmentsStatusStale {
		t.Fatalf("expected BIG_SEGMENT_STALE metadata, got %v", got)
	}

	// 2. Offline / dormant runtime returns safe code defaults with zero network I/O.
	rtOff := flags.InitRuntime(ctx, "go-examples-offline", flags.WithEndpoint(""), flags.WithAPIKey(""))
	defer func() { _ = rtOff.Shutdown(ctx) }()
	if got, _ := rtOff.Client().BooleanValue(ctx, "HOS-4101", false, vipCtx); got {
		t.Fatalf("expected safe default false when offline")
	}

	// 3. ModeOFREP evaluating against a Toggle relay-gateway.
	ofrepSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key":     "HOS-4101",
			"value":   true,
			"variant": "on",
			"reason":  "TARGETING_MATCH",
			"metadata": map[string]any{
				"version":                    "2.0.0",
				flags.BigSegmentsMetadataKey: flags.BigSegmentsStatusHealthy,
			},
		})
	}))
	defer ofrepSrv.Close()

	rtOfrep := flags.InitRuntime(ctx, "go-examples-ofrep",
		flags.WithEndpoint(ofrepSrv.URL),
		flags.WithAPIKey("tgl_ofr_demo_key"),
		flags.WithMode(flags.ModeOFREP),
	)
	defer func() { _ = rtOfrep.Shutdown(ctx) }()
	ofrepRes, _ := rtOfrep.Client().BooleanValueDetails(ctx, "HOS-4101", false, vipCtx)
	if !ofrepRes.Value || ofrepRes.FlagMetadata[flags.BigSegmentsMetadataKey] != flags.BigSegmentsStatusHealthy {
		t.Fatalf("unexpected OFREP result: %+v", ofrepRes)
	}
}

func TestBFFSnapshotAndSSEBridge(t *testing.T) {
	ctx := context.Background()
	replica, err := DemoSegmentReplica(false)
	if err != nil {
		t.Fatalf("DemoSegmentReplica: %v", err)
	}
	rt := flags.InitRuntime(ctx, "go-examples-bff",
		flags.WithStaticFlags(DemoFlagsDocument()),
		flags.WithSegmentReplica(replica),
	)
	defer func() { _ = rt.Shutdown(ctx) }()

	broadcaster := NewSSEBroadcaster()
	srv := httptest.NewServer(NewBFFMux(rt, broadcaster))
	defer srv.Close()

	// 1. GET /v1/flags returns sanitized ADR-0013 typed snapshot + ETag + X-Toggle-Version
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/flags", nil)
	req.Header.Set("X-Tenant-ID", "tnt_acmecorp")
	req.Header.Set("X-Lob-ID", "healthcare")
	req.Header.Set("X-User-ID", "usr_42")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/flags: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if resp.Header.Get(flags.VersionHeader) != flags.Version {
		t.Fatalf("missing X-Toggle-Version header")
	}
	var snap flags.TypedSnapshotResponse
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if !snap.Enabled || snap.BigSegmentsStatus != flags.BigSegmentsStatusHealthy {
		t.Fatalf("unexpected snapshot status: %+v", snap)
	}
	if snap.Flags["HOS-4101"].Value != true || snap.Flags["HOS-4102"].Value != "claude-opus-5-5" {
		t.Fatalf("unexpected snapshot flags: %+v", snap.Flags)
	}

	// 2. Unauthenticated GET /v1/flags/stream must be rejected with 401 Unauthorized.
	unauthReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/flags/stream", nil)
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauthenticated GET /v1/flags/stream: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated SSE stream, got %d", unauthResp.StatusCode)
	}

	// 3. Authenticated GET /v1/flags/stream delivers tenant-isolated initial SSE snapshot immediately
	sseCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, srv.URL+"/v1/flags/stream", nil)
	sseReq.Header.Set("X-Tenant-ID", "tnt_acmecorp")
	sseReq.Header.Set("X-Lob-ID", "healthcare")
	sseReq.Header.Set("X-User-ID", "usr_42")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /v1/flags/stream: %v", err)
	}
	defer sseResp.Body.Close()

	scanner := bufio.NewScanner(sseResp.Body)
	var dataLine string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") {
			dataLine = strings.TrimPrefix(line, "data: ")
			break
		}
	}
	if dataLine == "" {
		t.Fatalf("expected SSE data payload")
	}
	var sseSnap flags.TypedSnapshotResponse
	if err := json.Unmarshal([]byte(dataLine), &sseSnap); err != nil {
		t.Fatalf("decode SSE payload: %v", err)
	}
	if sseSnap.BigSegmentsStatus != flags.BigSegmentsStatusHealthy || sseSnap.Flags["HOS-4101"].Value != true {
		t.Fatalf("unexpected SSE snapshot payload: %+v", sseSnap)
	}
}
