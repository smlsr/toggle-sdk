package flags

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestWatcherTelemetryCardinalityCapAndFlush(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var received []WatcherBatchPayload

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ingest/v1/watcher" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Toggle-SDK") == "" || r.Header.Get("X-Toggle-Service") != "billing-svc" {
			t.Errorf("missing watcher headers: sdk=%q svc=%q", r.Header.Get("X-Toggle-SDK"), r.Header.Get("X-Toggle-Service"))
		}
		var batch WatcherBatchPayload
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Errorf("decode batch: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, batch)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	wt := NewWatcherTelemetry(WatcherTelemetryConfig{
		Endpoint:    srv.URL + "/ingest/v1/watcher",
		APIKey:      "tgl_ing_test_key",
		ServiceName: "billing-svc",
		MaxUnknown:  5,
	})
	for i := 0; i < 8; i++ {
		wt.Record(fmt.Sprintf("unknown-key-%d", i), "boolean", "miss", "FLAG_NOT_FOUND")
	}
	wt.Record("known-flag", "string", "hit", "")

	if err := wt.Flush(ctx); err != nil {
		t.Fatalf("flush failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 {
		t.Fatalf("expected 1 batch, got %d", len(received))
	}
	var overflowCount int64
	var unknownBuckets int
	for _, ev := range received[0].Events {
		if ev.FlagKey == WatcherOverflowFlagKey {
			overflowCount += ev.Count
		} else if ev.Outcome == "miss" {
			unknownBuckets++
		}
	}
	if unknownBuckets != 5 {
		t.Fatalf("expected 5 distinct unknown buckets before cap, got %d", unknownBuckets)
	}
	if overflowCount != 3 {
		t.Fatalf("expected 3 overflow events in %s, got %d", WatcherOverflowFlagKey, overflowCount)
	}
}

func TestWatcherOfflineAndUnprovisionedZeroNetwork(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	rt := InitRuntime(ctx, "offline-app",
		WithEndpoint(srv.URL),
		WithAPIKey("tgl_sdk_key"),
		WithOffline(true),
		WithWatcherEndpoint(srv.URL+"/ingest/v1/watcher"),
	)
	defer rt.Shutdown(ctx)

	if rt.State() != StateOff {
		t.Fatalf("expected StateOff in offline mode, got %s", rt.State())
	}
	if err := rt.FlushWatcher(ctx); err != nil {
		t.Fatalf("unexpected flush error: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 network calls in offline mode, got %d", hits.Load())
	}
}

func TestWatcherLocalProviderCapturesTypedMissesAndOTelMetrics(t *testing.T) {
	ctx := context.Background()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer mp.Shutdown(ctx)

	var mu sync.Mutex
	var watcherBatches []WatcherBatchPayload

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/flags":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"existing-bool":{"variations":{"on":true,"off":false},"defaultRule":{"variation":"on"}}}`))
		case "/ingest/v1/watcher":
			var batch WatcherBatchPayload
			if err := json.NewDecoder(r.Body).Decode(&batch); err == nil {
				mu.Lock()
				watcherBatches = append(watcherBatches, batch)
				mu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rt := InitRuntime(ctx, "checkout-api",
		WithEndpoint(srv.URL+"/v1/flags"),
		WithAPIKey("tgl_sdk_local_test"),
		WithMode(ModeLocal),
		WithMeterProvider(mp),
		WithWatcherFlushInterval(time.Hour),
	)
	evalCtx := openfeature.NewEvaluationContext("user-123", nil)
	_, _ = rt.Client().BooleanValue(ctx, "existing-bool", false, evalCtx)
	_, _ = rt.Client().BooleanValue(ctx, "missing-bool", false, evalCtx)
	_, _ = rt.Client().StringValue(ctx, "missing-str", "default", evalCtx)
	_, _ = rt.Client().FloatValue(ctx, "missing-num", 1.5, evalCtx)
	_, _ = rt.Client().ObjectValue(ctx, "missing-obj", map[string]any{"a": 1}, evalCtx)
	_, _ = rt.Client().StringValue(ctx, "existing-bool", "fallback", evalCtx) // type mismatch

	if err := rt.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(watcherBatches) == 0 {
		t.Fatal("expected Shutdown to flush buffered watcher events to /ingest/v1/watcher")
	}
	kinds := map[string]string{}
	for _, b := range watcherBatches {
		for _, ev := range b.Events {
			kinds[ev.FlagKey+":"+ev.ValueKind] = ev.Outcome
		}
	}
	for k, want := range map[string]string{
		"existing-bool:boolean": "hit",
		"missing-bool:boolean":  "miss",
		"missing-str:string":    "miss",
		"missing-num:number":    "miss",
		"missing-obj:object":    "miss",
		"existing-bool:string":  "type_mismatch",
	} {
		if got := kinds[k]; got != want {
			t.Errorf("key %s outcome = %q, want %q (all=%v)", k, got, want, kinds)
		}
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	foundQueries, foundMisses := false, false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case MetricFlagQueries:
				foundQueries = true
			case MetricFlagMisses:
				foundMisses = true
			}
		}
	}
	if !foundQueries || !foundMisses {
		t.Fatalf("expected OTel counters %s and %s, got queries=%v misses=%v", MetricFlagQueries, MetricFlagMisses, foundQueries, foundMisses)
	}
}

func TestOFREPProviderSendsWatcherHeaders(t *testing.T) {
	ctx := context.Background()
	var seenKind, seenSDK, seenService string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusOK)
		case "/ofrep/v1/evaluate/flags/missing-flag":
			seenKind = r.Header.Get("X-Toggle-Value-Kind")
			seenSDK = r.Header.Get("X-Toggle-SDK")
			seenService = r.Header.Get("X-Toggle-Service")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"key":"missing-flag","errorCode":"FLAG_NOT_FOUND","errorDetails":"not found"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rt := InitRuntime(ctx, "edge-router",
		WithEndpoint(srv.URL),
		WithAPIKey("tgl_ofr_test"),
		WithMode(ModeOFREP),
	)
	defer rt.Shutdown(ctx)

	_, _ = rt.Client().StringValue(ctx, "missing-flag", "fallback", openfeature.NewEvaluationContext("user-1", nil))
	if seenKind != "string" || seenSDK == "" || seenService != "edge-router" {
		t.Fatalf("unexpected OFREP watcher headers: kind=%q sdk=%q service=%q", seenKind, seenSDK, seenService)
	}
}
