package flags_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	toggle "github.com/smlsr/toggle-sdk/sdks/go"
	"github.com/smlsr/toggle-sdk/sdks/go/flags"
	"github.com/open-feature/go-sdk/openfeature"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

const sampleADDIAndHOSFlagsJSON = `{
  "HOS-1001": {
    "variations": { "off": false, "on": true },
    "targeting": [
      {
        "name": "enterprise-tenants",
        "query": "tenantId in [\"tnt_acmecorp\", \"tnt_ttec_qa\"] and role eq \"admin\"",
        "variation": "on"
      }
    ],
    "defaultRule": { "variation": "off" },
    "version": "1.2.0"
  },
  "HOS-1002": {
    "variations": { "off": false, "on": true },
    "defaultRule": { "variation": "on" },
    "metadata": {
      "dependsOn": { "HOS-1001": true }
    },
    "version": "1.0.0"
  },
  "ADDI-2001": {
    "variations": { "control": "legacy-v1", "fast": "neural-v2" },
    "targeting": [
      {
        "name": "es-to-en-pilot",
        "query": "sourceLang eq \"es-MX\" and targetLang eq \"en-US\"",
        "variation": "fast"
      }
    ],
    "defaultRule": { "variation": "control" },
    "version": "2.1.0"
  },
  "ops-max-retries": {
    "variations": { "low": 2, "high": 5 },
    "defaultRule": { "variation": "high" }
  },
  "ops-timeout-ratio": {
    "variations": { "std": 1.5 },
    "defaultRule": { "variation": "std" }
  },
  "ops-config-obj": {
    "variations": { "v1": { "mode": "stream", "batch": 4 } },
    "defaultRule": { "variation": "v1" }
  }
}`

func TestVersionStandard(t *testing.T) {
	if !flags.ValidateVersion(flags.Version) {
		t.Fatalf("flags.Version %q does not match 5-component format", flags.Version)
	}
	if !toggle.ValidateVersion(toggle.Version) {
		t.Fatalf("toggle.Version %q does not match 5-component format", toggle.Version)
	}
	if flags.UserAgent() != "toggle-go/"+flags.Version {
		t.Fatalf("unexpected UserAgent %q (want %q)", flags.UserAgent(), "toggle-go/"+flags.Version)
	}
	if flags.ValidateVersion("1.0.0") || flags.ValidateVersion("1.0.0.1.ZZZZZZZ") {
		t.Fatalf("ValidateVersion accepted invalid versions")
	}
}

func TestDormancyMatrix(t *testing.T) {
	ctx := context.Background()

	// 1. Empty endpoint -> StateOff, no network, code defaults.
	rtOff := flags.InitRuntime(ctx, "test-dormant-empty", flags.WithEndpoint(""), flags.WithAPIKey(""))
	defer rtOff.Shutdown(ctx)
	if rtOff.State() != flags.StateOff || rtOff.Enabled() {
		t.Fatalf("expected StateOff, got %s", rtOff.State())
	}
	v, _ := rtOff.Client().BooleanValue(ctx, "HOS-1001", true, openfeature.NewEvaluationContext("tnt_1", nil))
	if !v {
		t.Fatalf("expected code default true when dormant")
	}

	// 2. Endpoint="disabled" -> StateOff.
	rtDisabled := flags.InitRuntime(ctx, "test-dormant-disabled", flags.WithEndpoint("disabled"), flags.WithAPIKey("tgl_sdk_dev_abc"))
	defer rtDisabled.Shutdown(ctx)
	if rtDisabled.State() != flags.StateOff {
		t.Fatalf("expected StateOff for disabled endpoint, got %s", rtDisabled.State())
	}

	// 3. Endpoint set without key -> StateOff + warning logged.
	var logBuf bytes.Buffer
	logger := slog.New(flags.NewCloudLoggingHandler(&logBuf, slog.LevelDebug))
	rtNoKey := flags.InitRuntime(ctx, "test-dormant-nokey",
		flags.WithEndpoint("http://127.0.0.1:1"),
		flags.WithAPIKey(""),
		flags.WithLogger(logger),
	)
	defer rtNoKey.Shutdown(ctx)
	if rtNoKey.State() != flags.StateOff {
		t.Fatalf("expected StateOff when key missing, got %s", rtNoKey.State())
	}
	if !strings.Contains(logBuf.String(), `"severity":"WARNING"`) {
		t.Fatalf("expected WARNING Cloud Logging JSON entry, got: %s", logBuf.String())
	}

	// 4. FEATURE_FLAGS_ENABLED=false wins even with static flags.
	doc, err := flags.ParseFlagDocument([]byte(sampleADDIAndHOSFlagsJSON))
	if err != nil {
		t.Fatalf("parse doc: %v", err)
	}
	rtKill := flags.InitRuntime(ctx, "test-kill-switch",
		flags.WithStaticFlags(doc),
		flags.WithFeatureFlagsEnabled(false),
	)
	defer rtKill.Shutdown(ctx)
	if rtKill.State() != flags.StateOff {
		t.Fatalf("expected StateOff when kill switch false, got %s", rtKill.State())
	}
}

func TestScopesAndHMACPepper(t *testing.T) {
	hos := flags.HOSScope{
		TenantID:    "tnt_acmecorp",
		SubTenantID: "sub_01",
		LOBID:       "lob_voice",
		ProjectID:   "proj_1",
		UserID:      "usr_42",
		Role:        "admin",
		Service:     "hos-admin",
		AppVersion:  "2.4.0",
		ActorID:     "ops_impersonator",
	}
	hosCtx := hos.EvalCtx()
	if hosCtx.TargetingKey() != "tnt_acmecorp" {
		t.Fatalf("unexpected HOS targetingKey: %q", hosCtx.TargetingKey())
	}
	if hosCtx.Attribute("role") != "admin" {
		t.Fatalf("expected role=admin")
	}
	if hosCtx.Attribute("actorId") != nil {
		t.Fatalf("ActorID must never be placed in evaluation context")
	}

	// ADDI with pepper hashes directoryTN to 16 lowercase hex chars, never raw.
	addi := flags.ADDIScope{
		TenantID:    "tnt_addi_1",
		DirectoryTN: "+15551234567",
		Pepper:      "env-pepper-secret",
		SourceLang:  "es-MX",
		TargetLang:  "en-US",
		Service:     "addi-xserver",
	}
	addiCtx := addi.EvalCtx()
	hashVal, ok := addiCtx.Attribute("directoryTnHash").(string)
	if !ok || len(hashVal) != 16 {
		t.Fatalf("expected 16-char hex directoryTnHash, got %q", hashVal)
	}
	if strings.Contains(hashVal, "5551234567") || addiCtx.Attribute("directoryTN") != nil {
		t.Fatalf("raw DirectoryTN leaked into evaluation context")
	}

	// ADDI without pepper omits directoryTnHash and signals MissingPepper().
	addiNoPepper := flags.ADDIScope{
		TenantID:    "tnt_addi_1",
		DirectoryTN: "+15551234567",
		Pepper:      "",
	}
	if !addiNoPepper.MissingPepper() {
		t.Fatalf("expected MissingPepper() true")
	}
	if addiNoPepper.EvalCtx().Attribute("directoryTnHash") != nil {
		t.Fatalf("expected directoryTnHash omitted when pepper is empty")
	}

	// EdgeScope & ProjectScope.
	edge := flags.EdgeScope{TenantID: "tnt_edge", SiteID: "site_denver"}
	if edge.EvalCtx().Attribute("siteId") != "site_denver" {
		t.Fatalf("expected siteId=site_denver")
	}
	proj := flags.ProjectScope{
		Project:      "billing",
		Key:          "org_9",
		Attributes:   map[string]any{"tier": "enterprise", "empty": "  "},
		SensitiveRaw: map[string]string{"account": "acct-999"},
		Pepper:       "pep",
	}
	pCtx := proj.EvalCtx()
	if pCtx.Attribute("tier") != "enterprise" || pCtx.Attribute("empty") != nil {
		t.Fatalf("unexpected ProjectScope attributes")
	}
	if acctHash, ok := pCtx.Attribute("accountHash").(string); !ok || len(acctHash) != 16 {
		t.Fatalf("expected 16-char accountHash, got %v", pCtx.Attribute("accountHash"))
	}
}

func TestLocalProviderEvaluationPrerequisitesAndOTelMetrics(t *testing.T) {
	ctx := context.Background()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer mp.Shutdown(ctx)

	doc, err := flags.ParseFlagDocument([]byte(sampleADDIAndHOSFlagsJSON))
	if err != nil {
		t.Fatalf("parse doc: %v", err)
	}

	rt := flags.InitRuntime(ctx, "test-local-eval",
		flags.WithStaticFlags(doc),
		flags.WithFlagSet("hos-admin"),
		flags.WithMeterProvider(mp),
	)
	defer rt.Shutdown(ctx)

	if rt.State() != flags.StateOn || !rt.Enabled() {
		t.Fatalf("expected StateOn, got %s", rt.State())
	}

	// Matching enterprise admin satisfies HOS-1001 and therefore prerequisite for HOS-1002.
	adminScope := flags.HOSScope{TenantID: "tnt_acmecorp", Role: "admin", Service: "hos-admin"}
	val1, err := rt.Client().BooleanValue(ctx, "HOS-1001", false, adminScope.EvalCtx())
	if err != nil || !val1 {
		t.Fatalf("expected HOS-1001=true, got %v err=%v", val1, err)
	}
	val2, err := rt.Client().BooleanValue(ctx, "HOS-1002", false, adminScope.EvalCtx())
	if err != nil || !val2 {
		t.Fatalf("expected HOS-1002=true when prerequisite met, got %v err=%v", val2, err)
	}

	// Non-admin fails HOS-1001, so HOS-1002 must return code default with PREREQUISITE_FAILED.
	viewerScope := flags.HOSScope{TenantID: "tnt_globex", Role: "viewer"}
	details2, _ := rt.Client().BooleanValueDetails(ctx, "HOS-1002", false, viewerScope.EvalCtx())
	if details2.Value || details2.Reason != openfeature.Reason("PREREQUISITE_FAILED") {
		t.Fatalf("expected PREREQUISITE_FAILED and false, got val=%v reason=%s", details2.Value, details2.Reason)
	}

	// String, Int, Float, Object evaluations.
	addiScope := flags.ADDIScope{TenantID: "tnt_addi", SourceLang: "es-MX", TargetLang: "en-US"}
	sVal, err := rt.Client().StringValue(ctx, "ADDI-2001", "fallback", addiScope.EvalCtx())
	if err != nil || sVal != "neural-v2" {
		t.Fatalf("expected ADDI-2001=neural-v2, got %q err=%v", sVal, err)
	}
	iVal, err := rt.Client().IntValue(ctx, "ops-max-retries", 1, addiScope.EvalCtx())
	if err != nil || iVal != 5 {
		t.Fatalf("expected ops-max-retries=5, got %d err=%v", iVal, err)
	}
	fVal, err := rt.Client().FloatValue(ctx, "ops-timeout-ratio", 0.5, addiScope.EvalCtx())
	if err != nil || fVal != 1.5 {
		t.Fatalf("expected ops-timeout-ratio=1.5, got %v err=%v", fVal, err)
	}
	oVal, err := rt.Client().ObjectValue(ctx, "ops-config-obj", nil, addiScope.EvalCtx())
	if err != nil || oVal == nil {
		t.Fatalf("expected ops-config-obj non-nil, got %v err=%v", oVal, err)
	}

	// Empty targeting key returns code default.
	emptyVal, _ := rt.Client().BooleanValue(ctx, "HOS-1001", false, openfeature.NewEvaluationContext("", nil))
	if emptyVal {
		t.Fatalf("expected default false for empty targetingKey")
	}

	// Verify OTel metrics recorded with zero PII attributes.
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	foundCounter := false
	foundHist := false
	foundState := false
	for _, sm := range rm.ScopeMetrics {
		if sm.Scope.Version != flags.Version {
			t.Errorf("expected instrumentation scope version %q, got %q", flags.Version, sm.Scope.Version)
		}
		for _, m := range sm.Metrics {
			switch m.Name {
			case flags.MetricEvaluations:
				foundCounter = true
				sum := m.Data.(metricdata.Sum[int64])
				for _, dp := range sum.DataPoints {
					for _, kv := range dp.Attributes.ToSlice() {
						k := string(kv.Key)
						if k == "targetingKey" || k == "tenantId" || k == "userId" || k == "directoryTnHash" || k == "feature_flag.value" {
							t.Fatalf("forbidden PII/value attribute %q emitted in OTel metrics", k)
						}
					}
				}
			case flags.MetricEvaluationDuration:
				foundHist = true
			case flags.MetricProviderState:
				foundState = true
			}
		}
	}
	if !foundCounter || !foundHist || !foundState {
		t.Fatalf("missing OTel metrics: counter=%v hist=%v state=%v", foundCounter, foundHist, foundState)
	}
}

func TestDegradedRecoveryAndETagPolling(t *testing.T) {
	ctx := context.Background()
	var healthy atomic.Bool
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !healthy.Load() {
			http.Error(w, "relay starting", http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("If-None-Match") == `"rev-1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"rev-1"`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(sampleADDIAndHOSFlagsJSON))
	}))
	defer srv.Close()

	rt := flags.InitRuntime(ctx, "test-recovery",
		flags.WithEndpoint(srv.URL),
		flags.WithAPIKey("tgl_sdk_dev_123456"),
		flags.WithMode(flags.ModeLocal),
		flags.WithRetryBackoff(20*time.Millisecond, 50*time.Millisecond),
		flags.WithPollInterval(30*time.Millisecond),
	)
	defer rt.Shutdown(ctx)

	if rt.State() != flags.StateDegraded {
		t.Fatalf("expected StateDegraded while server returns 503, got %s", rt.State())
	}

	healthy.Store(true)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && rt.State() != flags.StateOn {
		time.Sleep(15 * time.Millisecond)
	}
	if rt.State() != flags.StateOn {
		t.Fatalf("expected provider to recover to StateOn, got %s", rt.State())
	}

	val, err := rt.Client().BooleanValue(ctx, "HOS-1001", false, flags.HOSScope{TenantID: "tnt_acmecorp", Role: "admin"}.EvalCtx())
	if err != nil || !val {
		t.Fatalf("expected HOS-1001=true after recovery, got %v err=%v", val, err)
	}
}

func TestOFREPProviderSingleAndBulk(t *testing.T) {
	ctx := context.Background()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("X-API-Key") != "tgl_ofr_dev_key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/ofrep/v1/evaluate/flags" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"flags": []map[string]any{
					{"key": "HOS-1001", "value": true, "variant": "on", "reason": "TARGETING_MATCH"},
				},
			})
			return
		}
		if r.URL.Path == "/ofrep/v1/evaluate/flags/HOS-1001" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key":      "HOS-1001",
				"value":    true,
				"variant":  "on",
				"reason":   "TARGETING_MATCH",
				"metadata": map[string]any{"version": "1.2.0"},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key":       "missing",
			"errorCode": "FLAG_NOT_FOUND",
		})
	}))
	defer srv.Close()

	rt := flags.InitRuntime(ctx, "test-ofrep",
		flags.WithEndpoint(srv.URL),
		flags.WithAPIKey("tgl_ofr_dev_key"),
		flags.WithMode(flags.ModeOFREP),
	)
	defer rt.Shutdown(ctx)

	if rt.State() != flags.StateOn {
		t.Fatalf("expected StateOn for reachable OFREP server, got %s", rt.State())
	}

	evalCtx := flags.HOSScope{TenantID: "tnt_acmecorp"}.EvalCtx()
	v, err := rt.Client().BooleanValue(ctx, "HOS-1001", false, evalCtx)
	if err != nil || !v {
		t.Fatalf("expected OFREP HOS-1001=true, got %v err=%v", v, err)
	}

	missing, _ := rt.Client().BooleanValue(ctx, "UNKNOWN-999", false, evalCtx)
	if missing {
		t.Fatalf("expected fallback default false for unknown flag")
	}

	direct := flags.NewOFREPProvider(flags.OFREPProviderConfig{Endpoint: srv.URL, APIKey: "tgl_ofr_dev_key"})
	bulk, err := direct.EvaluateBulk(ctx, openfeature.FlattenedContext{"targetingKey": "tnt_acmecorp"})
	if err != nil || !bulk["HOS-1001"].Value.(bool) {
		t.Fatalf("expected bulk HOS-1001=true, got %+v err=%v", bulk, err)
	}
}

func TestScopeMiddlewareAndSnapshotRateLimit(t *testing.T) {
	ctx := context.Background()
	doc, err := flags.ParseFlagDocument([]byte(sampleADDIAndHOSFlagsJSON))
	if err != nil {
		t.Fatalf("parse doc: %v", err)
	}
	rt := flags.InitRuntime(ctx, "test-middleware", flags.WithStaticFlags(doc))
	defer rt.Shutdown(ctx)

	extract := func(r *http.Request) (flags.Claims, bool) {
		if r.Header.Get("Authorization") != "Bearer valid" {
			return flags.Claims{}, false
		}
		return flags.Claims{
			Subject: "usr_42",
			Scope:   flags.HOSScope{TenantID: "tnt_acmecorp", Role: "admin"},
		}, true
	}

	mw := flags.ScopeMiddleware(extract)
	snapHandler := mw(flags.SnapshotHandler(
		rt.Client(),
		extract,
		flags.AllowList{
			{Key: "HOS-1001", DefaultValue: false},
			{Key: "HOS-1002", DefaultValue: false},
		},
		flags.WithSnapshotRateLimit(2),
		flags.WithSnapshotEnabledFunc(rt.Enabled),
	))

	// Unauthenticated request -> 401.
	recUnauth := httptest.NewRecorder()
	snapHandler.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/v1/flags", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without valid auth, got %d", recUnauth.Code)
	}

	// Authenticated request #1 -> 200 with flags=true and X-Toggle-Version.
	req1 := httptest.NewRequest(http.MethodGet, "/v1/flags", nil)
	req1.Header.Set("Authorization", "Bearer valid")
	req1.Header.Set("x-playwright-run-id", "run-123")
	req1.Header.Set("x-playwright-test-id", "test-456")
	rec1 := httptest.NewRecorder()
	snapHandler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec1.Code)
	}
	var snap flags.SnapshotResponse
	if err := json.Unmarshal(rec1.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if !snap.Enabled || !snap.Flags["HOS-1001"] || !snap.Flags["HOS-1002"] {
		t.Fatalf("unexpected snapshot payload: %+v", snap)
	}

	// Request #2 with If-None-Match -> 304.
	req2 := httptest.NewRequest(http.MethodGet, "/v1/flags", nil)
	req2.Header.Set("Authorization", "Bearer valid")
	req2.Header.Set("If-None-Match", rec1.Header().Get("ETag"))
	rec2 := httptest.NewRecorder()
	snapHandler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", rec2.Code)
	}

	// Request #3 exceeds rate limit of 2/min -> 429.
	req3 := httptest.NewRequest(http.MethodGet, "/v1/flags", nil)
	req3.Header.Set("Authorization", "Bearer valid")
	rec3 := httptest.NewRecorder()
	snapHandler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after exceeding rate limit, got %d", rec3.Code)
	}
}

func TestUnprovisionedZeroNetworkAndBootstrapTimeout(t *testing.T) {
	ctx := context.Background()

	var networkHits atomic.Int32
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		networkHits.Add(1)
		select {
		case <-r.Context().Done():
			return
		case <-time.After(3 * time.Second):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(sampleADDIAndHOSFlagsJSON))
		}
	}))
	defer slowSrv.Close()

	// 1. TOGGLE_ENABLED=false short-circuits before any network I/O or warnings.
	t.Setenv("TOGGLE_ENABLED", "false")
	t.Setenv("TOGGLE_RELAY_URL", slowSrv.URL)
	t.Setenv("TOGGLE_SERVER_SDK_KEY", "tgl_sdk_dev_abc")
	var logBuf bytes.Buffer
	logger := slog.New(flags.NewCloudLoggingHandler(&logBuf, slog.LevelDebug))
	rtDisabled := flags.InitRuntime(ctx, "test-env-disabled", flags.WithLogger(logger))
	defer rtDisabled.Shutdown(ctx)

	if rtDisabled.State() != flags.StateOff {
		t.Fatalf("expected StateOff when TOGGLE_ENABLED=false, got %s", rtDisabled.State())
	}
	if networkHits.Load() != 0 {
		t.Fatalf("expected 0 network calls when TOGGLE_ENABLED=false, got %d", networkHits.Load())
	}
	if logBuf.Len() != 0 {
		t.Fatalf("expected 0 log output in unprovisioned/disabled mode, got: %s", logBuf.String())
	}
	val, err := rtDisabled.Client().BooleanValue(ctx, "demo.api.toggle-live-check", false, openfeature.NewEvaluationContext("tnt_1", nil))
	if err != nil || val {
		t.Fatalf("expected safe default false, got %v err=%v", val, err)
	}

	// 2. Hanging relay respects bootstrap timeout and degrades without blocking startup.
	t.Setenv("TOGGLE_ENABLED", "true")
	t.Setenv("TOGGLE_BOOTSTRAP_TIMEOUT_MS", "50")
	start := time.Now()
	rtTimeout := flags.InitRuntime(ctx, "test-bootstrap-timeout",
		flags.WithRetryBackoff(10*time.Second, 30*time.Second),
		flags.WithLogger(logger),
	)
	elapsed := time.Since(start)
	defer rtTimeout.Shutdown(ctx)

	if rtTimeout.State() != flags.StateDegraded {
		t.Fatalf("expected StateDegraded after bootstrap timeout, got %s", rtTimeout.State())
	}
	if elapsed > 1*time.Second {
		t.Fatalf("InitRuntime blocked for %s despite 50ms bootstrap timeout", elapsed)
	}
	fallback, err := rtTimeout.Client().BooleanValue(ctx, "demo.api.toggle-live-check", false, openfeature.NewEvaluationContext("tnt_1", nil))
	if err != nil || fallback {
		t.Fatalf("expected safe default false when degraded, got %v err=%v", fallback, err)
	}

	// 3. Direct OFREPProvider with empty endpoint makes zero network calls.
	directOff := flags.NewOFREPProvider(flags.OFREPProviderConfig{Endpoint: "", APIKey: ""})
	det := directOff.BooleanEvaluation(ctx, "demo.api.toggle-live-check", true, openfeature.FlattenedContext{"targetingKey": "tnt_1"})
	if !det.Value || det.Reason != openfeature.DefaultReason {
		t.Fatalf("expected default true with DefaultReason, got %+v", det)
	}
}
