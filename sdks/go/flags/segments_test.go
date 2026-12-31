package flags_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smlsr/toggle-sdk/sdks/go/flags"
	"github.com/open-feature/go-sdk/openfeature"
	"github.com/thomaspoignant/go-feature-flag/modules/core/ffcontext"
	goffflag "github.com/thomaspoignant/go-feature-flag/modules/core/flag"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestSanitizeEvaluationContextAndAntiSpoofingMetrics(t *testing.T) {
	ctx := context.Background()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer mp.Shutdown(ctx)

	orig := openfeature.FlattenedContext{
		openfeature.TargetingKey:        "tnt_attacker",
		"tenantId":                      "tnt_attacker",
		"toggle":                        map[string]any{"seg": map[string]any{"s_vip0401a": true}},
		"toggle.seg.s_vip0401a":         true,
		"gofeatureflag.currentDateTime": "2030-01-01T00:00:00Z",
		"gofeatureflag":                 map[string]any{"currentDateTime": "2030-01-01T00:00:00Z", "keep": "ok"},
	}

	cleaned, stripped := flags.SanitizeEvaluationContext(orig)
	if stripped != 4 {
		t.Fatalf("expected 4 stripped reserved entries, got %d", stripped)
	}
	if _, exists := cleaned["toggle"]; exists {
		t.Fatalf("toggle namespace was not stripped")
	}
	if _, exists := cleaned["toggle.seg.s_vip0401a"]; exists {
		t.Fatalf("flat toggle.* key was not stripped")
	}
	if _, exists := cleaned["gofeatureflag.currentDateTime"]; exists {
		t.Fatalf("flat gofeatureflag.currentDateTime was not stripped")
	}
	goffNested, ok := cleaned["gofeatureflag"].(map[string]any)
	if !ok || goffNested["keep"] != "ok" {
		t.Fatalf("expected non-reserved gofeatureflag fields preserved, got %#v", cleaned["gofeatureflag"])
	}
	if _, hasDT := goffNested["currentDateTime"]; hasDT {
		t.Fatalf("nested gofeatureflag.currentDateTime was not stripped")
	}
	// Ensure caller map was never mutated.
	if _, exists := orig["toggle"]; !exists {
		t.Fatalf("caller FlattenedContext was mutated")
	}

	// Verify OFREPProvider strips spoofed keys before transmitting over HTTP and records metric.
	var receivedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&receivedBody)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key":      "vip-feature",
			"value":    false,
			"variant":  "off",
			"reason":   "STATIC",
			"metadata": map[string]any{"toggleBigSegmentsStatus": "HEALTHY"},
		})
	}))
	defer srv.Close()

	metrics, err := flags.NewMetrics(mp, "hos-ofrep")
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}
	ofrep := flags.NewOFREPProvider(flags.OFREPProviderConfig{
		Endpoint: srv.URL,
		APIKey:   "tgl_sdk_test",
		Metrics:  metrics,
	})
	det := ofrep.BooleanEvaluation(ctx, "vip-feature", false, orig)
	if det.Value {
		t.Fatalf("expected spoofed OFREP evaluation to return false")
	}
	if det.FlagMetadata[flags.BigSegmentsMetadataKey] != flags.BigSegmentsStatusHealthy {
		t.Fatalf("expected toggle.bigSegmentsStatus=HEALTHY in OFREP metadata, got %#v", det.FlagMetadata)
	}
	sentCtx, _ := receivedBody["context"].(map[string]any)
	if _, has := sentCtx["toggle"]; has {
		t.Fatalf("OFREP leaked caller toggle namespace: %#v", sentCtx)
	}
	if _, has := sentCtx["toggle.seg.s_vip0401a"]; has {
		t.Fatalf("OFREP leaked caller toggle.* key: %#v", sentCtx)
	}
	if _, has := sentCtx["gofeatureflag.currentDateTime"]; has {
		t.Fatalf("OFREP leaked caller gofeatureflag.currentDateTime: %#v", sentCtx)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	foundSpoof := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == flags.MetricSegmentsSpoofStripped {
				sum := m.Data.(metricdata.Sum[int64])
				for _, dp := range sum.DataPoints {
					if dp.Value == 4 {
						foundSpoof = true
					}
				}
			}
		}
	}
	if !foundSpoof {
		t.Fatalf("expected %s metric with value 4", flags.MetricSegmentsSpoofStripped)
	}
}

func TestBigSegmentReplicaManifestZstdDeltaSSEL2CacheAndLookup(t *testing.T) {
	ctx := context.Background()
	pepper := "prod-pepper-xyz"
	project := "hos"
	env := "PROD"

	vip1Canon, ok := flags.CanonicalizeSubjectTuple([]string{"tenantId"}, map[string]string{"tenantId": "exact"}, map[string]any{"tenantId": "tnt_vip_1"})
	if !ok {
		t.Fatalf("canonicalize vip1 failed")
	}
	vip2Canon, _ := flags.CanonicalizeSubjectTuple([]string{"tenantId"}, map[string]string{"tenantId": "exact"}, map[string]any{"tenantId": "tnt_vip_2"})
	vip1Digest := flags.ComputeBigSegmentDigest(pepper, project, env, "vip-tenants", vip1Canon)
	vip2Digest := flags.ComputeBigSegmentDigest(pepper, project, env, "vip-tenants", vip2Canon)

	zstdChunk, err := flags.EncodeSortedDigestsZstd([][32]byte{vip1Digest})
	if err != nil {
		t.Fatalf("EncodeSortedDigestsZstd: %v", err)
	}
	chunkSum := sha256.Sum256(zstdChunk)

	// Lookup-mode segment with negative-only Bloom filter.
	lkpMemberCanon, _ := flags.CanonicalizeSubjectTuple([]string{"userId"}, map[string]string{"userId": "lowercase_trim"}, map[string]any{"userId": "User_Beta"})
	lkpMemberDigest := flags.ComputeBigSegmentDigest(pepper, project, env, "mega-beta-users", lkpMemberCanon)
	bf := flags.NewBloomFilter(1024, 7)
	bf.AddDigest(lkpMemberDigest)
	bloomB64 := base64.StdEncoding.EncodeToString(bf.Bytes())

	var epoch atomic.Int64
	epoch.Store(10)
	var lookupCalls atomic.Int32
	sseNotify := make(chan int64, 4)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/relay/v1/segments/manifest":
			etag := fmt.Sprintf(`"ep-%d"`, epoch.Load())
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(flags.SegmentManifest{
				ProjectKey: project,
				EnvKey:     env,
				Epoch:      epoch.Load(),
				Segments: []flags.SegmentManifestEntry{
					{
						SegmentKey:          "vip-tenants",
						Slot:                "s_vip00001",
						GenerationID:        "gen_10",
						Mode:                flags.SegmentModeReplicated,
						StaleBehavior:       flags.StaleBehaviorFailClosed,
						MaxStalenessSeconds: 60,
						SubjectAttributes:   []string{"tenantId"},
						Normalizers:         map[string]string{"tenantId": "exact"},
						PepperKey:           pepper,
						Chunks: []flags.SegmentChunkMeta{
							{Index: 0, SHA256: hex.EncodeToString(chunkSum[:])},
						},
					},
					{
						SegmentKey:          "mega-beta-users",
						Slot:                "s_bet00002",
						GenerationID:        "gen_b1",
						Mode:                flags.SegmentModeLookup,
						StaleBehavior:       flags.StaleBehaviorFailClosed,
						MaxStalenessSeconds: 60,
						SubjectAttributes:   []string{"userId"},
						Normalizers:         map[string]string{"userId": "lowercase_trim"},
						PepperKey:           pepper,
						Bloom: &flags.SegmentBloomMeta{
							BitsBase64: bloomB64,
							NumBits:    bf.NumBits(),
							NumHashes:  bf.NumHashes(),
						},
					},
				},
			})
		case r.URL.Path == "/relay/v1/segments/snapshot/vip-tenants/gen_10/chunk/0":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(zstdChunk)
		case r.URL.Path == "/relay/v1/segments/delta":
			if epoch.Load() == 10 {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(flags.SegmentDeltaResponse{
				Epoch: epoch.Load(),
				Segments: []flags.SegmentDeltaEntry{
					{
						SegmentKey:   "vip-tenants",
						GenerationID: "gen_11",
						Added:        []string{hex.EncodeToString(vip2Digest[:])},
						Removed:      []string{hex.EncodeToString(vip1Digest[:])},
					},
				},
			})
		case r.URL.Path == "/relay/v1/segments/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			if flusher != nil {
				flusher.Flush()
			}
			for {
				select {
				case <-r.Context().Done():
					return
				case nextEp := <-sseNotify:
					_, _ = fmt.Fprintf(w, "event: segment-update\ndata: {\"epoch\":%d}\n\n", nextEp)
					if flusher != nil {
						flusher.Flush()
					}
				}
			}
		case r.URL.Path == "/relay/v1/segments/lookup":
			lookupCalls.Add(1)
			var req flags.SegmentLookupRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			isMember := strings.EqualFold(req.DigestHex, hex.EncodeToString(lkpMemberDigest[:]))
			_ = json.NewEncoder(w).Encode(flags.SegmentLookupResponse{
				Member:     isMember,
				TTLSeconds: 60,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer mp.Shutdown(ctx)
	metrics, _ := flags.NewMetrics(mp, "hos-bigseg")

	cacheDir := filepath.Join(t.TempDir(), "seg-cache")
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	var currentTime atomic.Value
	currentTime.Store(now)

	replica := flags.NewSegmentReplica(flags.SegmentReplicaConfig{
		Endpoint:     srv.URL,
		APIKey:       "tgl_sdk_live",
		CacheDir:     cacheDir,
		PollInterval: 30 * time.Second,
		Metrics:      metrics,
		NowFn:        func() time.Time { return currentTime.Load().(time.Time) },
	})
	if err := replica.Sync(ctx); err != nil {
		t.Fatalf("initial Sync failed: %v", err)
	}
	if replica.Epoch() != 10 {
		t.Fatalf("expected epoch 10, got %d", replica.Epoch())
	}

	flagsDoc, err := flags.ParseFlagDocument([]byte(`{
		"vip-flag": {
			"variations": {"off": false, "on": true},
			"targeting": [{"name": "vip", "query": "(toggle.seg.s_vip00001 eq true)", "variation": "on"}],
			"defaultRule": {"variation": "off"}
		},
		"beta-flag": {
			"variations": {"off": false, "on": true},
			"targeting": [{"name": "beta", "query": "(toggle.seg.s_bet00002 eq true)", "variation": "on"}],
			"defaultRule": {"variation": "off"}
		}
	}`))
	if err != nil {
		t.Fatalf("ParseFlagDocument: %v", err)
	}
	lp := flags.NewLocalProvider(flags.LocalProviderConfig{
		InitialFlags: flagsDoc,
		Metrics:      metrics,
		Segments:     replica,
	})
	defer lp.Shutdown()

	// 1. Replicated member match & non-member miss.
	det1 := lp.BooleanEvaluation(ctx, "vip-flag", false, openfeature.FlattenedContext{
		openfeature.TargetingKey: "tnt_vip_1",
		"tenantId":               "tnt_vip_1",
	})
	if !det1.Value || det1.FlagMetadata[flags.BigSegmentsMetadataKey] != flags.BigSegmentsStatusHealthy {
		t.Fatalf("expected vip-flag=true HEALTHY, got %+v", det1)
	}
	det2 := lp.BooleanEvaluation(ctx, "vip-flag", false, openfeature.FlattenedContext{
		openfeature.TargetingKey: "tnt_vip_2",
		"tenantId":               "tnt_vip_2",
	})
	if det2.Value {
		t.Fatalf("expected tnt_vip_2=false before delta")
	}

	// 2. Lookup mode: guaranteed non-member rejected by negative-only Bloom filter with 0 HTTP calls.
	beforeLookups := lookupCalls.Load()
	nonMemberFoundZeroRTT := false
	for i := 0; i < 20; i++ {
		uid := fmt.Sprintf("non_member_user_%d", i)
		d := lp.BooleanEvaluation(ctx, "beta-flag", false, openfeature.FlattenedContext{
			openfeature.TargetingKey: uid,
			"userId":                 uid,
		})
		if d.Value {
			t.Fatalf("non-member %s matched beta-flag", uid)
		}
		if lookupCalls.Load() == beforeLookups {
			nonMemberFoundZeroRTT = true
			break
		}
	}
	if !nonMemberFoundZeroRTT {
		t.Fatalf("expected negative-only Bloom filter to reject non-member with 0 HTTP calls")
	}

	// Lookup mode: Bloom positive verifies via /relay/v1/segments/lookup and caches result.
	callsBeforeMember := lookupCalls.Load()
	detBeta1 := lp.BooleanEvaluation(ctx, "beta-flag", false, openfeature.FlattenedContext{
		openfeature.TargetingKey: "u_b",
		"userId":                 "  user_beta  ",
	})
	detBeta2 := lp.BooleanEvaluation(ctx, "beta-flag", false, openfeature.FlattenedContext{
		openfeature.TargetingKey: "u_b",
		"userId":                 "USER_BETA",
	})
	if !detBeta1.Value || !detBeta2.Value {
		t.Fatalf("expected beta-flag=true for normalized user_beta")
	}
	if lookupCalls.Load()-callsBeforeMember != 1 {
		t.Fatalf("expected exactly 1 remote lookup call (2nd served from TTL cache), got %d", lookupCalls.Load()-callsBeforeMember)
	}

	// 3. SSE invalidation triggers delta sync (epoch 10 -> 11: removes vip1, adds vip2).
	replica.Start(ctx)
	epoch.Store(11)
	sseNotify <- 11
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && replica.Epoch() != 11 {
		time.Sleep(15 * time.Millisecond)
	}
	if replica.Epoch() != 11 {
		t.Fatalf("expected SSE + delta sync to advance replica to epoch 11, got %d", replica.Epoch())
	}
	detAfterDelta := lp.BooleanEvaluation(ctx, "vip-flag", false, openfeature.FlattenedContext{
		openfeature.TargetingKey: "tnt_vip_2",
		"tenantId":               "tnt_vip_2",
	})
	if !detAfterDelta.Value {
		t.Fatalf("expected tnt_vip_2=true after delta sync")
	}
	detRemoved := lp.BooleanEvaluation(ctx, "vip-flag", false, openfeature.FlattenedContext{
		openfeature.TargetingKey: "tnt_vip_1",
		"tenantId":               "tnt_vip_1",
	})
	if detRemoved.Value {
		t.Fatalf("expected tnt_vip_1=false after delta removal")
	}

	// 4. L2 disk cache cold-start resilience when relay endpoint is unreachable.
	offlineReplica := flags.NewSegmentReplica(flags.SegmentReplicaConfig{
		Endpoint: "http://127.0.0.1:1",
		CacheDir: cacheDir,
		NowFn:    func() time.Time { return currentTime.Load().(time.Time) },
	})
	if offlineReplica.Epoch() != 11 {
		t.Fatalf("expected L2 disk cache to hydrate epoch 11 offline, got %d", offlineReplica.Epoch())
	}
	offlineLP := flags.NewLocalProvider(flags.LocalProviderConfig{
		InitialFlags: flagsDoc,
		Segments:     offlineReplica,
	})
	detOffline := offlineLP.BooleanEvaluation(ctx, "vip-flag", false, openfeature.FlattenedContext{
		openfeature.TargetingKey: "tnt_vip_2",
		"tenantId":               "tnt_vip_2",
	})
	if !detOffline.Value {
		t.Fatalf("expected L2 disk cache to serve tnt_vip_2=true offline")
	}

	// 5. Staleness (fail_closed) omits slot and surfaces BIG_SEGMENT_STALE.
	currentTime.Store(now.Add(120 * time.Second))
	detStale := lp.BooleanEvaluation(ctx, "vip-flag", false, openfeature.FlattenedContext{
		openfeature.TargetingKey: "tnt_vip_2",
		"tenantId":               "tnt_vip_2",
	})
	if detStale.Value || detStale.FlagMetadata[flags.BigSegmentsMetadataKey] != flags.BigSegmentsStatusStale {
		t.Fatalf("expected fail_closed stale evaluation false + BIG_SEGMENT_STALE, got %+v", detStale)
	}

	// 6. Verify OTel segment metrics exist with bounded attributes.
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	seenMetrics := map[string]bool{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			seenMetrics[m.Name] = true
		}
	}
	for _, expectedMetric := range []string{
		flags.MetricSegmentsLookupCount,
		flags.MetricSegmentsLookupDuration,
		flags.MetricSegmentsReplicaLag,
		flags.MetricSegmentsStatus,
	} {
		if !seenMetrics[expectedMetric] {
			t.Fatalf("expected OTel metric %q to be recorded; seen=%v", expectedMetric, seenMetrics)
		}
	}
}

func TestEvaluateBFFSnapshotAndTypedHandler(t *testing.T) {
	ctx := context.Background()
	pepper := "bff-pep"
	canon, _ := flags.CanonicalizeSubjectTuple([]string{"tenantId"}, nil, map[string]any{"tenantId": "tnt_vip"})
	digest := flags.ComputeBigSegmentDigest(pepper, "hos", "PROD", "vip-tenants", canon)

	replica := flags.NewSegmentReplica(flags.SegmentReplicaConfig{})
	replica.SetStaticSnapshot("hos", "PROD", 7, time.Now(), []flags.StaticSegmentSeed{
		{
			Entry: flags.SegmentManifestEntry{
				SegmentKey:          "vip-tenants",
				Slot:                "s_vip99999",
				GenerationID:        "gen_7",
				Mode:                flags.SegmentModeReplicated,
				StaleBehavior:       flags.StaleBehaviorFailClosed,
				MaxStalenessSeconds: 300,
				SubjectAttributes:   []string{"tenantId"},
				PepperKey:           pepper,
			},
			Digests: [][32]byte{digest},
		},
	})

	doc, err := flags.ParseFlagDocument([]byte(`{
		"vip-ui": {
			"variations": {"off": false, "on": true},
			"targeting": [{"name": "vip", "query": "(toggle.seg.s_vip99999 eq true)", "variation": "on"}],
			"defaultRule": {"variation": "off"}
		},
		"ai-model": {
			"variations": {"std": "gpt-5.4-mini", "vip": "claude-opus-5-5"},
			"targeting": [{"name": "vip", "query": "(toggle.seg.s_vip99999 eq true)", "variation": "vip"}],
			"defaultRule": {"variation": "std"}
		},
		"max-rpm": {
			"variations": {"std": 60, "vip": 600},
			"targeting": [{"name": "vip", "query": "(toggle.seg.s_vip99999 eq true)", "variation": "vip"}],
			"defaultRule": {"variation": "std"}
		}
	}`))
	if err != nil {
		t.Fatalf("ParseFlagDocument: %v", err)
	}

	rt := flags.InitRuntime(ctx, "test-bff-helper",
		flags.WithStaticFlags(doc),
		flags.WithSegmentReplica(replica),
	)
	defer rt.Shutdown(ctx)

	vipScope := flags.HOSScope{TenantID: "tnt_vip", Role: "admin"}
	snap := rt.EvaluateBFFSnapshot(ctx, vipScope.EvalCtx(), flags.AllowList{
		{Key: "vip-ui", DefaultValue: false},
	})
	if !snap.Enabled || !snap.Flags["vip-ui"] || snap.BigSegmentsStatus != flags.BigSegmentsStatusHealthy {
		t.Fatalf("unexpected BFF snapshot: %+v", snap)
	}

	extract := func(r *http.Request) (flags.Claims, bool) {
		return flags.Claims{Subject: "usr_vip", Scope: vipScope}, true
	}
	handler := flags.BFFSnapshotHandler(
		rt.Client(),
		extract,
		flags.TypedAllowList{
			{Key: "vip-ui", Kind: flags.BFFFlagKindBoolean, DefaultValue: false},
			{Key: "ai-model", Kind: flags.BFFFlagKindString, DefaultValue: "gpt-5.4-mini"},
			{Key: "max-rpm", Kind: flags.BFFFlagKindInt, DefaultValue: int64(60)},
		},
		flags.WithSnapshotEnabledFunc(rt.Enabled),
	)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/flags", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var typedResp flags.TypedSnapshotResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &typedResp); err != nil {
		t.Fatalf("decode typed snapshot: %v", err)
	}
	if !typedResp.Enabled || typedResp.BigSegmentsStatus != flags.BigSegmentsStatusHealthy {
		t.Fatalf("unexpected typed snapshot envelope: %+v", typedResp)
	}
	if typedResp.Flags["ai-model"].Value != "claude-opus-5-5" {
		t.Fatalf("expected ai-model=claude-opus-5-5, got %#v", typedResp.Flags["ai-model"])
	}
}

func TestSharedGoldenConformanceCorpus(t *testing.T) {
	corpusPath := filepath.Join("..", "..", "conformance", "segments-and-flags-corpus.json")
	raw, err := os.ReadFile(corpusPath)
	if err != nil {
		t.Fatalf("read shared golden conformance corpus %s: %v", corpusPath, err)
	}

	var corpus struct {
		TupleHashingCases []struct {
			Name              string            `json:"name"`
			ProjectKey        string            `json:"projectKey"`
			EnvKey            string            `json:"envKey"`
			SegmentKey        string            `json:"segmentKey"`
			PepperKey         string            `json:"pepperKey"`
			SubjectAttributes []string          `json:"subjectAttributes"`
			Normalizers       map[string]string `json:"normalizers"`
			Context           map[string]any    `json:"context"`
			ExpectedValid     bool              `json:"expectedValid"`
			ExpectedCanonical string            `json:"expectedCanonical"`
			ExpectedDigestHex string            `json:"expectedDigestHex"`
		} `json:"tupleHashingCases"`
		QueryCases []struct {
			Name     string         `json:"name"`
			Query    string         `json:"query"`
			Context  map[string]any `json:"context"`
			Expected bool           `json:"expected"`
		} `json:"queryCases"`
		FlagDocument   json.RawMessage `json:"flagDocument"`
		SegmentFixture struct {
			ProjectKey string `json:"projectKey"`
			EnvKey     string `json:"envKey"`
			Epoch      int64  `json:"epoch"`
			Segments   []struct {
				SegmentKey          string            `json:"segmentKey"`
				Slot                string            `json:"slot"`
				GenerationID        string            `json:"generationId"`
				Mode                string            `json:"mode"`
				StaleBehavior       string            `json:"staleBehavior"`
				MaxStalenessSeconds int               `json:"maxStalenessSeconds"`
				SubjectAttributes   []string          `json:"subjectAttributes"`
				Normalizers         map[string]string `json:"normalizers"`
				PepperKey           string            `json:"pepperKey"`
				DigestsHex          []string          `json:"digestsHex"`
			} `json:"segments"`
		} `json:"segmentFixture"`
		FlagEvaluationCases []struct {
			Name                      string         `json:"name"`
			FlagKey                   string         `json:"flagKey"`
			Kind                      string         `json:"kind"`
			DefaultValue              any            `json:"defaultValue"`
			Context                   map[string]any `json:"context"`
			Stale                     bool           `json:"stale"`
			ExpectedValue             any            `json:"expectedValue"`
			ExpectedVariant           string         `json:"expectedVariant"`
			ExpectedReason            string         `json:"expectedReason"`
			ExpectedBigSegmentsStatus string         `json:"expectedBigSegmentsStatus"`
		} `json:"flagEvaluationCases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("unmarshal corpus: %v", err)
	}

	// 1. Canonical tuple hashing & HMAC-SHA256 digests.
	for _, tc := range corpus.TupleHashingCases {
		t.Run("tuple/"+tc.Name, func(t *testing.T) {
			canon, ok := flags.CanonicalizeSubjectTuple(tc.SubjectAttributes, tc.Normalizers, tc.Context)
			if ok != tc.ExpectedValid {
				t.Fatalf("valid=%v, want %v (canon=%q)", ok, tc.ExpectedValid, canon)
			}
			if !tc.ExpectedValid {
				return
			}
			if canon != tc.ExpectedCanonical {
				t.Fatalf("canonical=%q, want %q", canon, tc.ExpectedCanonical)
			}
			digest := flags.ComputeBigSegmentDigest(tc.PepperKey, tc.ProjectKey, tc.EnvKey, tc.SegmentKey, canon)
			gotHex := hex.EncodeToString(digest[:])
			if gotHex != tc.ExpectedDigestHex {
				t.Fatalf("digest=%s, want %s", gotHex, tc.ExpectedDigestHex)
			}
		})
	}

	// 2. Query evaluation against vanilla GOFF modules/core@v0.9.1.
	for _, qc := range corpus.QueryCases {
		t.Run("query/"+qc.Name, func(t *testing.T) {
			rawFlag := fmt.Sprintf(`{
				"variations": {"off": false, "on": true},
				"targeting": [{"name": "r1", "query": %q, "variation": "on"}],
				"defaultRule": {"variation": "off"}
			}`, qc.Query)
			var def goffflag.InternalFlag
			if err := json.Unmarshal([]byte(rawFlag), &def); err != nil {
				t.Fatalf("unmarshal test flag: %v", err)
			}
			b := ffcontext.NewEvaluationContextBuilder("conformance-key")
			for k, v := range qc.Context {
				b.AddCustom(k, v)
			}
			val, _ := def.Value("q-test", b.Build(), goffflag.Context{DefaultSdkValue: false})
			got, _ := val.(bool)
			if got != qc.Expected {
				t.Fatalf("query %q with ctx %#v: got %v, want %v", qc.Query, qc.Context, got, qc.Expected)
			}
		})
	}

	// 3. End-to-end flag evaluation with Big Segment replica & anti-spoofing.
	doc, err := flags.ParseFlagDocument(corpus.FlagDocument)
	if err != nil {
		t.Fatalf("ParseFlagDocument: %v", err)
	}
	seeds := make([]flags.StaticSegmentSeed, 0, len(corpus.SegmentFixture.Segments))
	for _, s := range corpus.SegmentFixture.Segments {
		digests := make([][32]byte, 0, len(s.DigestsHex))
		for _, hx := range s.DigestsHex {
			b, err := hex.DecodeString(hx)
			if err != nil || len(b) != 32 {
				t.Fatalf("invalid fixture digest %q", hx)
			}
			var d [32]byte
			copy(d[:], b)
			digests = append(digests, d)
		}
		seeds = append(seeds, flags.StaticSegmentSeed{
			Entry: flags.SegmentManifestEntry{
				SegmentKey:          s.SegmentKey,
				Slot:                s.Slot,
				GenerationID:        s.GenerationID,
				Mode:                s.Mode,
				StaleBehavior:       s.StaleBehavior,
				MaxStalenessSeconds: s.MaxStalenessSeconds,
				SubjectAttributes:   s.SubjectAttributes,
				Normalizers:         s.Normalizers,
				PepperKey:           s.PepperKey,
			},
			Digests: digests,
		})
	}

	baseTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for _, fc := range corpus.FlagEvaluationCases {
		t.Run("eval/"+fc.Name, func(t *testing.T) {
			evalNow := baseTime
			if fc.Stale {
				evalNow = baseTime.Add(5 * time.Minute)
			}
			replica := flags.NewSegmentReplica(flags.SegmentReplicaConfig{
				NowFn: func() time.Time { return evalNow },
			})
			replica.SetStaticSnapshot(
				corpus.SegmentFixture.ProjectKey,
				corpus.SegmentFixture.EnvKey,
				corpus.SegmentFixture.Epoch,
				baseTime,
				seeds,
			)
			lp := flags.NewLocalProvider(flags.LocalProviderConfig{
				InitialFlags: doc,
				Segments:     replica,
			})
			ctx := context.Background()
			flatCtx := openfeature.FlattenedContext(fc.Context)

			var gotVal any
			var gotVariant string
			var gotReason string
			var gotMeta openfeature.FlagMetadata
			switch fc.Kind {
			case "boolean":
				d := lp.BooleanEvaluation(ctx, fc.FlagKey, fc.DefaultValue.(bool), flatCtx)
				gotVal, gotVariant, gotReason, gotMeta = d.Value, d.Variant, string(d.Reason), d.FlagMetadata
			case "string":
				d := lp.StringEvaluation(ctx, fc.FlagKey, fc.DefaultValue.(string), flatCtx)
				gotVal, gotVariant, gotReason, gotMeta = d.Value, d.Variant, string(d.Reason), d.FlagMetadata
			case "number":
				d := lp.IntEvaluation(ctx, fc.FlagKey, int64(fc.DefaultValue.(float64)), flatCtx)
				gotVal, gotVariant, gotReason, gotMeta = float64(d.Value), d.Variant, string(d.Reason), d.FlagMetadata
			case "object":
				d := lp.ObjectEvaluation(ctx, fc.FlagKey, fc.DefaultValue, flatCtx)
				gotVal, gotVariant, gotReason, gotMeta = d.Value, d.Variant, string(d.Reason), d.FlagMetadata
			default:
				t.Fatalf("unsupported kind %q", fc.Kind)
			}
			if !reflect.DeepEqual(gotVal, fc.ExpectedValue) {
				t.Fatalf("value=%#v, want %#v", gotVal, fc.ExpectedValue)
			}
			if gotVariant != fc.ExpectedVariant {
				t.Fatalf("variant=%q, want %q", gotVariant, fc.ExpectedVariant)
			}
			if gotReason != fc.ExpectedReason {
				t.Fatalf("reason=%q, want %q", gotReason, fc.ExpectedReason)
			}
			if gotMeta[flags.BigSegmentsMetadataKey] != fc.ExpectedBigSegmentsStatus {
				t.Fatalf("bigSegmentsStatus=%#v, want %q", gotMeta[flags.BigSegmentsMetadataKey], fc.ExpectedBigSegmentsStatus)
			}
		})
	}
}

func TestSanitizerTypedGoffSpecificsAndCaseInsensitiveKeys(t *testing.T) {
	now := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	spec := ffcontext.GoffContextSpecifics{
		CurrentDateTime: &now,
		FlagList:        []string{"vip-ui"},
	}
	raw := openfeature.FlattenedContext{
		"targetingKey":    "u_1",
		" ToGgLe.SeG.s1 ": true,
		"GOFEATUREFLAG":   spec,
		"gofeatureflag":   map[string]string{"CurrentDateTime": "2099-01-01", "keep": "ok"},
	}
	clean, stripped := flags.SanitizeEvaluationContext(raw)
	if stripped != 3 {
		t.Fatalf("stripped=%d, want 3 (clean=%#v)", stripped, clean)
	}
	if _, exists := clean[" ToGgLe.SeG.s1 "]; exists {
		t.Fatalf("mixed-case padded toggle key leaked: %#v", clean)
	}
	if gotSpec, ok := clean["GOFEATUREFLAG"].(ffcontext.GoffContextSpecifics); !ok || gotSpec.CurrentDateTime != nil || len(gotSpec.FlagList) != 1 {
		t.Fatalf("GoffContextSpecifics CurrentDateTime was not stripped cleanly: %#v", clean["GOFEATUREFLAG"])
	}
	if spec.CurrentDateTime == nil {
		t.Fatalf("caller GoffContextSpecifics was mutated")
	}
	if gotMap, ok := clean["gofeatureflag"].(map[string]string); !ok || gotMap["keep"] != "ok" || gotMap["CurrentDateTime"] != "" {
		t.Fatalf("map[string]string CurrentDateTime was not stripped cleanly: %#v", clean["gofeatureflag"])
	}
}

func TestSegmentReplicaExternalChunkOmitsCredentialsAndDefaultStaleness(t *testing.T) {
	var externalSawAuth bool
	externalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "" || r.Header.Get("Authorization") != "" {
			externalSawAuth = true
		}
		d := flags.ComputeBigSegmentDigest("pep", "hos", "PROD", "vip", "tenantId=4:t_01")
		blob, _ := flags.EncodeSortedDigestsZstd([][32]byte{d})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(blob)
	}))
	defer externalSrv.Close()

	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/relay/v1/segments/manifest" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(flags.SegmentManifest{
			ProjectKey: "hos",
			EnvKey:     "PROD",
			Epoch:      1,
			Segments: []flags.SegmentManifestEntry{
				{
					SegmentKey:        "vip",
					Slot:              "s_vip",
					GenerationID:      "g1",
					Mode:              flags.SegmentModeReplicated,
					PepperKey:         "pep",
					SubjectAttributes: []string{"tenantId"},
					// Intentionally omit MaxStalenessSeconds to verify default fail-closed staleness!
					Chunks: []flags.SegmentChunkMeta{
						{Index: 0, URL: externalSrv.URL + "/presigned-chunk-0"},
					},
				},
			},
		})
	}))
	defer relaySrv.Close()

	curTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	rep := flags.NewSegmentReplica(flags.SegmentReplicaConfig{
		Endpoint: relaySrv.URL,
		APIKey:   "tgl_sdk_super_secret",
		NowFn:    func() time.Time { return curTime },
	})
	if err := rep.Sync(context.Background()); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	if externalSawAuth {
		t.Fatalf("SDK credentials leaked to external pre-signed chunk URL")
	}

	// Fresh immediately after sync -> member resolves true & HEALTHY.
	toggleObj, st := rep.Enrich(context.Background(), map[string]any{"tenantId": "t_01"})
	if st != flags.BigSegmentsStatusHealthy || toggleObj["seg"].(map[string]any)["s_vip"] != true {
		t.Fatalf("expected healthy member, got st=%s obj=%#v", st, toggleObj)
	}

	// Advance clock past default 120s staleness window -> fails closed with BIG_SEGMENT_STALE!
	curTime = curTime.Add(5 * time.Minute)
	toggleObj, st = rep.Enrich(context.Background(), map[string]any{"tenantId": "t_01"})
	if st != flags.BigSegmentsStatusStale {
		t.Fatalf("expected BIG_SEGMENT_STALE after default staleness window, got %s", st)
	}
	if _, exists := toggleObj["seg"].(map[string]any)["s_vip"]; exists {
		t.Fatalf("expected stale slot to be omitted (fail-closed), got %#v", toggleObj["seg"])
	}
}

func TestSegmentReplicaCrossOriginRedirectStripsAuthAndStoreErrorBeforeSync(t *testing.T) {
	// Before initial sync, Enrich must report STORE_ERROR (parity with Node & Python).
	unsynced := flags.NewSegmentReplica(flags.SegmentReplicaConfig{})
	if _, st := unsynced.Enrich(context.Background(), map[string]any{"tenantId": "t_01"}); st != flags.BigSegmentsStatusStoreError {
		t.Fatalf("expected STORE_ERROR before initial sync, got %s", st)
	}

	// Cross-origin 302 redirect on chunk fetch must NOT forward X-API-Key or Authorization.
	var redirectedSawAuth bool
	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "" || r.Header.Get("Authorization") != "" {
			redirectedSawAuth = true
		}
		d := flags.ComputeBigSegmentDigest("pep", "hos", "PROD", "vip", "tenantId=4:t_01")
		_, _ = w.Write(d[:])
	}))
	defer cdnSrv.Close()

	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/relay/v1/segments/manifest":
			_ = json.NewEncoder(w).Encode(flags.SegmentManifest{
				ProjectKey: "hos",
				EnvKey:     "PROD",
				Epoch:      2,
				Segments: []flags.SegmentManifestEntry{
					{
						SegmentKey:        "vip",
						Slot:              "s_vip",
						GenerationID:      "g2",
						Mode:              flags.SegmentModeReplicated,
						PepperKey:         "pep",
						SubjectAttributes: []string{"tenantId"},
						Chunks:            []flags.SegmentChunkMeta{{Index: 0}},
					},
				},
			})
		case "/relay/v1/segments/snapshot/vip/g2/chunk/0":
			http.Redirect(w, r, cdnSrv.URL+"/signed-blob", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer relaySrv.Close()

	rep := flags.NewSegmentReplica(flags.SegmentReplicaConfig{
		Endpoint: relaySrv.URL,
		APIKey:   "tgl_secret_redirect_test",
	})
	if err := rep.Sync(context.Background()); err != nil {
		t.Fatalf("sync with redirect failed: %v", err)
	}
	if redirectedSawAuth {
		t.Fatalf("credentials leaked across 302 cross-origin redirect")
	}
}

