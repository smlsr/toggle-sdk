package flags_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/smlsr/toggle-sdk/sdks/go/flags"
)

func TestGoSDK_SourceNameHeadersAndOTelAttributes(t *testing.T) {
	t.Setenv("TOGGLE_SOURCE_NAME", "env-orders-api")
	if got := flags.ResolveSourceName("", "", "fallback-app"); got != "env-orders-api" {
		t.Fatalf("expected TOGGLE_SOURCE_NAME env fallback, got %q", got)
	}
	if got := flags.ResolveSourceName("explicit-billing", "legacy-svc", "fallback-app"); got != "explicit-billing" {
		t.Fatalf("expected explicit SourceName precedence, got %q", got)
	}

	var (
		mu             sync.Mutex
		seenLocalHdr   = map[string]string{}
		seenOFREPHdr   = map[string]string{}
		seenWatcherHdr = map[string]string{}
		seenSegHdr     = map[string]string{}
		watcherBody    map[string]any
		otlpRawBody    []byte
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/ingest/v1/otlp/metrics":
			otlpRawBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		case "/flags.json":
			seenLocalHdr["source"] = r.Header.Get("X-Toggle-Source-Name")
			seenLocalHdr["service"] = r.Header.Get("X-Toggle-Service")
			seenLocalHdr["sdk"] = r.Header.Get("X-Toggle-SDK")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"demo-flag":{"variations":{"on":true,"off":false},"defaultRule":{"variation":"on"}}}`))
		case "/ofrep/v1/evaluate/flags/demo-flag":
			seenOFREPHdr["source"] = r.Header.Get("X-Toggle-Source-Name")
			seenOFREPHdr["service"] = r.Header.Get("X-Toggle-Service")
			seenOFREPHdr["sdk"] = r.Header.Get("X-Toggle-SDK")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"key":"demo-flag","value":true,"variant":"on","reason":"STATIC"}`))
		case "/ingest/v1/watcher":
			seenWatcherHdr["source"] = r.Header.Get("X-Toggle-Source-Name")
			seenWatcherHdr["service"] = r.Header.Get("X-Toggle-Service")
			_ = json.NewDecoder(r.Body).Decode(&watcherBody)
			w.WriteHeader(http.StatusAccepted)
		case "/relay/v1/segments/manifest":
			seenSegHdr["source"] = r.Header.Get("X-Toggle-Source-Name")
			seenSegHdr["service"] = r.Header.Get("X-Toggle-Service")
			seenSegHdr["sdk"] = r.Header.Get("X-Toggle-SDK")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"projectKey":"hos","envKey":"dev","epoch":1,"segments":[]}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	// 1. LocalProvider FlagSet polling headers.
	lp := flags.NewLocalProvider(flags.LocalProviderConfig{
		Endpoint:   srv.URL + "/flags.json",
		APIKey:     "tgl_sdk_dev_test",
		SourceName: "billing-worker",
	})
	if err := lp.Refresh(context.Background()); err != nil {
		t.Fatalf("LocalProvider.Refresh: %v", err)
	}

	// 2. OFREPProvider headers + OTel toggle.source_name metric attribute.
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	metrics, err := flags.NewMetricsWithSourceName(mp, "hos", "billing-ofrep")
	if err != nil {
		t.Fatalf("NewMetricsWithSourceName: %v", err)
	}
	op := flags.NewOFREPProvider(flags.OFREPProviderConfig{
		Endpoint:   srv.URL,
		APIKey:     "tgl_ofr_dev_test",
		SourceName: "billing-ofrep",
		Metrics:    metrics,
	})
	res := op.BooleanEvaluation(context.Background(), "demo-flag", false, openfeature.FlattenedContext{"targetingKey": "u1"})
	if !res.Value {
		t.Fatalf("expected true OFREP eval")
	}

	// 3. WatcherTelemetry headers + JSON source_name/service_name.
	wt := flags.NewWatcherTelemetry(flags.WatcherTelemetryConfig{
		Endpoint:   srv.URL + "/ingest/v1/watcher",
		APIKey:     "tgl_sdk_dev_test",
		SourceName: "billing-watcher",
	})
	wt.Record("demo-flag", "boolean", "hit", "")
	if err := wt.Flush(context.Background()); err != nil {
		t.Fatalf("WatcherTelemetry.Flush: %v", err)
	}

	// 4. SegmentReplica sync headers.
	sr := flags.NewSegmentReplica(flags.SegmentReplicaConfig{
		Endpoint:   srv.URL,
		APIKey:     "tgl_sdk_dev_test",
		SourceName: "billing-segments",
	})
	if err := sr.Sync(context.Background()); err != nil {
		t.Fatalf("SegmentReplica.Sync: %v", err)
	}

	mu.Lock()
	if seenLocalHdr["source"] != "billing-worker" || seenLocalHdr["service"] != "billing-worker" || seenLocalHdr["sdk"] == "" {
		mu.Unlock()
		t.Fatalf("LocalProvider missing source headers: %+v", seenLocalHdr)
	}
	if seenOFREPHdr["source"] != "billing-ofrep" || seenOFREPHdr["service"] != "billing-ofrep" {
		mu.Unlock()
		t.Fatalf("OFREPProvider missing source headers: %+v", seenOFREPHdr)
	}
	if seenWatcherHdr["source"] != "billing-watcher" || seenWatcherHdr["service"] != "billing-watcher" {
		mu.Unlock()
		t.Fatalf("Watcher missing source headers: %+v", seenWatcherHdr)
	}
	if watcherBody["source_name"] != "billing-watcher" || watcherBody["service_name"] != "billing-watcher" {
		mu.Unlock()
		t.Fatalf("Watcher body missing source_name/service_name: %+v", watcherBody)
	}
	if seenSegHdr["source"] != "billing-segments" || seenSegHdr["service"] != "billing-segments" {
		mu.Unlock()
		t.Fatalf("SegmentReplica missing source headers: %+v", seenSegHdr)
	}
	mu.Unlock()

	// 5. Verify OTel metrics carry toggle.source_name.
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	foundSourceAttr := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != flags.MetricEvaluations {
				continue
			}
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
				for _, dp := range sum.DataPoints {
					if v, ok := dp.Attributes.Value("toggle.source_name"); ok && v.AsString() == "billing-ofrep" {
						foundSourceAttr = true
					}
				}
			}
		}
	}
	if !foundSourceAttr {
		t.Fatalf("expected OTel toggle.sdk.evaluations metric to carry toggle.source_name=billing-ofrep")
	}

	// 6. Verify NewOTLPMeterProviderWithInterval emits canonical telemetry.sdk.name="toggle-go" (matching X-Toggle-SDK).
	t.Setenv("TOGGLE_SOURCE_NAME", "billing-otlp")
	mpOTLP, err := flags.NewOTLPMeterProviderWithInterval(context.Background(), srv.URL+"/ingest/v1/otlp/metrics", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("NewOTLPMeterProviderWithInterval: %v", err)
	}
	ctr, err := mpOTLP.Meter("test").Int64Counter("toggle.sdk.evaluations")
	if err != nil {
		t.Fatalf("Int64Counter: %v", err)
	}
	ctr.Add(context.Background(), 1)
	if err := mpOTLP.ForceFlush(context.Background()); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}
	_ = mpOTLP.Shutdown(context.Background())
	if !strings.HasPrefix(flags.UserAgent(), "toggle-go/") {
		t.Fatalf("expected UserAgent prefix toggle-go/, got %q", flags.UserAgent())
	}
	mu.Lock()
	rawOTLP := append([]byte(nil), otlpRawBody...)
	mu.Unlock()
	if !bytes.Contains(rawOTLP, []byte("toggle-go")) || bytes.Contains(rawOTLP, []byte("toggle-go-sdk")) {
		t.Fatalf("expected OTLP export to emit telemetry.sdk.name=toggle-go (not toggle-go-sdk), got %q", string(rawOTLP))
	}
}
