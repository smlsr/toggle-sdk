package flags_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/smlsr/toggle-sdk/sdks/go/flags"
	"github.com/open-feature/go-sdk/openfeature"
)

const addiBenchmarkDoc = `{
  "ADDI-1000": {
    "variations": { "off": false, "on": true },
    "targeting": [
      {
        "name": "pilot-tenants",
        "query": "tenantId in [\"tnt_addi_001\", \"tnt_addi_002\", \"tnt_addi_003\"]",
        "variation": "on"
      }
    ],
    "defaultRule": { "variation": "off" },
    "version": "1.0.0"
  },
  "ADDI-2001": {
    "variations": { "legacy": false, "neural": true },
    "targeting": [
      {
        "name": "es-en-neural",
        "query": "sourceLang eq \"es-MX\" and targetLang eq \"en-US\"",
        "variation": "neural"
      }
    ],
    "defaultRule": { "variation": "legacy" },
    "metadata": {
      "dependsOn": { "ADDI-1000": true }
    },
    "version": "2.0.0"
  }
}`

func buildADDIBenchProvider(tb testing.TB) (*flags.LocalProvider, openfeature.FlattenedContext) {
	tb.Helper()
	doc, err := flags.ParseFlagDocument([]byte(addiBenchmarkDoc))
	if err != nil {
		tb.Fatalf("parse ADDI doc: %v", err)
	}
	lp := flags.NewLocalProvider(flags.LocalProviderConfig{
		InitialFlags: doc,
	})
	scope := flags.ADDIScope{
		TenantID:    "tnt_addi_001",
		SubTenantID: "sub_09",
		DirectoryTN: "+18005550199",
		Pepper:      "addi-prod-pepper-v1",
		SourceLang:  "es-MX",
		TargetLang:  "en-US",
		Service:     "addi-xserver",
		AppVersion:  "4.2.1",
	}
	ec := scope.EvalCtx()
	flat := make(openfeature.FlattenedContext, len(ec.Attributes())+1)
	flat[openfeature.TargetingKey] = ec.TargetingKey()
	for k, v := range ec.Attributes() {
		flat[k] = v
	}
	return lp, flat
}

// BenchmarkADDIInProcessEvaluation measures in-process GOFF evaluation latency
// for ADDI call-setup rules including compiled prerequisite guards and reports p99_us.
func BenchmarkADDIInProcessEvaluation(b *testing.B) {
	ctx := context.Background()
	lp, flat := buildADDIBenchProvider(b)

	// Measure p99 over 2000 samples for benchmark telemetry.
	const p99Samples = 2000
	durations := make([]time.Duration, p99Samples)
	for i := 0; i < p99Samples; i++ {
		s := time.Now()
		res := lp.BooleanEvaluation(ctx, "ADDI-2001", false, flat)
		durations[i] = time.Since(s)
		if !res.Value {
			b.Fatal("expected ADDI-2001 to evaluate to true")
		}
	}
	slices.Sort(durations)
	p99 := durations[p99Samples*99/100]

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		res := lp.BooleanEvaluation(ctx, "ADDI-2001", false, flat)
		if !res.Value {
			b.Fatal("expected ADDI-2001 to evaluate to true")
		}
	}
	b.ReportMetric(float64(p99.Nanoseconds())/1000.0, "p99_us")
	if !raceDetectorEnabled && p99 > 50*time.Microsecond {
		b.Fatalf("ADDI in-process evaluation p99 %v exceeded 50µs budget", p99)
	}
}

// TestADDIInProcessLatencyP99Under50us verifies the Blueprint §12.6 & §14
// ADDI XServer acceptance gate: in-process evaluation p99 <= 50µs.
func TestADDIInProcessLatencyP99Under50us(t *testing.T) {
	ctx := context.Background()
	lp, flat := buildADDIBenchProvider(t)

	// Warm up caches & allocator pools.
	for i := 0; i < 500; i++ {
		res := lp.BooleanEvaluation(ctx, "ADDI-2001", false, flat)
		if !res.Value {
			t.Fatal("warmup evaluation returned false")
		}
	}

	const samples = 5000
	durations := make([]time.Duration, samples)
	for i := 0; i < samples; i++ {
		start := time.Now()
		res := lp.BooleanEvaluation(ctx, "ADDI-2001", false, flat)
		durations[i] = time.Since(start)
		if !res.Value {
			t.Fatalf("evaluation %d returned false", i)
		}
	}

	slices.Sort(durations)
	p50 := durations[samples*50/100]
	p95 := durations[samples*95/100]
	p99 := durations[samples*99/100]
	t.Logf("ADDI in-process evaluation latency (%d samples, race=%v): p50=%v p95=%v p99=%v", samples, raceDetectorEnabled, p50, p95, p99)

	if raceDetectorEnabled {
		t.Logf("skipping strict 50µs wall-clock assertion under -race instrumentation")
		return
	}
	const maxP99 = 50 * time.Microsecond
	if p99 > maxP99 {
		t.Fatalf("ADDI in-process evaluation p99 %v exceeded budget %v", p99, maxP99)
	}
}
