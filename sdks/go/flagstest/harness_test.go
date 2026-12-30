package flagstest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/smlsr/toggle-sdk/sdks/go/flags"
	"github.com/smlsr/toggle-sdk/sdks/go/flagstest"
)

func TestDeterministicProviderAndSnapshotContract(t *testing.T) {
	ctx := context.Background()
	prov := flagstest.NewProvider(map[string]any{
		"HOS-1001": true,
		"HOS-1002": false,
		"ADDI-str": "concise-v2",
		"ADDI-int": int64(42),
		"ADDI-flt": 3.14,
		"ADDI-obj": map[string]any{"k": "v"},
	})
	client := flagstest.NewClient("flagstest-unit", prov)
	evalCtx := flags.HOSScope{TenantID: "tnt_qa"}.EvalCtx()

	if v, err := client.BooleanValue(ctx, "HOS-1001", false, evalCtx); err != nil || !v {
		t.Fatalf("expected HOS-1001=true, got %v err=%v", v, err)
	}
	if v, err := client.StringValue(ctx, "ADDI-str", "def", evalCtx); err != nil || v != "concise-v2" {
		t.Fatalf("expected concise-v2, got %q err=%v", v, err)
	}
	if v, err := client.IntValue(ctx, "ADDI-int", 0, evalCtx); err != nil || v != 42 {
		t.Fatalf("expected 42, got %d err=%v", v, err)
	}
	if v, err := client.FloatValue(ctx, "ADDI-flt", 0, evalCtx); err != nil || v != 3.14 {
		t.Fatalf("expected 3.14, got %v err=%v", v, err)
	}
	if v, err := client.ObjectValue(ctx, "ADDI-obj", nil, evalCtx); err != nil || v == nil {
		t.Fatalf("expected object, got %v err=%v", v, err)
	}

	prov.Set("HOS-1002", true)
	if v, _ := client.BooleanValue(ctx, "HOS-1002", false, evalCtx); !v {
		t.Fatalf("expected overridden HOS-1002=true")
	}
	if len(prov.History()) < 6 {
		t.Fatalf("expected evaluation history >= 6, got %d", len(prov.History()))
	}

	prov.Reset()
	if v, _ := client.BooleanValue(ctx, "HOS-1002", false, evalCtx); v {
		t.Fatalf("expected reset HOS-1002=false")
	}

	// Verify AssertSnapshotContract passes against flags.SnapshotHandler.
	extract := func(r *http.Request) (flags.Claims, bool) {
		return flags.Claims{
			Subject: "usr_qa",
			Scope:   flags.HOSScope{TenantID: "tnt_qa"},
		}, true
	}
	handler := flags.SnapshotHandler(
		client,
		extract,
		flags.AllowList{
			{Key: "HOS-1001", DefaultValue: false},
			{Key: "HOS-1002", DefaultValue: false},
		},
		flags.WithSnapshotEnabledFunc(func() bool { return true }),
	)
	snap := flagstest.AssertSnapshotContract(t, handler, func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/v1/flags", nil)
		req.Header.Set("Authorization", "Bearer qa-token")
		return req
	})
	if !snap.Enabled || !snap.Flags["HOS-1001"] || snap.Flags["HOS-1002"] {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}
