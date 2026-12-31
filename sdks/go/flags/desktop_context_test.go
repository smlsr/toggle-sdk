// SPDX-License-Identifier: MIT
package flags

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type desktopContextConformanceCorpus struct {
	Vectors []struct {
		Name           string         `json:"name"`
		Secret         string         `json:"secret"`
		PreviousSecret string         `json:"previousSecret"`
		KeyID          string         `json:"keyId"`
		Issuer         string         `json:"issuer"`
		ProjectKey     string         `json:"projectKey"`
		EnvKey         string         `json:"envKey"`
		Subject        string         `json:"subject"`
		JTI            string         `json:"jti"`
		IAT            int64          `json:"iat"`
		TTLSeconds     int            `json:"ttlSeconds"`
		EXP            int64          `json:"exp"`
		Context        map[string]any `json:"context"`
		ExpectedToken  string         `json:"expectedToken"`
	} `json:"vectors"`
}

func TestDesktopContextTokenConformanceAndSecurity(t *testing.T) {
	corpusPath := filepath.Join("..", "..", "conformance", "desktop-context-token-vectors.json")
	raw, err := os.ReadFile(corpusPath)
	if err != nil {
		t.Fatalf("read conformance corpus: %v", err)
	}
	var corpus desktopContextConformanceCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse corpus: %v", err)
	}
	if len(corpus.Vectors) == 0 {
		t.Fatal("expected at least one conformance vector")
	}

	for _, vec := range corpus.Vectors {
		t.Run(vec.Name, func(t *testing.T) {
			now := time.Unix(vec.IAT, 0).UTC()
			res, err := SignDesktopContextToken(DesktopContextTokenOptions{
				Secret:     []byte(vec.Secret),
				KeyID:      vec.KeyID,
				Issuer:     vec.Issuer,
				ProjectKey: vec.ProjectKey,
				EnvKey:     vec.EnvKey,
				Subject:    vec.Subject,
				Context:    vec.Context,
				TTL:        time.Duration(vec.TTLSeconds) * time.Second,
				Now:        now,
				JTI:        vec.JTI,
			})
			if err != nil {
				t.Fatalf("SignDesktopContextToken failed: %v", err)
			}
			if res.Token != vec.ExpectedToken {
				t.Fatalf("token mismatch:\n got: %s\nwant: %s", res.Token, vec.ExpectedToken)
			}
			if res.RefreshAfterSeconds != 720 {
				t.Fatalf("expected RefreshAfterSeconds=720, got %d", res.RefreshAfterSeconds)
			}

			// Verify with dual-key grace list (previous secret first, active secret second).
			claims, err := VerifyDesktopContextToken(
				vec.ExpectedToken,
				vec.ProjectKey,
				vec.EnvKey,
				[][]byte{[]byte(vec.PreviousSecret), []byte(vec.Secret)},
				now.Add(60*time.Second),
			)
			if err != nil {
				t.Fatalf("VerifyDesktopContextToken failed: %v", err)
			}
			if claims.Subject != vec.Subject || claims.JTI != vec.JTI {
				t.Fatalf("unexpected claims: %+v", claims)
			}
			if claims.Context["clientId"] != "acme-corp" {
				t.Fatalf("expected clientId=acme-corp, got %v", claims.Context["clientId"])
			}

			// Cross-environment replay must fail.
			if _, err := VerifyDesktopContextToken(vec.ExpectedToken, vec.ProjectKey, "staging", [][]byte{[]byte(vec.Secret)}, now); err == nil {
				t.Fatal("expected audience mismatch error for staging")
			}
			// Expired token must fail.
			if _, err := VerifyDesktopContextToken(vec.ExpectedToken, vec.ProjectKey, vec.EnvKey, [][]byte{[]byte(vec.Secret)}, time.Unix(vec.EXP+60, 0).UTC()); err == nil {
				t.Fatal("expected expired token error")
			}
		})
	}

	// Secret < 32 bytes must be rejected.
	if _, err := SignDesktopContextToken(DesktopContextTokenOptions{
		Secret:     []byte("too-short"),
		ProjectKey: "hos",
		EnvKey:     "production",
		Subject:    "u1",
		Context:    map[string]any{"targetingKey": "u1"},
	}); err == nil {
		t.Fatal("expected short secret error")
	}

	// Reserved ADR-0030 keys must be stripped at signing time.
	res, err := SignDesktopContextToken(DesktopContextTokenOptions{
		Secret:     []byte("0123456789abcdef0123456789abcdef"),
		ProjectKey: "hos",
		EnvKey:     "production",
		Subject:    "u1",
		Context: map[string]any{
			"targetingKey":                "u1",
			"toggle":                      map[string]any{"seg": map[string]any{"vip": true}},
			"toggle.seg.vip":              true,
			"gofeatureflag.currentDateTime": "2099-01-01T00:00:00Z",
			"clientId":                    "tenant-1",
		},
	})
	if err != nil {
		t.Fatalf("SignDesktopContextToken with reserved keys failed: %v", err)
	}
	claims, err := VerifyDesktopContextToken(res.Token, "hos", "production", [][]byte{[]byte("0123456789abcdef0123456789abcdef")}, time.Now().UTC())
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if _, ok := claims.Context["toggle"]; ok {
		t.Fatal("reserved toggle key was not stripped")
	}
	if _, ok := claims.Context["toggle.seg.vip"]; ok {
		t.Fatal("reserved toggle.seg.vip key was not stripped")
	}
	if claims.Context["clientId"] != "tenant-1" {
		t.Fatalf("expected clientId=tenant-1, got %v", claims.Context["clientId"])
	}
}

func TestDesktopContextClientMintAndRevokeViaSDKKey(t *testing.T) {
	var seenMintPath, seenMintAuth, seenRevokePath, seenRevokeAuth string
	var seenMintPayload, seenRevokePayload map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/projects/hos/environments/prod/desktop/context-tokens":
			seenMintPath = r.URL.Path
			seenMintAuth = r.Header.Get("Authorization")
			if err := json.NewDecoder(r.Body).Decode(&seenMintPayload); err != nil {
				t.Errorf("decode mint request: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":                     "hdr.payload.sig",
				"jti":                       "jti-mint-1",
				"kid":                       "desktop.ctx.hos.prod:v1",
				"secretKey":                 "desktop.ctx.hos.prod",
				"signingKeyAutoProvisioned": true,
				"issuedAt":                  "2026-12-31T15:00:00Z",
				"expiresAt":                 "2026-12-31T15:15:00Z",
				"refreshAfterSeconds":       720,
				"toggleUrl":                 "https://toggle.example.com",
				"projectKey":                "hos",
				"envKey":                    "prod",
			})
		case "/api/v1/projects/hos/environments/prod/desktop/context-tokens/revoke":
			seenRevokePath = r.URL.Path
			seenRevokeAuth = r.Header.Get("Authorization")
			if err := json.NewDecoder(r.Body).Decode(&seenRevokePayload); err != nil {
				t.Errorf("decode revoke request: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"revoked":        true,
				"projectKey":     "hos",
				"envKey":         "prod",
				"subject":        "usr_hos_42",
				"reason":         "logout",
				"effectiveUntil": "2026-12-31T16:00:00Z",
			})
		case "/api/v1/projects/hos/environments/staging/desktop/context-tokens":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"title":  "Environment Scope Mismatch",
				"detail": "SDK key is scoped to prod, not staging",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Derive origin cleanly even when configured with an OFREP/relay endpoint path.
	client := NewDesktopContextClient(DesktopContextClientConfig{
		BaseURL:    srv.URL + "/ofrep/v1/evaluate/flags",
		APIKey:     "tgl_sdk_prod_secret123",
		HTTPClient: srv.Client(),
	})

	mintResp, err := client.MintDesktopContextToken(context.Background(), MintDesktopContextTokenRequest{
		ProjectKey: "hos",
		EnvKey:     "prod",
		Subject:    "usr_hos_42",
		TTLSeconds: 900,
		Email:      "agent.smith@ttecdigital.com",
		Tenant:     "acme",
		Subtenant:  "acme-west",
		Project:    "hos-prog-alpha",
		LOB:        "healthcare",
		ClientID:   "cli_acme_01",
		Roles:      []string{"agent", "supervisor"},
		Groups:     []string{"us-east-queue"},
		Context: map[string]any{
			"toggle.seg.spoof": true, // must be stripped before send
			"region":           "us-east1",
		},
	})
	if err != nil {
		t.Fatalf("MintDesktopContextToken failed: %v", err)
	}
	if seenMintPath != "/api/v1/projects/hos/environments/prod/desktop/context-tokens" {
		t.Fatalf("unexpected mint path: %q", seenMintPath)
	}
	if seenMintAuth != "Bearer tgl_sdk_prod_secret123" {
		t.Fatalf("unexpected mint auth: %q", seenMintAuth)
	}
	if mintResp.Token != "hdr.payload.sig" || mintResp.KeyID != "desktop.ctx.hos.prod:v1" || !mintResp.SigningKeyAutoProvisioned {
		t.Fatalf("unexpected mint response: %+v", mintResp)
	}
	ctxObj, ok := seenMintPayload["ctx"].(map[string]any)
	if !ok {
		t.Fatalf("expected ctx map in mint payload, got %#v", seenMintPayload["ctx"])
	}
	for k, want := range map[string]string{
		"targetingKey": "usr_hos_42",
		"email":        "agent.smith@ttecdigital.com",
		"tenant":       "acme",
		"subtenant":    "acme-west",
		"project":      "hos-prog-alpha",
		"lob":          "healthcare",
		"clientId":     "cli_acme_01",
		"region":       "us-east1",
	} {
		if ctxObj[k] != want {
			t.Fatalf("expected ctx[%q]=%q, got %#v", k, want, ctxObj[k])
		}
	}
	if _, leaked := ctxObj["toggle.seg.spoof"]; leaked {
		t.Fatal("reserved toggle.* key must be stripped before sending")
	}

	// Subject-wide revocation (logout / password reset / RevokeAll)
	revResp, err := client.RevokeDesktopContextToken(context.Background(), RevokeDesktopContextTokenRequest{
		ProjectKey: "hos",
		EnvKey:     "prod",
		Subject:    "usr_hos_42",
		Reason:     "logout",
	})
	if err != nil {
		t.Fatalf("RevokeDesktopContextToken failed: %v", err)
	}
	if seenRevokePath != "/api/v1/projects/hos/environments/prod/desktop/context-tokens/revoke" {
		t.Fatalf("unexpected revoke path: %q", seenRevokePath)
	}
	if seenRevokeAuth != "Bearer tgl_sdk_prod_secret123" {
		t.Fatalf("unexpected revoke auth: %q", seenRevokeAuth)
	}
	if !revResp.Revoked || revResp.Subject != "usr_hos_42" || seenRevokePayload["sub"] != "usr_hos_42" {
		t.Fatalf("unexpected revoke response/payload: resp=%+v payload=%+v", revResp, seenRevokePayload)
	}

	// Cross-env 403 surfaces as typed *DesktopContextAPIError
	_, err = client.MintDesktopContextToken(context.Background(), MintDesktopContextTokenRequest{
		ProjectKey: "hos",
		EnvKey:     "staging",
		Subject:    "usr_hos_42",
	})
	var apiErr *DesktopContextAPIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 DesktopContextAPIError, got %v", err)
	}

	// Runtime convenience methods reuse configured tgl_sdk_* key & endpoint
	rt := InitRuntime(
		context.Background(),
		"hos-core-api-test",
		WithEndpoint(srv.URL+"/ofrep/v1/evaluate/flags"),
		WithAPIKey("tgl_sdk_prod_secret123"),
		WithHTTPClient(srv.Client()),
		WithStaticFlags(FlagDocument{}),
		WithMode(ModeLocal),
	)
	defer func() { _ = rt.Shutdown(context.Background()) }()

	rtResp, err := rt.MintDesktopContextToken(context.Background(), MintDesktopContextTokenRequest{
		ProjectKey: "hos",
		EnvKey:     "prod",
		Subject:    "usr_hos_42",
		Email:      "agent.smith@ttecdigital.com",
		Tenant:     "acme",
	})
	if err != nil || rtResp.Token != "hdr.payload.sig" {
		t.Fatalf("Runtime.MintDesktopContextToken failed: resp=%+v err=%v", rtResp, err)
	}
	rtRev, err := rt.RevokeDesktopContextToken(context.Background(), RevokeDesktopContextTokenRequest{
		ProjectKey: "hos",
		EnvKey:     "prod",
		JTI:        "jti-mint-1",
	})
	if err != nil || !rtRev.Revoked {
		t.Fatalf("Runtime.RevokeDesktopContextToken failed: resp=%+v err=%v", rtRev, err)
	}
}
