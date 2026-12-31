// SPDX-License-Identifier: MIT
package flags

import (
	"encoding/json"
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
