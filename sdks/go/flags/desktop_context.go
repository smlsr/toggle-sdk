// SPDX-License-Identifier: MIT
package flags

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// DesktopContextTokenType is the JWS typ header mandated by ADR-0031 for Mode B context tokens.
	DesktopContextTokenType = "toggle-desktop-ctx+jwt"
	// DesktopContextAudiencePrefix precedes "<projectKey>:<envKey>" in the aud claim.
	DesktopContextAudiencePrefix = "toggle:ofrep:"
	// DefaultDesktopContextTokenTTL is the recommended 15-minute lifetime for signed context tokens.
	DefaultDesktopContextTokenTTL = 15 * time.Minute
	// MaxDesktopContextTokenTTL is the hard ceiling enforced by Toggle (30 minutes).
	MaxDesktopContextTokenTTL = 30 * time.Minute
	// MinDesktopContextSecretBytes enforces 256-bit minimum HMAC signing keys.
	MinDesktopContextSecretBytes = 32
)

// DesktopContextTokenOptions configures Mode B HS256 X-Toggle-Context-Token minting
// for backend services (such as HOS) serving native C++ desktop clients.
type DesktopContextTokenOptions struct {
	// Secret is the shared 256-bit+ HMAC secret (desktop.ctx.<project>.<env>) managed in Toggle.
	Secret []byte
	// KeyID is the optional key version identifier (kid header) for dual-key rotation.
	KeyID string
	// Issuer identifies the signing backend (default: "hos-backend").
	Issuer string
	// ProjectKey is the Toggle project key (used to construct aud = "toggle:ofrep:<project>:<env>").
	ProjectKey string
	// EnvKey is the Toggle environment key.
	EnvKey string
	// Subject is the verified user/subject identifier (sub claim; defaults to Context["targetingKey"]).
	Subject string
	// Context holds the server-verified evaluation context attributes.
	// Reserved ADR-0030 keys (toggle, toggle.*, gofeatureflag.currentDateTime) are stripped automatically.
	Context map[string]any
	// TTL is the token lifetime (defaults to 15m; must not exceed 30m).
	TTL time.Duration
	// Now overrides the signing timestamp (for deterministic tests). Defaults to time.Now().UTC().
	Now time.Time
	// JTI overrides the unique token identifier (for deterministic tests). Defaults to a random UUIDv4.
	JTI string
}

// DesktopContextTokenClaims represents the verified payload of a Mode B X-Toggle-Context-Token.
type DesktopContextTokenClaims struct {
	Issuer   string         `json:"iss"`
	Subject  string         `json:"sub"`
	Audience string         `json:"aud"`
	IssuedAt int64          `json:"iat"`
	Expires  int64          `json:"exp"`
	JTI      string         `json:"jti"`
	Context  map[string]any `json:"ctx"`
}

// DesktopContextTokenResult holds the minted JWS compact token and refresh metadata.
type DesktopContextTokenResult struct {
	Token               string    `json:"token"`
	JTI                 string    `json:"jti"`
	IssuedAt            time.Time `json:"issuedAt"`
	ExpiresAt           time.Time `json:"expiresAt"`
	RefreshAfterSeconds int       `json:"refreshAfterSeconds"`
}

type desktopTokenHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

// SignDesktopContextToken mints a short-lived HS256 JWS compact token suitable for
// the X-Toggle-Context-Token header (ADR-0031 Mode B). Zero network calls required.
func SignDesktopContextToken(opts DesktopContextTokenOptions) (DesktopContextTokenResult, error) {
	if len(opts.Secret) < MinDesktopContextSecretBytes {
		return DesktopContextTokenResult{}, fmt.Errorf("desktop context secret must be at least %d bytes", MinDesktopContextSecretBytes)
	}
	pk := strings.TrimSpace(opts.ProjectKey)
	ek := strings.TrimSpace(opts.EnvKey)
	if pk == "" || ek == "" {
		return DesktopContextTokenResult{}, errors.New("projectKey and envKey are required")
	}

	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultDesktopContextTokenTTL
	}
	if ttl > MaxDesktopContextTokenTTL {
		return DesktopContextTokenResult{}, fmt.Errorf("ttl %s exceeds maximum %s", ttl, MaxDesktopContextTokenTTL)
	}

	cleanCtx := sanitizeDesktopContextMap(opts.Context)
	sub := strings.TrimSpace(opts.Subject)
	if sub == "" {
		if tk, ok := cleanCtx["targetingKey"].(string); ok {
			sub = strings.TrimSpace(tk)
		}
	}
	if sub == "" {
		return DesktopContextTokenResult{}, errors.New("subject or context.targetingKey is required")
	}
	if tk, ok := cleanCtx["targetingKey"].(string); !ok || strings.TrimSpace(tk) == "" {
		cleanCtx["targetingKey"] = sub
	}

	iss := strings.TrimSpace(opts.Issuer)
	if iss == "" {
		iss = "hos-backend"
	}

	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	iat := now.Truncate(time.Second)
	exp := iat.Add(ttl)

	jti := strings.TrimSpace(opts.JTI)
	if jti == "" {
		var err error
		jti, err = newRandomUUIDv4()
		if err != nil {
			return DesktopContextTokenResult{}, fmt.Errorf("generate jti: %w", err)
		}
	}

	hdrBytes, err := json.Marshal(desktopTokenHeader{
		Alg: "HS256",
		Typ: DesktopContextTokenType,
		Kid: strings.TrimSpace(opts.KeyID),
	})
	if err != nil {
		return DesktopContextTokenResult{}, fmt.Errorf("marshal header: %w", err)
	}
	claimsBytes, err := json.Marshal(DesktopContextTokenClaims{
		Issuer:   iss,
		Subject:  sub,
		Audience: DesktopContextAudiencePrefix + pk + ":" + ek,
		IssuedAt: iat.Unix(),
		Expires:  exp.Unix(),
		JTI:      jti,
		Context:  cleanCtx,
	})
	if err != nil {
		return DesktopContextTokenResult{}, fmt.Errorf("marshal claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(claimsBytes)
	mac := hmac.New(sha256.New, opts.Secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	refreshAfter := int(ttl.Seconds() * 0.8)
	if refreshAfter < 30 {
		refreshAfter = int(ttl.Seconds()) / 2
	}
	if refreshAfter < 1 {
		refreshAfter = 1
	}

	return DesktopContextTokenResult{
		Token:               signingInput + "." + sig,
		JTI:                 jti,
		IssuedAt:            iat,
		ExpiresAt:           exp,
		RefreshAfterSeconds: refreshAfter,
	}, nil
}

// VerifyDesktopContextToken verifies an HS256 Mode B token against one or more candidate secrets
// (supporting dual-key grace rotation) and validates typ, alg, aud, exp, and TTL bounds.
func VerifyDesktopContextToken(token string, projectKey, envKey string, secrets [][]byte, now time.Time) (DesktopContextTokenClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return DesktopContextTokenClaims{}, errors.New("malformed JWS compact token")
	}

	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return DesktopContextTokenClaims{}, fmt.Errorf("decode header: %w", err)
	}
	var hdr desktopTokenHeader
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return DesktopContextTokenClaims{}, fmt.Errorf("parse header: %w", err)
	}
	if hdr.Alg != "HS256" {
		return DesktopContextTokenClaims{}, fmt.Errorf("unsupported alg %q (expected HS256)", hdr.Alg)
	}
	if hdr.Typ != DesktopContextTokenType {
		return DesktopContextTokenClaims{}, fmt.Errorf("invalid typ %q (expected %s)", hdr.Typ, DesktopContextTokenType)
	}

	sigRaw, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return DesktopContextTokenClaims{}, fmt.Errorf("decode signature: %w", err)
	}
	signingInput := parts[0] + "." + parts[1]
	matched := false
	for _, secret := range secrets {
		if len(secret) < MinDesktopContextSecretBytes {
			continue
		}
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(signingInput))
		if hmac.Equal(mac.Sum(nil), sigRaw) {
			matched = true
			break
		}
	}
	if !matched {
		return DesktopContextTokenClaims{}, errors.New("invalid HMAC signature")
	}

	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return DesktopContextTokenClaims{}, fmt.Errorf("decode claims: %w", err)
	}
	var claims DesktopContextTokenClaims
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return DesktopContextTokenClaims{}, fmt.Errorf("parse claims: %w", err)
	}

	expectedAud := DesktopContextAudiencePrefix + strings.TrimSpace(projectKey) + ":" + strings.TrimSpace(envKey)
	if claims.Audience != expectedAud {
		return DesktopContextTokenClaims{}, fmt.Errorf("audience mismatch: got %q want %q", claims.Audience, expectedAud)
	}
	if strings.TrimSpace(claims.Subject) == "" || strings.TrimSpace(claims.JTI) == "" {
		return DesktopContextTokenClaims{}, errors.New("missing required sub or jti claim")
	}
	if claims.Expires <= claims.IssuedAt || time.Duration(claims.Expires-claims.IssuedAt)*time.Second > MaxDesktopContextTokenTTL {
		return DesktopContextTokenClaims{}, errors.New("token ttl out of bounds")
	}
	checkTime := now.UTC()
	if checkTime.IsZero() {
		checkTime = time.Now().UTC()
	}
	const skewSec = 30
	if checkTime.Unix() > claims.Expires+skewSec {
		return DesktopContextTokenClaims{}, errors.New("token expired")
	}
	if claims.IssuedAt > checkTime.Unix()+skewSec {
		return DesktopContextTokenClaims{}, errors.New("token issued in the future")
	}
	claims.Context = sanitizeDesktopContextMap(claims.Context)
	return claims, nil
}

func sanitizeDesktopContextMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		if IsReservedContextKey(k) {
			continue
		}
		if m, ok := v.(map[string]any); ok {
			out[k] = sanitizeDesktopContextMap(m)
		} else {
			out[k] = v
		}
	}
	return out
}

func newRandomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:]), nil
}
