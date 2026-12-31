// SPDX-License-Identifier: MIT
package flags

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

// DesktopContextClientConfig configures Toggle-managed server-to-server Mode B desktop context
// token minting and revocation using a single environment-scoped tgl_sdk_<env>_* key.
type DesktopContextClientConfig struct {
	// BaseURL is the Toggle control plane origin (e.g. "https://toggle.example.com").
	// If an OFREP/relay path suffix is present, its scheme+host origin is derived automatically.
	BaseURL string
	// APIKey is the environment-scoped Server SDK key (tgl_sdk_<env>_*).
	APIKey string
	// HTTPClient is optional; defaults to a client with a 5-second timeout.
	HTTPClient *http.Client
}

// DesktopContextClient calls Toggle's server-to-server Mode B desktop context-token endpoints
// without storing any local HMAC signing secrets in the calling backend (e.g. HumanifyOS core-api).
type DesktopContextClient struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

// MintDesktopContextTokenRequest describes the verified user/tenancy claims to mint into a
// short-lived HS256 X-Toggle-Context-Token via Toggle's KMS-backed signing key.
type MintDesktopContextTokenRequest struct {
	ProjectKey   string         `json:"-"`
	EnvKey       string         `json:"-"`
	Subject      string         `json:"sub,omitempty"`
	TargetingKey string         `json:"targetingKey,omitempty"`
	Issuer       string         `json:"issuer,omitempty"`
	TTLSeconds   int            `json:"ttlSeconds,omitempty"`
	Email        string         `json:"email,omitempty"`
	Tenant       string         `json:"tenant,omitempty"`
	Subtenant    string         `json:"subtenant,omitempty"`
	Project      string         `json:"project,omitempty"`
	LOB          string         `json:"lob,omitempty"`
	ClientID     string         `json:"clientId,omitempty"`
	Roles        []string       `json:"roles,omitempty"`
	Groups       []string       `json:"groups,omitempty"`
	Context      map[string]any `json:"ctx,omitempty"`
}

// MintDesktopContextTokenResponse is returned by Toggle's server-to-server Mode B mint endpoint.
type MintDesktopContextTokenResponse struct {
	Token                     string    `json:"token"`
	JTI                       string    `json:"jti"`
	KeyID                     string    `json:"kid"`
	SecretKey                 string    `json:"secretKey"`
	SigningKeyAutoProvisioned bool      `json:"signingKeyAutoProvisioned"`
	IssuedAt                  time.Time `json:"issuedAt"`
	ExpiresAt                 time.Time `json:"expiresAt"`
	RefreshAfterSeconds       int       `json:"refreshAfterSeconds"`
	ToggleURL                 string    `json:"toggleUrl"`
	ProjectKey                string    `json:"projectKey"`
	EnvKey                    string    `json:"envKey"`
}

// RevokeDesktopContextTokenRequest revokes a single token (JTI) and/or all tokens for a user (Subject).
type RevokeDesktopContextTokenRequest struct {
	ProjectKey string `json:"-"`
	EnvKey     string `json:"-"`
	JTI        string `json:"jti,omitempty"`
	Subject    string `json:"sub,omitempty"`
	Reason     string `json:"reason,omitempty"`
	TTLSeconds int    `json:"ttlSeconds,omitempty"`
}

// RevokeDesktopContextTokenResponse is returned by Toggle's server-to-server Mode B revoke endpoint.
type RevokeDesktopContextTokenResponse struct {
	Revoked        bool      `json:"revoked"`
	ProjectKey     string    `json:"projectKey"`
	EnvKey         string    `json:"envKey"`
	JTI            string    `json:"jti,omitempty"`
	Subject        string    `json:"subject,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	EffectiveUntil time.Time `json:"effectiveUntil,omitempty"`
}

// DesktopContextAPIError represents a non-2xx HTTP response from Toggle's desktop context-token API.
type DesktopContextAPIError struct {
	StatusCode int
	Title      string
	Detail     string
	Body       string
}

func (e *DesktopContextAPIError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("toggle desktop context API %d (%s): %s", e.StatusCode, e.Title, e.Detail)
	}
	return fmt.Sprintf("toggle desktop context API %d: %s", e.StatusCode, strings.TrimSpace(e.Body))
}

// DeriveControlPlaneOrigin extracts "<scheme>://<host>" from a Toggle or relay endpoint URL.
func DeriveControlPlaneOrigin(rawEndpoint string) string {
	trimmed := strings.TrimSpace(rawEndpoint)
	if isDisabledValue(trimmed) {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// NewDesktopContextClient constructs a typed HTTP client for Toggle's Mode B mint & revoke endpoints.
func NewDesktopContextClient(cfg DesktopContextClientConfig) *DesktopContextClient {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	base := DeriveControlPlaneOrigin(cfg.BaseURL)
	if base == "" {
		base = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	}
	return &DesktopContextClient{
		baseURL:    base,
		apiKey:     strings.TrimSpace(cfg.APIKey),
		httpClient: hc,
	}
}

// MintDesktopContextToken calls POST /api/v1/projects/{projectKey}/environments/{envKey}/desktop/context-tokens
// authenticated by the configured environment-scoped tgl_sdk_* Server SDK key.
func (c *DesktopContextClient) MintDesktopContextToken(
	ctx context.Context,
	req MintDesktopContextTokenRequest,
) (MintDesktopContextTokenResponse, error) {
	if c == nil || c.baseURL == "" || c.apiKey == "" {
		return MintDesktopContextTokenResponse{}, errors.New("desktop context client requires baseURL and apiKey")
	}
	pk := strings.TrimSpace(req.ProjectKey)
	ek := strings.TrimSpace(req.EnvKey)
	if pk == "" || ek == "" {
		return MintDesktopContextTokenResponse{}, errors.New("projectKey and envKey are required")
	}

	ctxMap := sanitizeDesktopContextMap(req.Context)
	setStr := func(k, v string) {
		v = strings.TrimSpace(v)
		if v != "" {
			if existing, ok := ctxMap[k].(string); !ok || strings.TrimSpace(existing) == "" {
				ctxMap[k] = v
			}
		}
	}
	setStr("email", req.Email)
	setStr("tenant", req.Tenant)
	setStr("subtenant", req.Subtenant)
	setStr("project", req.Project)
	setStr("lob", req.LOB)
	setStr("clientId", req.ClientID)
	if len(req.Roles) > 0 {
		if _, exists := ctxMap["roles"]; !exists {
			ctxMap["roles"] = req.Roles
		}
	}
	if len(req.Groups) > 0 {
		if _, exists := ctxMap["groups"]; !exists {
			ctxMap["groups"] = req.Groups
		}
	}

	sub := strings.TrimSpace(req.Subject)
	if sub == "" {
		sub = strings.TrimSpace(req.TargetingKey)
	}
	if sub == "" {
		if tk, ok := ctxMap["targetingKey"].(string); ok {
			sub = strings.TrimSpace(tk)
		}
	}
	if sub == "" {
		return MintDesktopContextTokenResponse{}, errors.New("subject or targetingKey is required")
	}
	if tk, ok := ctxMap["targetingKey"].(string); !ok || strings.TrimSpace(tk) == "" {
		ctxMap["targetingKey"] = sub
	}

	payload := map[string]any{
		"sub":          sub,
		"targetingKey": sub,
		"ctx":          ctxMap,
	}
	if iss := strings.TrimSpace(req.Issuer); iss != "" {
		payload["issuer"] = iss
	}
	if req.TTLSeconds > 0 {
		payload["ttlSeconds"] = req.TTLSeconds
	}
	if v := strings.TrimSpace(req.Email); v != "" {
		payload["email"] = v
	}
	if v := strings.TrimSpace(req.Tenant); v != "" {
		payload["tenant"] = v
	}
	if v := strings.TrimSpace(req.Subtenant); v != "" {
		payload["subtenant"] = v
	}
	if v := strings.TrimSpace(req.Project); v != "" {
		payload["project"] = v
	}
	if v := strings.TrimSpace(req.LOB); v != "" {
		payload["lob"] = v
	}
	if v := strings.TrimSpace(req.ClientID); v != "" {
		payload["clientId"] = v
	}
	if len(req.Roles) > 0 {
		payload["roles"] = req.Roles
	}
	if len(req.Groups) > 0 {
		payload["groups"] = req.Groups
	}

	endpoint := fmt.Sprintf(
		"%s/api/v1/projects/%s/environments/%s/desktop/context-tokens",
		c.baseURL,
		url.PathEscape(pk),
		url.PathEscape(ek),
	)
	var out MintDesktopContextTokenResponse
	if err := c.doJSON(ctx, endpoint, payload, &out); err != nil {
		return MintDesktopContextTokenResponse{}, err
	}
	return out, nil
}

// RevokeDesktopContextToken calls POST /api/v1/projects/{projectKey}/environments/{envKey}/desktop/context-tokens/revoke
// authenticated by the configured environment-scoped tgl_sdk_* Server SDK key.
func (c *DesktopContextClient) RevokeDesktopContextToken(
	ctx context.Context,
	req RevokeDesktopContextTokenRequest,
) (RevokeDesktopContextTokenResponse, error) {
	if c == nil || c.baseURL == "" || c.apiKey == "" {
		return RevokeDesktopContextTokenResponse{}, errors.New("desktop context client requires baseURL and apiKey")
	}
	pk := strings.TrimSpace(req.ProjectKey)
	ek := strings.TrimSpace(req.EnvKey)
	if pk == "" || ek == "" {
		return RevokeDesktopContextTokenResponse{}, errors.New("projectKey and envKey are required")
	}
	jti := strings.TrimSpace(req.JTI)
	sub := strings.TrimSpace(req.Subject)
	if jti == "" && sub == "" {
		return RevokeDesktopContextTokenResponse{}, errors.New("at least one of jti or subject is required")
	}

	payload := map[string]any{}
	if jti != "" {
		payload["jti"] = jti
	}
	if sub != "" {
		payload["sub"] = sub
	}
	if reason := strings.TrimSpace(req.Reason); reason != "" {
		payload["reason"] = reason
	}
	if req.TTLSeconds > 0 {
		payload["ttlSeconds"] = req.TTLSeconds
	}

	endpoint := fmt.Sprintf(
		"%s/api/v1/projects/%s/environments/%s/desktop/context-tokens/revoke",
		c.baseURL,
		url.PathEscape(pk),
		url.PathEscape(ek),
	)
	var out RevokeDesktopContextTokenResponse
	if err := c.doJSON(ctx, endpoint, payload, &out); err != nil {
		return RevokeDesktopContextTokenResponse{}, err
	}
	return out, nil
}

func (c *DesktopContextClient) doJSON(ctx context.Context, endpoint string, body any, dst any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal desktop context request: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("create desktop context request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("X-API-Key", c.apiKey)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("desktop context request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read desktop context response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &DesktopContextAPIError{
			StatusCode: resp.StatusCode,
			Body:       string(respBytes),
		}
		var prob struct {
			Title  string `json:"title"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(respBytes, &prob) == nil {
			apiErr.Title = prob.Title
			apiErr.Detail = prob.Detail
		}
		return apiErr
	}
	if err := json.Unmarshal(respBytes, dst); err != nil {
		return fmt.Errorf("decode desktop context response: %w", err)
	}
	return nil
}
