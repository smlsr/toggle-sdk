package flags

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/open-feature/go-sdk/openfeature"
)

// Scope builds an OpenFeature EvaluationContext from verified application claims.
type Scope interface {
	EvalCtx() openfeature.EvaluationContext
	TargetingKey() string
}

// Hash computes a keyed HMAC-SHA256 truncated to 16 lowercase hex characters
// per Blueprint §12.3. If pepper or value is empty, it returns ("", false) so
// callers omit the sensitive attribute instead of hashing with an empty key.
func Hash(value, pepper string) (string, bool) {
	v := strings.TrimSpace(value)
	p := strings.TrimSpace(pepper)
	if v == "" || p == "" {
		return "", false
	}
	mac := hmac.New(sha256.New, []byte(p))
	_, _ = mac.Write([]byte(v))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:8]), true
}

// HOSScope holds verified evaluation context attributes for HumanifyOS services
// (hos-admin and hos-quality flag sets).
type HOSScope struct {
	TenantID    string
	SubTenantID string
	LOBID       string
	ProjectID   string
	UserID      string
	Role        string
	Service     string
	AppVersion  string
	// ActorID records the real operator during "open as" impersonation for audit
	// logs without sending it as a targeting attribute.
	ActorID string
}

// TargetingKey returns the primary bucketing key for HOS (tenantId).
func (s HOSScope) TargetingKey() string {
	return strings.TrimSpace(s.TenantID)
}

// EvalCtx converts HOSScope into an OpenFeature EvaluationContext, dropping empty attributes.
func (s HOSScope) EvalCtx() openfeature.EvaluationContext {
	attrs := make(map[string]any, 8)
	setNonEmpty(attrs, "tenantId", s.TenantID)
	setNonEmpty(attrs, "subTenantId", s.SubTenantID)
	setNonEmpty(attrs, "lobId", s.LOBID)
	setNonEmpty(attrs, "projectId", s.ProjectID)
	setNonEmpty(attrs, "userId", s.UserID)
	setNonEmpty(attrs, "role", s.Role)
	setNonEmpty(attrs, "service", s.Service)
	setNonEmpty(attrs, "appVersion", s.AppVersion)
	return openfeature.NewEvaluationContext(s.TargetingKey(), attrs)
}

// ADDIScope holds verified evaluation context attributes for ADDI services
// (addi flag set). DirectoryTN is never transmitted raw; it is HMAC-hashed using Pepper.
type ADDIScope struct {
	TenantID    string
	SubTenantID string
	DirectoryTN string
	// Pepper is the environment-scoped FLAGS_HASH_PEPPER secret.
	Pepper     string
	SourceLang string
	TargetLang string
	Service    string
	AppVersion string
}

// TargetingKey returns the primary bucketing key for ADDI (tenantId).
func (s ADDIScope) TargetingKey() string {
	return strings.TrimSpace(s.TenantID)
}

// MissingPepper reports whether DirectoryTN was supplied without a non-empty hash pepper.
func (s ADDIScope) MissingPepper() bool {
	return strings.TrimSpace(s.DirectoryTN) != "" && strings.TrimSpace(s.Pepper) == ""
}

// EvalCtx converts ADDIScope into an OpenFeature EvaluationContext.
// Raw DirectoryTN is never included; directoryTnHash is included only when Pepper is set.
func (s ADDIScope) EvalCtx() openfeature.EvaluationContext {
	attrs := make(map[string]any, 7)
	setNonEmpty(attrs, "tenantId", s.TenantID)
	setNonEmpty(attrs, "subTenantId", s.SubTenantID)
	if hashed, ok := Hash(s.DirectoryTN, s.Pepper); ok {
		attrs["directoryTnHash"] = hashed
	}
	setNonEmpty(attrs, "sourceLang", s.SourceLang)
	setNonEmpty(attrs, "targetLang", s.TargetLang)
	setNonEmpty(attrs, "service", s.Service)
	setNonEmpty(attrs, "appVersion", s.AppVersion)
	return openfeature.NewEvaluationContext(s.TargetingKey(), attrs)
}

// EdgeScope holds verified evaluation context attributes for Local/Edge deployments.
type EdgeScope struct {
	TenantID   string
	SiteID     string
	Service    string
	AppVersion string
}

// TargetingKey returns the primary bucketing key for Edge (tenantId).
func (s EdgeScope) TargetingKey() string {
	return strings.TrimSpace(s.TenantID)
}

// EvalCtx converts EdgeScope into an OpenFeature EvaluationContext.
func (s EdgeScope) EvalCtx() openfeature.EvaluationContext {
	attrs := make(map[string]any, 4)
	setNonEmpty(attrs, "tenantId", s.TenantID)
	setNonEmpty(attrs, "siteId", s.SiteID)
	setNonEmpty(attrs, "service", s.Service)
	setNonEmpty(attrs, "appVersion", s.AppVersion)
	return openfeature.NewEvaluationContext(s.TargetingKey(), attrs)
}

// ProjectScope is a generic scope builder for any Toggle N-project context schema.
type ProjectScope struct {
	Project      string
	Key          string
	Attributes   map[string]any
	SensitiveRaw map[string]string
	Pepper       string
}

// TargetingKey returns the configured targeting key.
func (s ProjectScope) TargetingKey() string {
	return strings.TrimSpace(s.Key)
}

// EvalCtx converts ProjectScope into an OpenFeature EvaluationContext,
// hashing any SensitiveRaw entries into "<name>Hash" attributes when Pepper is set.
func (s ProjectScope) EvalCtx() openfeature.EvaluationContext {
	attrs := make(map[string]any, len(s.Attributes)+len(s.SensitiveRaw)+1)
	setNonEmpty(attrs, "project", s.Project)
	for k, v := range s.Attributes {
		if str, ok := v.(string); ok {
			setNonEmpty(attrs, k, str)
			continue
		}
		if v != nil {
			attrs[k] = v
		}
	}
	for k, raw := range s.SensitiveRaw {
		if hashed, ok := Hash(raw, s.Pepper); ok {
			attrs[k+"Hash"] = hashed
		}
	}
	return openfeature.NewEvaluationContext(s.TargetingKey(), attrs)
}

func setNonEmpty(attrs map[string]any, key, value string) {
	if trimmed := strings.TrimSpace(value); trimmed != "" {
		attrs[key] = trimmed
	}
}

// Claims represents verified request identity attached to a context.
type Claims struct {
	Subject string
	Scope   Scope
}

type claimsContextKey struct{}

// WithClaims stores verified request claims on ctx.
func WithClaims(ctx context.Context, claims Claims) context.Context {
	return context.WithValue(ctx, claimsContextKey{}, claims)
}

// ClaimsFromContext retrieves verified request claims from ctx.
func ClaimsFromContext(ctx context.Context) (Claims, bool) {
	c, ok := ctx.Value(claimsContextKey{}).(Claims)
	return c, ok
}

// ContextWithScope binds a Scope onto ctx as OpenFeature evaluation context.
func ContextWithScope(ctx context.Context, scope Scope) context.Context {
	if scope == nil {
		return ctx
	}
	return openfeature.ContextWithEvaluationContext(ctx, scope.EvalCtx())
}
