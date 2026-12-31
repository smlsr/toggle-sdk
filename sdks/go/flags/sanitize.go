package flags

import (
	"strings"

	"github.com/open-feature/go-sdk/openfeature"
	"github.com/thomaspoignant/go-feature-flag/modules/core/ffcontext"
)

const (
	reservedToggleNamespace      = "toggle"
	reservedTogglePrefix         = "toggle."
	reservedGOFFNamespace        = "gofeatureflag"
	reservedGOFFCurrentDateTime  = "gofeatureflag.currentdatetime"
	reservedCurrentDateTimeField = "currentdatetime"
)

func normalizeContextKey(key string) string {
	return strings.ToLower(strings.TrimSpace(key))
}

// IsReservedContextKey reports whether key falls inside Toggle's reserved
// ingress anti-spoofing namespace (ADR-0030): `toggle`, `toggle.*`, or
// `gofeatureflag.currentDateTime` (case-insensitive and whitespace-trimmed).
func IsReservedContextKey(key string) bool {
	norm := normalizeContextKey(key)
	if norm == reservedToggleNamespace || strings.HasPrefix(norm, reservedTogglePrefix) {
		return true
	}
	return norm == reservedGOFFCurrentDateTime
}

// SanitizeEvaluationContext returns a shallow-cloned copy of flatCtx with all
// caller-supplied reserved keys (`toggle`, `toggle.*`, `gofeatureflag.currentDateTime`,
// and nested `gofeatureflag.currentDateTime` across map[string]any, map[string]string,
// and ffcontext.GoffContextSpecifics) removed without mutating flatCtx.
// The second return value reports how many reserved keys/fields were stripped.
func SanitizeEvaluationContext(flatCtx openfeature.FlattenedContext) (openfeature.FlattenedContext, int) {
	if len(flatCtx) == 0 {
		return openfeature.FlattenedContext{}, 0
	}

	cleaned := make(openfeature.FlattenedContext, len(flatCtx))
	stripped := 0

	for k, v := range flatCtx {
		if IsReservedContextKey(k) {
			stripped++
			continue
		}
		if normalizeContextKey(k) == reservedGOFFNamespace {
			switch nested := v.(type) {
			case map[string]any:
				cloned := make(map[string]any, len(nested))
				removed := 0
				for nk, nv := range nested {
					if normalizeContextKey(nk) == reservedCurrentDateTimeField {
						removed++
						continue
					}
					cloned[nk] = nv
				}
				if removed > 0 {
					stripped += removed
					if len(cloned) > 0 {
						cleaned[k] = cloned
					}
					continue
				}
			case map[string]string:
				cloned := make(map[string]string, len(nested))
				removed := 0
				for nk, nv := range nested {
					if normalizeContextKey(nk) == reservedCurrentDateTimeField {
						removed++
						continue
					}
					cloned[nk] = nv
				}
				if removed > 0 {
					stripped += removed
					if len(cloned) > 0 {
						cleaned[k] = cloned
					}
					continue
				}
			case ffcontext.GoffContextSpecifics:
				if nested.CurrentDateTime != nil {
					stripped++
					cloned := nested
					cloned.CurrentDateTime = nil
					if len(cloned.FlagList) > 0 || len(cloned.ExporterMetadata) > 0 {
						cleaned[k] = cloned
					}
					continue
				}
			case *ffcontext.GoffContextSpecifics:
				if nested != nil && nested.CurrentDateTime != nil {
					stripped++
					cloned := *nested
					cloned.CurrentDateTime = nil
					if len(cloned.FlagList) > 0 || len(cloned.ExporterMetadata) > 0 {
						cleaned[k] = &cloned
					}
					continue
				}
			}
		}
		cleaned[k] = v
	}

	return cleaned, stripped
}
