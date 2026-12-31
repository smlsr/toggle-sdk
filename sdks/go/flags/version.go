package flags

import (
	"fmt"
	"regexp"
)

// Version is the 5-component Toggle Go SDK version (<c1>.<c2>.<c3>.<c4>.<7-char-hash>).
// Overridable via -ldflags "-X github.com/smlsr/toggle-sdk/sdks/go/flags.Version=...".
var Version = "1.0.0.10.970e050"

// VersionHeader is the HTTP header carrying the Toggle 5-component version.
const VersionHeader = "X-Toggle-Version"

// InstrumentationScopeName is the OpenTelemetry meter scope name for the Toggle Go SDK.
const InstrumentationScopeName = "github.com/smlsr/toggle-sdk/sdks/go"

var versionPattern = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+\.[0-9a-f]{7}$`)

// ValidateVersion reports whether v matches Toggle's 5-component version format.
func ValidateVersion(v string) bool {
	return versionPattern.MatchString(v)
}

// UserAgent returns the standard Toggle Go SDK User-Agent header value.
func UserAgent() string {
	return fmt.Sprintf("toggle-go/%s", Version)
}
