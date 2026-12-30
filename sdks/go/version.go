package toggle

import "github.com/smlsr/toggle-sdk/sdks/go/flags"

// Version is the 5-component Toggle Go SDK version (<c1>.<c2>.<c3>.<c4>.<7-char-hash>).
// It can be overridden at build time via:
//   -ldflags "-X github.com/smlsr/toggle-sdk/sdks/go/flags.Version=..."
var Version = flags.Version

// ValidateVersion checks whether v conforms to Toggle's 5-component versioning standard.
func ValidateVersion(v string) bool {
	return flags.ValidateVersion(v)
}
