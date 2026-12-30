package flags

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// State represents the runtime operational state of the Toggle SDK.
type State string

const (
	// StateOff indicates the SDK is dormant and serving code defaults without network I/O.
	StateOff State = "off"
	// StateOn indicates the SDK provider is initialized and evaluating flags normally.
	StateOn State = "on"
	// StateDegraded indicates the relay/control plane was unreachable and background retries are active.
	StateDegraded State = "degraded"
	// StateMisconfigured indicates a non-fatal configuration defect (e.g., missing API key or hash pepper).
	StateMisconfigured State = "misconfigured"
)

// EvaluationMode selects whether evaluations run locally in-process or remotely via OFREP.
type EvaluationMode string

const (
	// ModeLocal evaluates GOFF flag rules in-process from an atomically swapped cached document.
	ModeLocal EvaluationMode = "local"
	// ModeOFREP evaluates flags remotely against an OFREP-compatible endpoint.
	ModeOFREP EvaluationMode = "ofrep"
)

func isDisabledValue(v string) bool {
	trimmed := strings.TrimSpace(v)
	return trimmed == "" || strings.EqualFold(trimmed, "disabled")
}

func isKillSwitchOff(envValue string) bool {
	switch strings.ToLower(strings.TrimSpace(envValue)) {
	case "false", "0", "off", "no":
		return true
	default:
		return false
	}
}

func resolveEnvFirst(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func resolveKillSwitchOff() bool {
	if v, ok := os.LookupEnv("FEATURE_FLAGS_ENABLED"); ok && isKillSwitchOff(v) {
		return true
	}
	if v, ok := os.LookupEnv("TOGGLE_ENABLED"); ok && isKillSwitchOff(v) {
		return true
	}
	return false
}

func parseDurationMsEnv(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return fallback
	}
	return time.Duration(ms) * time.Millisecond
}
