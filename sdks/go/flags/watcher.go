package flags

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxWatcherUnknownKeys caps distinct unknown/missed flag keys buffered per flush window
	// to prevent cardinality DoS from adversarial or random flag keys.
	DefaultMaxWatcherUnknownKeys = 1000
	// WatcherOverflowFlagKey receives all additional unknown flag misses once the per-window cap is reached.
	WatcherOverflowFlagKey = "__cardinality_overflow__"
	// DefaultWatcherFlushInterval is the default periodic flush interval for cached SDK telemetry.
	DefaultWatcherFlushInterval = 15 * time.Second
)

// WatcherEvent represents one aggregated query or miss bucket flushed to /ingest/v1/watcher.
type WatcherEvent struct {
	FlagKey     string `json:"flag_key"`
	ValueKind   string `json:"value_kind"`
	Outcome     string `json:"outcome"`
	ErrorCode   string `json:"error_code,omitempty"`
	Count       int64  `json:"count"`
	FirstSeenAt string `json:"first_seen_at"`
	LastSeenAt  string `json:"last_seen_at"`
}

// WatcherBatchPayload is the POST body sent to Toggle's /ingest/v1/watcher endpoint.
type WatcherBatchPayload struct {
	SDKName     string         `json:"sdk_name"`
	SDKVersion  string         `json:"sdk_version"`
	SourceName  string         `json:"source_name,omitempty"`
	ServiceName string         `json:"service_name"`
	Source      string         `json:"source"`
	Events      []WatcherEvent `json:"events"`
}

type watcherBucketKey struct {
	flagKey   string
	valueKind string
	outcome   string
	errorCode string
}

type watcherBucket struct {
	count     int64
	firstSeen time.Time
	lastSeen  time.Time
}

// WatcherTelemetryConfig configures the bounded in-memory query & miss telemetry reporter.
type WatcherTelemetryConfig struct {
	Endpoint      string
	APIKey        string
	SourceName    string
	ServiceName   string
	HTTPClient    *http.Client
	FlushInterval time.Duration
	MaxUnknown    int
	Offline       bool
}

// WatcherTelemetry aggregates typed local SDK evaluations (hits, misses, type mismatches)
// into bounded in-memory buckets and flushes batches to /ingest/v1/watcher when connected.
// When Offline=true or Endpoint/APIKey is empty or disabled, zero network I/O is ever performed.
type WatcherTelemetry struct {
	endpoint      string
	apiKey        string
	serviceName   string
	httpClient    *http.Client
	flushInterval time.Duration
	maxUnknown    int
	offline       bool

	mu          sync.Mutex
	buckets     map[watcherBucketKey]*watcherBucket
	unknownKeys map[string]struct{}

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewWatcherTelemetry creates a bounded query & miss telemetry reporter.
func NewWatcherTelemetry(cfg WatcherTelemetryConfig) *WatcherTelemetry {
	maxUnk := cfg.MaxUnknown
	if maxUnk <= 0 {
		maxUnk = DefaultMaxWatcherUnknownKeys
	}
	interval := cfg.FlushInterval
	if interval <= 0 {
		interval = DefaultWatcherFlushInterval
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	ep := strings.TrimSpace(cfg.Endpoint)
	if isDisabledValue(ep) {
		ep = ""
	}
	return &WatcherTelemetry{
		endpoint:      ep,
		apiKey:        strings.TrimSpace(cfg.APIKey),
		serviceName:   ResolveSourceName(cfg.SourceName, cfg.ServiceName, ""),
		httpClient:    client,
		flushInterval: interval,
		maxUnknown:    maxUnk,
		offline:       cfg.Offline,
		buckets:       make(map[watcherBucketKey]*watcherBucket),
		unknownKeys:   make(map[string]struct{}),
		stopCh:        make(chan struct{}),
	}
}

// DeriveWatcherEndpoint derives `<origin>/ingest/v1/watcher` from a remote Toggle/relay HTTP(S) URL.
func DeriveWatcherEndpoint(rawEndpoint string) string {
	trimmed := strings.TrimSpace(rawEndpoint)
	if isDisabledValue(trimmed) {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/ingest/v1/watcher"
}

// CanFlush reports whether network flushing is active (strictly false when offline or unprovisioned).
func (w *WatcherTelemetry) CanFlush() bool {
	return w != nil && !w.offline && w.endpoint != "" && !isDisabledValue(w.apiKey)
}

// Record adds a single typed flag evaluation observation into the bounded in-memory bucket table.
// Strictly a no-op when network flushing is disabled so offline/dormant clients never retain memory.
func (w *WatcherTelemetry) Record(flagKey, valueKind, outcome, errorCode string) {
	if !w.CanFlush() || strings.TrimSpace(flagKey) == "" {
		return
	}
	now := time.Now().UTC()
	if valueKind == "" {
		valueKind = "unknown"
	}
	if outcome == "" {
		outcome = "hit"
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	keyFlag := flagKey
	if outcome == "miss" || outcome == "type_mismatch" || outcome == "error" {
		if _, exists := w.unknownKeys[flagKey]; !exists {
			if len(w.unknownKeys) >= w.maxUnknown {
				keyFlag = WatcherOverflowFlagKey
			} else {
				w.unknownKeys[flagKey] = struct{}{}
			}
		}
	}

	bk := watcherBucketKey{
		flagKey:   keyFlag,
		valueKind: valueKind,
		outcome:   outcome,
		errorCode: errorCode,
	}
	b, ok := w.buckets[bk]
	if !ok {
		w.buckets[bk] = &watcherBucket{
			count:     1,
			firstSeen: now,
			lastSeen:  now,
		}
		return
	}
	b.count++
	b.lastSeen = now
}

// Snapshot returns a copy of currently buffered events without clearing them.
func (w *WatcherTelemetry) Snapshot() []WatcherEvent {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.collectLocked()
}

func (w *WatcherTelemetry) drain() []WatcherEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buckets) == 0 {
		return nil
	}
	events := w.collectLocked()
	w.buckets = make(map[watcherBucketKey]*watcherBucket)
	w.unknownKeys = make(map[string]struct{})
	return events
}

func (w *WatcherTelemetry) collectLocked() []WatcherEvent {
	events := make([]WatcherEvent, 0, len(w.buckets))
	for k, b := range w.buckets {
		events = append(events, WatcherEvent{
			FlagKey:     k.flagKey,
			ValueKind:   k.valueKind,
			Outcome:     k.outcome,
			ErrorCode:   k.errorCode,
			Count:       b.count,
			FirstSeenAt: b.firstSeen.Format(time.RFC3339Nano),
			LastSeenAt:  b.lastSeen.Format(time.RFC3339Nano),
		})
	}
	return events
}

// Flush sends all buffered query/miss events to /ingest/v1/watcher.
// Strictly a no-op with zero network calls when Offline=true or Endpoint/APIKey is unset.
func (w *WatcherTelemetry) Flush(ctx context.Context) error {
	if !w.CanFlush() {
		return nil
	}
	events := w.drain()
	if len(events) == 0 {
		return nil
	}
	payload, err := json.Marshal(WatcherBatchPayload{
		SDKName:     "toggle-go",
		SDKVersion:  Version,
		SourceName:  w.serviceName,
		ServiceName: w.serviceName,
		Source:      "sdk_ingest",
		Events:      events,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("X-Toggle-SDK", "toggle-go/"+Version)
	if w.serviceName != "" {
		req.Header.Set("X-Toggle-Source-Name", w.serviceName)
		req.Header.Set("X-Toggle-Service", w.serviceName)
	}
	req.Header.Set("X-API-Key", w.apiKey)
	req.Header.Set("Authorization", "Bearer "+w.apiKey)

	resp, err := w.httpClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("watcher ingest returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Start launches the periodic background flush loop when CanFlush() is true.
func (w *WatcherTelemetry) Start(ctx context.Context) {
	if !w.CanFlush() {
		return
	}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		ticker := time.NewTicker(w.flushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-w.stopCh:
				return
			case <-ticker.C:
				flushCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				_ = w.Flush(flushCtx)
				cancel()
			}
		}
	}()
}

// Stop terminates the background flush loop cleanly.
func (w *WatcherTelemetry) Stop() {
	if w == nil {
		return
	}
	w.stopOnce.Do(func() { close(w.stopCh) })
	w.wg.Wait()
}

func classifyOutcome(reason string, errCode string) string {
	switch {
	case errCode == "FLAG_NOT_FOUND":
		return "miss"
	case errCode == "TYPE_MISMATCH":
		return "type_mismatch"
	case strings.EqualFold(reason, "DISABLED"):
		return "disabled"
	case errCode != "" || strings.EqualFold(reason, "ERROR"):
		return "error"
	default:
		return "hit"
	}
}
