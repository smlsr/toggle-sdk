package flags

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
)

// ClaimsExtractor derives verified Claims (and Scope) from an authenticated HTTP request.
// Claims MUST come from verified auth middleware (never query strings or request bodies).
type ClaimsExtractor func(r *http.Request) (Claims, bool)

// ScopeMiddleware is a standard net/http (chi-compatible) middleware that:
//   - extracts verified Claims from the request,
//   - attaches Claims and OpenFeature evaluation context onto r.Context(),
//   - propagates Playwright correlation labels into Cloud Logging context,
//   - stamps X-Toggle-Version on every response.
func ScopeMiddleware(extract ClaimsExtractor) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(VersionHeader, Version)

			ctx := r.Context()
			corr := CorrelationLabels{
				RequestID:        r.Header.Get("X-Request-Id"),
				Trace:            r.Header.Get("traceparent"),
				PlaywrightRunID:  r.Header.Get("x-playwright-run-id"),
				PlaywrightTestID: r.Header.Get("x-playwright-test-id"),
			}
			if corr != (CorrelationLabels{}) {
				ctx = WithCorrelationLabels(ctx, corr)
			}

			if extract != nil {
				if claims, ok := extract(r); ok {
					ctx = WithClaims(ctx, claims)
					if claims.Scope != nil {
						ctx = ContextWithScope(ctx, claims.Scope)
					}
				}
			}

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AllowListEntry declares one browser-visible boolean flag and its safe default.
type AllowListEntry struct {
	Key          string
	DefaultValue bool
}

// AllowList is the explicit list of boolean flags exposed by GET /v1/flags.
type AllowList []AllowListEntry

// SnapshotResponse matches the Toggle Blueprint §12.4 browser snapshot contract.
type SnapshotResponse struct {
	Enabled          bool            `json:"enabled"`
	Flags            map[string]bool `json:"flags"`
	PollAfterSeconds int             `json:"pollAfterSeconds"`
}

type snapshotConfig struct {
	pollAfterSeconds int
	rateLimitPerMin  int
	enabledFn        func() bool
	nowFn            func() time.Time
}

// SnapshotOption customizes SnapshotHandler behavior.
type SnapshotOption func(*snapshotConfig)

// WithSnapshotPollAfter sets the pollAfterSeconds hint returned to browsers (default 30).
func WithSnapshotPollAfter(seconds int) SnapshotOption {
	return func(c *snapshotConfig) {
		if seconds > 0 {
			c.pollAfterSeconds = seconds
		}
	}
}

// WithSnapshotRateLimit sets the per-subject requests-per-minute limit (default 60; <=0 disables).
func WithSnapshotRateLimit(perMinute int) SnapshotOption {
	return func(c *snapshotConfig) { c.rateLimitPerMin = perMinute }
}

// WithSnapshotEnabledFunc supplies a callback indicating whether flags are enabled.
func WithSnapshotEnabledFunc(fn func() bool) SnapshotOption {
	return func(c *snapshotConfig) { c.enabledFn = fn }
}

// SnapshotHandler builds a GET /v1/flags HTTP handler that evaluates an allow-list
// of boolean flags in-process from verified claims, computes a canonical SHA-256 ETag,
// supports 304 Not Modified via If-None-Match, sets Cache-Control: private, no-cache
// and Vary: Authorization, and enforces a per-subject token-bucket rate limit.
func SnapshotHandler(
	client *openfeature.Client,
	extract ClaimsExtractor,
	allowList AllowList,
	opts ...SnapshotOption,
) http.Handler {
	cfg := snapshotConfig{
		pollAfterSeconds: 30,
		rateLimitPerMin:  60,
		enabledFn:        Enabled,
		nowFn:            time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	sortedAllow := make([]AllowListEntry, len(allowList))
	copy(sortedAllow, allowList)
	sort.Slice(sortedAllow, func(i, j int) bool {
		return sortedAllow[i].Key < sortedAllow[j].Key
	})

	limiter := newSubjectLimiter(cfg.rateLimitPerMin, cfg.nowFn)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(VersionHeader, Version)

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		claims, ok := ClaimsFromContext(r.Context())
		if !ok && extract != nil {
			claims, ok = extract(r)
		}
		if !ok || claims.Scope == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		subject := claims.Subject
		if subject == "" {
			subject = claims.Scope.TargetingKey()
		}
		if subject == "" {
			subject = "anonymous"
		}
		if !limiter.Allow(subject) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		enabled := true
		if cfg.enabledFn != nil {
			enabled = cfg.enabledFn()
		}

		evaluated := make(map[string]bool, len(sortedAllow))
		evalCtx := claims.Scope.EvalCtx()
		for _, entry := range sortedAllow {
			if !enabled || client == nil {
				evaluated[entry.Key] = entry.DefaultValue
				continue
			}
			val, err := client.BooleanValue(r.Context(), entry.Key, entry.DefaultValue, evalCtx)
			if err != nil {
				evaluated[entry.Key] = entry.DefaultValue
				continue
			}
			evaluated[entry.Key] = val
		}

		respBody := SnapshotResponse{
			Enabled:          enabled,
			Flags:            evaluated,
			PollAfterSeconds: cfg.pollAfterSeconds,
		}
		payload, err := json.Marshal(respBody)
		if err != nil {
			http.Error(w, "failed to encode snapshot", http.StatusInternalServerError)
			return
		}

		sum := sha256.Sum256(payload)
		etag := `"` + hex.EncodeToString(sum[:16]) + `"`

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "private, no-cache")
		w.Header().Set("Vary", "Authorization")
		w.Header().Set("ETag", etag)

		if etagMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}

		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(payload)
		}
	})
}

func etagMatches(headerValue, etag string) bool {
	if strings.TrimSpace(headerValue) == "" {
		return false
	}
	for _, candidate := range strings.Split(headerValue, ",") {
		c := strings.TrimSpace(candidate)
		if c == "*" || c == etag || strings.TrimPrefix(c, "W/") == etag {
			return true
		}
	}
	return false
}

type tokenBucket struct {
	subject    string
	tokens     float64
	lastRefill time.Time
}

const (
	limiterIdleTTL    = 2 * time.Minute
	limiterMaxBuckets = 10_000
)

type subjectLimiter struct {
	mu          sync.Mutex
	capacity    float64
	refillPerNs float64
	buckets     map[string]*list.Element
	order       *list.List
	lastSweep   time.Time
	nowFn       func() time.Time
}

func newSubjectLimiter(perMin int, nowFn func() time.Time) *subjectLimiter {
	if perMin <= 0 {
		return &subjectLimiter{capacity: 0, nowFn: nowFn}
	}
	return &subjectLimiter{
		capacity:    float64(perMin),
		refillPerNs: float64(perMin) / float64(time.Minute.Nanoseconds()),
		buckets:     make(map[string]*list.Element),
		order:       list.New(),
		lastSweep:   nowFn(),
		nowFn:       nowFn,
	}
}

func (l *subjectLimiter) sweepLocked(now time.Time) {
	for front := l.order.Front(); front != nil; {
		next := front.Next()
		b := front.Value.(*tokenBucket)
		if now.Sub(b.lastRefill) < limiterIdleTTL {
			break
		}
		l.order.Remove(front)
		delete(l.buckets, b.subject)
		front = next
	}
	l.lastSweep = now
}

func (l *subjectLimiter) Allow(subject string) bool {
	if l.capacity <= 0 {
		return true
	}
	now := l.nowFn()
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastSweep) >= time.Minute {
		l.sweepLocked(now)
	}

	elem, exists := l.buckets[subject]
	if !exists {
		if len(l.buckets) >= limiterMaxBuckets {
			if front := l.order.Front(); front != nil {
				oldest := front.Value.(*tokenBucket)
				l.order.Remove(front)
				delete(l.buckets, oldest.subject)
			}
		}
		b := &tokenBucket{
			subject:    subject,
			tokens:     l.capacity - 1,
			lastRefill: now,
		}
		l.buckets[subject] = l.order.PushBack(b)
		return true
	}

	b := elem.Value.(*tokenBucket)
	elapsed := now.Sub(b.lastRefill)
	if elapsed > 0 {
		b.tokens += float64(elapsed.Nanoseconds()) * l.refillPerNs
		if b.tokens > l.capacity {
			b.tokens = l.capacity
		}
		b.lastRefill = now
	}
	// Always refresh LRU recency (including throttled subjects) so active callers cannot bypass limits via eviction.
	l.order.MoveToBack(elem)
	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}
