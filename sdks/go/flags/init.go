package flags

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
	"go.opentelemetry.io/otel/metric"
)

type initConfig struct {
	endpoint             string
	apiKey               string
	flagSet              string
	mode                 EvaluationMode
	staticFlags          FlagDocument
	pollInterval         time.Duration
	bootstrapTimeout     time.Duration
	retryInitial         time.Duration
	retryMax             time.Duration
	logger               *slog.Logger
	meterProvider        metric.MeterProvider
	httpClient           *http.Client
	enabledOverride      *bool
	pepper               string
	domain               string
	sourceName           string
	serviceName          string
	watcherEndpoint      string
	watcherFlushInterval time.Duration
	watcherEnabled       *bool
	offline              bool
	segmentsEndpoint     string
	segmentsCacheDir     string
	segmentsPollInterval time.Duration
	segmentsEnableSSE    *bool
	segmentReplica       *SegmentReplica
	controlPlaneEndpoint string
}

// WithControlPlaneEndpoint overrides the Toggle control plane base URL used by
// Runtime.MintDesktopContextToken and Runtime.RevokeDesktopContextToken.
// When unset, the origin is derived automatically from the configured Toggle endpoint.
func WithControlPlaneEndpoint(endpoint string) Option {
	return func(c *initConfig) { c.controlPlaneEndpoint = endpoint }
}

// Option customizes flags.Init behavior.
type Option func(*initConfig)

// WithEndpoint sets the relay or Toggle endpoint URL (overrides GOFF_PROXY_URL).
func WithEndpoint(endpoint string) Option {
	return func(c *initConfig) { c.endpoint = endpoint }
}

// WithAPIKey sets the SDK or OFREP API key (overrides GOFF_API_KEY).
func WithAPIKey(apiKey string) Option {
	return func(c *initConfig) { c.apiKey = apiKey }
}

// WithFlagSet sets the flag set identifier stamped onto OTel metrics.
func WithFlagSet(flagSet string) Option {
	return func(c *initConfig) { c.flagSet = flagSet }
}

// WithMode selects ModeLocal (in-process cached GOFF) or ModeOFREP (remote relay).
func WithMode(mode EvaluationMode) Option {
	return func(c *initConfig) { c.mode = mode }
}

// WithStaticFlags seeds an in-process LocalProvider with static flag definitions.
func WithStaticFlags(doc FlagDocument) Option {
	return func(c *initConfig) {
		c.staticFlags = doc
		c.mode = ModeLocal
	}
}

// WithPollInterval configures the local document refresh interval.
func WithPollInterval(d time.Duration) Option {
	return func(c *initConfig) { c.pollInterval = d }
}

// WithBootstrapTimeout bounds the initial startup reachability probe before
// degrading gracefully to code defaults and background retry.
func WithBootstrapTimeout(d time.Duration) Option {
	return func(c *initConfig) { c.bootstrapTimeout = d }
}

// WithRetryBackoff configures initial and max exponential backoff for background provider recovery.
func WithRetryBackoff(initial, max time.Duration) Option {
	return func(c *initConfig) {
		c.retryInitial = initial
		c.retryMax = max
	}
}

// WithLogger sets the *slog.Logger used for SDK diagnostics.
func WithLogger(logger *slog.Logger) Option {
	return func(c *initConfig) { c.logger = logger }
}

// WithMeterProvider configures the OpenTelemetry MeterProvider for SDK metrics.
func WithMeterProvider(mp metric.MeterProvider) Option {
	return func(c *initConfig) { c.meterProvider = mp }
}

// WithHTTPClient supplies a custom *http.Client for relay/OFREP requests.
func WithHTTPClient(client *http.Client) Option {
	return func(c *initConfig) { c.httpClient = client }
}

// WithFeatureFlagsEnabled overrides the FEATURE_FLAGS_ENABLED environment kill switch.
func WithFeatureFlagsEnabled(enabled bool) Option {
	return func(c *initConfig) { c.enabledOverride = &enabled }
}

// WithPepper configures FLAGS_HASH_PEPPER for HMAC hashing of sensitive context values.
func WithPepper(pepper string) Option {
	return func(c *initConfig) { c.pepper = pepper }
}

// WithDomain sets an explicit OpenFeature client domain name.
func WithDomain(domain string) Option {
	return func(c *initConfig) { c.domain = domain }
}

// WithSourceName sets the canonical caller source name transmitted via X-Toggle-Source-Name
// and X-Toggle-Service headers and stamped onto OTel telemetry (overrides TOGGLE_SOURCE_NAME).
func WithSourceName(sourceName string) Option {
	return func(c *initConfig) { c.sourceName = sourceName }
}

// WithServiceName is a backwards-compatible alias for setting the legacy serviceName fallback
// (overrides TOGGLE_SERVICE_NAME and OTEL_SERVICE_NAME, while explicit WithSourceName and
// TOGGLE_SOURCE_NAME continue to take precedence).
func WithServiceName(serviceName string) Option {
	return func(c *initConfig) { c.serviceName = serviceName }
}

// ResolveSourceName resolves the canonical caller source name with strict precedence:
// explicit sourceName -> TOGGLE_SOURCE_NAME -> legacy serviceName -> TOGGLE_SERVICE_NAME -> OTEL_SERVICE_NAME -> fallback.
func ResolveSourceName(sourceName, serviceName, fallback string) string {
	for _, candidate := range []string{
		sourceName,
		os.Getenv("TOGGLE_SOURCE_NAME"),
		serviceName,
		os.Getenv("TOGGLE_SERVICE_NAME"),
		os.Getenv("OTEL_SERVICE_NAME"),
		fallback,
	} {
		if s := strings.TrimSpace(candidate); s != "" {
			return s
		}
	}
	return ""
}

// WithWatcherEndpoint configures the Toggle Watcher ingest URL (/ingest/v1/watcher).
func WithWatcherEndpoint(endpoint string) Option {
	return func(c *initConfig) { c.watcherEndpoint = endpoint }
}

// WithWatcherFlushInterval sets how frequently buffered local query/miss metrics flush.
func WithWatcherFlushInterval(d time.Duration) Option {
	return func(c *initConfig) { c.watcherFlushInterval = d }
}

// WithWatcherEnabled explicitly enables or disables network flushing of Watcher telemetry.
func WithWatcherEnabled(enabled bool) Option {
	return func(c *initConfig) { c.watcherEnabled = &enabled }
}

// WithOffline disables all outbound network I/O and background timers.
func WithOffline(offline bool) Option {
	return func(c *initConfig) { c.offline = offline }
}

// WithSegmentsEndpoint configures the base Toggle relay/control-plane URL for Big Segment replica sync.
func WithSegmentsEndpoint(endpoint string) Option {
	return func(c *initConfig) { c.segmentsEndpoint = endpoint }
}

// WithSegmentsCacheDir enables L2 on-disk Big Segment snapshot persistence for cold-start resilience.
func WithSegmentsCacheDir(dir string) Option {
	return func(c *initConfig) { c.segmentsCacheDir = dir }
}

// WithSegmentPollInterval sets the Big Segment ETag polling fallback interval (default 30s).
func WithSegmentPollInterval(d time.Duration) Option {
	return func(c *initConfig) { c.segmentsPollInterval = d }
}

// WithSegmentsSSE enables or disables the /relay/v1/segments/stream SSE invalidation listener.
func WithSegmentsSSE(enabled bool) Option {
	return func(c *initConfig) { c.segmentsEnableSSE = &enabled }
}

// WithSegmentReplica supplies a pre-configured or statically seeded SegmentReplica for ModeLocal.
func WithSegmentReplica(replica *SegmentReplica) Option {
	return func(c *initConfig) { c.segmentReplica = replica }
}

var globalState atomic.Value

func init() {
	globalState.Store(StateOff)
}

// State returns the current global SDK operational state.
func CurrentState() State {
	if v, ok := globalState.Load().(State); ok {
		return v
	}
	return StateOff
}

// Enabled reports whether the Toggle SDK is actively evaluating flags (StateOn).
func Enabled() bool {
	return CurrentState() == StateOn
}

// SetGlobalState updates the process-level SDK state (for internal & diagnostic use).
func setGlobalState(s State) {
	globalState.Store(s)
}

// Runtime holds a scoped SDK instance's state, client, metrics, and shutdown lifecycle.
type Runtime struct {
	client  *openfeature.Client
	domain  string
	state   atomic.Value
	metrics *Metrics
	watcher *WatcherTelemetry
	pepper  string

	cancelOnce sync.Once
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	localProv      *LocalProvider
	segReplica     *SegmentReplica
	desktopContext *DesktopContextClient
}

// DesktopContextClient returns the Runtime's server-to-server Mode B desktop context-token
// HTTP client (authenticated with the runtime's configured tgl_sdk_* key), or nil when offline.
func (r *Runtime) DesktopContextClient() *DesktopContextClient {
	if r == nil {
		return nil
	}
	return r.desktopContext
}

// MintDesktopContextToken mints a short-lived HS256 X-Toggle-Context-Token via Toggle's
// KMS-backed server-to-server endpoint using the runtime's configured tgl_sdk_* key.
func (r *Runtime) MintDesktopContextToken(
	ctx context.Context,
	req MintDesktopContextTokenRequest,
) (MintDesktopContextTokenResponse, error) {
	if r == nil || r.desktopContext == nil {
		return MintDesktopContextTokenResponse{}, errors.New("toggle runtime desktop context client is not configured")
	}
	return r.desktopContext.MintDesktopContextToken(ctx, req)
}

// RevokeDesktopContextToken revokes a desktop context token (by JTI) and/or all tokens for a
// subject (by Subject) via Toggle's server-to-server endpoint using the runtime's tgl_sdk_* key.
func (r *Runtime) RevokeDesktopContextToken(
	ctx context.Context,
	req RevokeDesktopContextTokenRequest,
) (RevokeDesktopContextTokenResponse, error) {
	if r == nil || r.desktopContext == nil {
		return RevokeDesktopContextTokenResponse{}, errors.New("toggle runtime desktop context client is not configured")
	}
	return r.desktopContext.RevokeDesktopContextToken(ctx, req)
}

// SegmentReplica returns the runtime's Big Segment replica, if configured.
func (r *Runtime) SegmentReplica() *SegmentReplica {
	if r == nil {
		return nil
	}
	return r.segReplica
}

// EvaluateBFFSnapshot evaluates an ADR-0013 /v1/flags browser snapshot payload for evalCtx.
func (r *Runtime) EvaluateBFFSnapshot(
	ctx context.Context,
	evalCtx openfeature.EvaluationContext,
	allowList AllowList,
	opts ...SnapshotOption,
) SnapshotResponse {
	if r == nil {
		return EvaluateBFFSnapshot(ctx, nil, evalCtx, allowList, opts...)
	}
	allOpts := append([]SnapshotOption{WithSnapshotEnabledFunc(r.Enabled)}, opts...)
	return EvaluateBFFSnapshot(ctx, r.client, evalCtx, allowList, allOpts...)
}

// Watcher returns the runtime's bounded Watcher telemetry reporter.
func (r *Runtime) Watcher() *WatcherTelemetry {
	return r.watcher
}

// FlushWatcher flushes buffered query/miss telemetry to /ingest/v1/watcher if connected.
func (r *Runtime) FlushWatcher(ctx context.Context) error {
	if r == nil || r.watcher == nil || !r.Enabled() {
		return nil
	}
	return r.watcher.Flush(ctx)
}

// Client returns the OpenFeature client bound to this runtime's domain.
func (r *Runtime) Client() *openfeature.Client {
	return r.client
}

// State returns this runtime's current operational state.
func (r *Runtime) State() State {
	if v, ok := r.state.Load().(State); ok {
		return v
	}
	return StateOff
}

// Enabled reports whether this runtime is currently in StateOn.
func (r *Runtime) Enabled() bool {
	return r.State() == StateOn
}

// Pepper returns the configured hash pepper for this runtime.
func (r *Runtime) Pepper() string {
	return r.pepper
}

// MarkMisconfigured transitions the runtime state to StateMisconfigured (e.g. missing pepper).
func (r *Runtime) MarkMisconfigured(ctx context.Context) {
	r.setState(ctx, StateMisconfigured)
}

func (r *Runtime) setState(ctx context.Context, s State) {
	r.state.Store(s)
	setGlobalState(s)
	if r.metrics != nil {
		r.metrics.RecordState(ctx, s)
	}
}

// Shutdown stops background retries/pollers and cleans up the provider.
func (r *Runtime) Shutdown(ctx context.Context) error {
	r.cancelOnce.Do(func() {
		if r.cancel != nil {
			r.cancel()
		}
		// Wait for any background retry goroutine to exit BEFORE stopping
		// the watcher or local provider so startRetryLoop cannot race with Stop/Shutdown.
		r.wg.Wait()
		if r.watcher != nil {
			r.watcher.Stop()
			if r.Enabled() && r.watcher.CanFlush() {
				flushCtx := ctx
				if flushCtx == nil {
					flushCtx = context.Background()
				}
				fCtx, fCancel := context.WithTimeout(flushCtx, 2*time.Second)
				_ = r.watcher.Flush(fCtx)
				fCancel()
			}
		}
		if r.localProv != nil {
			r.localProv.Shutdown()
		} else if r.segReplica != nil {
			r.segReplica.Stop()
		}
	})
	return nil
}

// Init initializes Toggle for the named service and returns an OpenFeature client
// and shutdown function. Per Blueprint §12.2, Init NEVER fails startup:
//   - FEATURE_FLAGS_ENABLED=false always forces StateOff.
//   - Empty/unset/"disabled" endpoint forces StateOff with no network I/O.
//   - Endpoint set without API key forces StateOff with one warning.
//   - Unreachable relay at start enters StateDegraded and retries in background (5s -> 5m).
func Init(ctx context.Context, app string, opts ...Option) (*openfeature.Client, func(context.Context) error) {
	rt := InitRuntime(ctx, app, opts...)
	return rt.Client(), rt.Shutdown
}

// InitRuntime initializes a full Runtime handle with per-instance State() and Enabled().
func InitRuntime(ctx context.Context, app string, opts ...Option) *Runtime {
	cfg := initConfig{
		endpoint:             resolveEnvFirst("GOFF_PROXY_URL", "TOGGLE_RELAY_URL"),
		apiKey:               resolveEnvFirst("GOFF_API_KEY", "TOGGLE_SERVER_SDK_KEY"),
		flagSet:              os.Getenv("TOGGLE_FLAG_SET"),
		mode:                 ModeLocal,
		pollInterval:         parseDurationMsEnv("TOGGLE_POLL_INTERVAL_MS", 10*time.Second),
		bootstrapTimeout:     parseDurationMsEnv("TOGGLE_BOOTSTRAP_TIMEOUT_MS", 1*time.Second),
		retryInitial:         5 * time.Second,
		retryMax:             5 * time.Minute,
		logger:               slog.Default(),
		pepper:               os.Getenv("FLAGS_HASH_PEPPER"),
		domain:               strings.TrimSpace(app),
		watcherEndpoint:      resolveEnvFirst("TOGGLE_WATCHER_ENDPOINT", "TOGGLE_INGEST_URL"),
		watcherFlushInterval: parseDurationMsEnv("TOGGLE_WATCHER_FLUSH_INTERVAL_MS", DefaultWatcherFlushInterval),
		segmentsEndpoint:     resolveEnvFirst("TOGGLE_SEGMENTS_URL", "TOGGLE_SEGMENTS_ENDPOINT"),
		segmentsCacheDir:     strings.TrimSpace(os.Getenv("TOGGLE_SEGMENTS_CACHE_DIR")),
		segmentsPollInterval: parseDurationMsEnv("TOGGLE_SEGMENTS_POLL_INTERVAL_MS", defaultSegmentPollInterval),
		controlPlaneEndpoint: resolveEnvFirst("TOGGLE_CONTROL_PLANE_URL", "TOGGLE_URL"),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.domain == "" {
		cfg.domain = "toggle-default"
	}
	cfg.sourceName = ResolveSourceName(cfg.sourceName, cfg.serviceName, cfg.domain)
	if cfg.flagSet == "" {
		cfg.flagSet = cfg.domain
	}
	if cfg.logger == nil {
		cfg.logger = slog.Default()
	}

	metrics, err := NewMetricsWithSourceName(cfg.meterProvider, cfg.flagSet, cfg.sourceName)
	if err != nil {
		cfg.logger.Warn("toggle metrics initialization failed; continuing without metrics", "error", err.Error())
	}

	bgCtx, cancel := context.WithCancel(context.Background())
	cpBase := strings.TrimSpace(cfg.controlPlaneEndpoint)
	if cpBase == "" {
		cpBase = DeriveControlPlaneOrigin(cfg.endpoint)
	}
	var desktopCtxClient *DesktopContextClient
	if !cfg.offline && cpBase != "" && !isDisabledValue(cfg.apiKey) {
		desktopCtxClient = NewDesktopContextClient(DesktopContextClientConfig{
			BaseURL:    cpBase,
			APIKey:     cfg.apiKey,
			HTTPClient: cfg.httpClient,
		})
	}
	rt := &Runtime{
		domain:         cfg.domain,
		metrics:        metrics,
		pepper:         cfg.pepper,
		cancel:         cancel,
		desktopContext: desktopCtxClient,
	}

	// Kill switch or explicit offline mode always prevents remote I/O.
	killSwitchOff := resolveKillSwitchOff()
	if cfg.enabledOverride != nil {
		killSwitchOff = !*cfg.enabledOverride
	}
	if killSwitchOff {
		rt.watcher = NewWatcherTelemetry(WatcherTelemetryConfig{
			SourceName:  cfg.sourceName,
			ServiceName: cfg.sourceName,
			Offline:     true,
		})
		_ = openfeature.SetNamedProviderAndWait(cfg.domain, openfeature.NoopProvider{})
		rt.client = openfeature.NewClient(cfg.domain)
		rt.setState(ctx, StateOff)
		return rt
	}

	// Static in-process flags work offline without endpoint or API key.
	if cfg.staticFlags != nil && (cfg.offline || isDisabledValue(cfg.endpoint)) {
		wt := NewWatcherTelemetry(WatcherTelemetryConfig{
			SourceName:  cfg.sourceName,
			ServiceName: cfg.sourceName,
			Offline:     true,
		})
		rt.watcher = wt
		rt.segReplica = cfg.segmentReplica
		lp := NewLocalProvider(LocalProviderConfig{
			InitialFlags: cfg.staticFlags,
			SourceName:   cfg.sourceName,
			Metrics:      metrics,
			Watcher:      wt,
			Segments:     cfg.segmentReplica,
			Logger:       cfg.logger,
		})
		rt.localProv = lp
		_ = openfeature.SetNamedProviderAndWait(cfg.domain, lp)
		rt.client = openfeature.NewClient(cfg.domain)
		rt.setState(ctx, StateOn)
		return rt
	}

	// Dormant by default when offline or endpoint is empty, unset, or "disabled".
	if cfg.offline || isDisabledValue(cfg.endpoint) {
		rt.watcher = NewWatcherTelemetry(WatcherTelemetryConfig{
			SourceName:  cfg.sourceName,
			ServiceName: cfg.sourceName,
			Offline:     true,
		})
		_ = openfeature.SetNamedProviderAndWait(cfg.domain, openfeature.NoopProvider{})
		rt.client = openfeature.NewClient(cfg.domain)
		rt.setState(ctx, StateOff)
		return rt
	}

	// Endpoint set without API key -> fail safe (off) with one warning.
	if isDisabledValue(cfg.apiKey) {
		cfg.logger.Warn("toggle endpoint is set without an API key; remaining dormant with code defaults",
			"app", app,
			"version", Version,
		)
		rt.watcher = NewWatcherTelemetry(WatcherTelemetryConfig{
			SourceName:  cfg.sourceName,
			ServiceName: cfg.sourceName,
			Offline:     true,
		})
		_ = openfeature.SetNamedProviderAndWait(cfg.domain, openfeature.NoopProvider{})
		rt.client = openfeature.NewClient(cfg.domain)
		rt.setState(ctx, StateOff)
		return rt
	}

	watcherEP := strings.TrimSpace(cfg.watcherEndpoint)
	watcherDisabled := cfg.watcherEnabled != nil && !*cfg.watcherEnabled
	// In OFREP mode, every evaluation hits Toggle's OFREP endpoint with X-Toggle-SDK,
	// X-Toggle-Source-Name, X-Toggle-Service, and X-Toggle-Value-Kind headers so the server captures
	// queries/misses directly. Disabling client-side /ingest/v1/watcher flushes in OFREP mode prevents double-counting.
	if cfg.mode == ModeOFREP {
		watcherDisabled = true
	}
	if !watcherDisabled && watcherEP == "" {
		if cfg.mode == ModeLocal {
			watcherEP = DeriveWatcherEndpoint(cfg.endpoint)
		}
	}
	if watcherDisabled {
		watcherEP = ""
	}
	wt := NewWatcherTelemetry(WatcherTelemetryConfig{
		Endpoint:      watcherEP,
		APIKey:        cfg.apiKey,
		SourceName:    cfg.sourceName,
		ServiceName:   cfg.sourceName,
		HTTPClient:    cfg.httpClient,
		FlushInterval: cfg.watcherFlushInterval,
		Offline:       cfg.offline || watcherDisabled,
	})
	rt.watcher = wt

	// Bound initial startup probe so unreachable or slow relays never block service boot.
	bootCtx := ctx
	var bootCancel context.CancelFunc
	if cfg.bootstrapTimeout > 0 {
		bootCtx, bootCancel = context.WithTimeout(ctx, cfg.bootstrapTimeout)
		defer bootCancel()
	}

	// Active mode: attempt initial connection; degrade gracefully and retry in background on error.
	switch cfg.mode {
	case ModeOFREP:
		op := NewOFREPProvider(OFREPProviderConfig{
			Endpoint:    cfg.endpoint,
			APIKey:      cfg.apiKey,
			SourceName:  cfg.sourceName,
			ServiceName: cfg.sourceName,
			HTTPClient:  cfg.httpClient,
			Metrics:     metrics,
		})
		if err := op.Ping(bootCtx); err != nil {
			cfg.logger.Warn("toggle OFREP endpoint unreachable at start; serving code defaults while retrying",
				"app", app,
				"error", err.Error(),
			)
			_ = openfeature.SetNamedProviderAndWait(cfg.domain, openfeature.NoopProvider{})
			rt.client = openfeature.NewClient(cfg.domain)
			rt.setState(ctx, StateDegraded)
			rt.startRetryLoop(bgCtx, cfg, func(tryCtx context.Context) (openfeature.FeatureProvider, error) {
				if err := op.Ping(tryCtx); err != nil {
					return nil, err
				}
				return op, nil
			})
			return rt
		}
		_ = openfeature.SetNamedProviderAndWait(cfg.domain, op)
		rt.client = openfeature.NewClient(cfg.domain)
		rt.setState(ctx, StateOn)
		return rt

	default:
		segReplica := cfg.segmentReplica
		if segReplica == nil && !cfg.offline && !isDisabledValue(cfg.segmentsEndpoint) {
			segReplica = NewSegmentReplica(SegmentReplicaConfig{
				Endpoint:     cfg.segmentsEndpoint,
				APIKey:       cfg.apiKey,
				SourceName:   cfg.sourceName,
				HTTPClient:   cfg.httpClient,
				CacheDir:     cfg.segmentsCacheDir,
				PollInterval: cfg.segmentsPollInterval,
				EnableSSE:    cfg.segmentsEnableSSE,
				Metrics:      metrics,
				Logger:       cfg.logger,
			})
		}
		rt.segReplica = segReplica
		lp := NewLocalProvider(LocalProviderConfig{
			InitialFlags: cfg.staticFlags,
			Endpoint:     cfg.endpoint,
			APIKey:       cfg.apiKey,
			SourceName:   cfg.sourceName,
			HTTPClient:   cfg.httpClient,
			PollInterval: cfg.pollInterval,
			Metrics:      metrics,
			Watcher:      wt,
			Segments:     segReplica,
			Logger:       cfg.logger,
		})
		rt.localProv = lp
		if err := lp.Refresh(bootCtx); err != nil {
			cfg.logger.Warn("toggle local document endpoint unreachable at start; serving code defaults while retrying",
				"app", app,
				"error", err.Error(),
			)
			_ = openfeature.SetNamedProviderAndWait(cfg.domain, openfeature.NoopProvider{})
			rt.client = openfeature.NewClient(cfg.domain)
			rt.setState(ctx, StateDegraded)
			rt.startRetryLoop(bgCtx, cfg, func(tryCtx context.Context) (openfeature.FeatureProvider, error) {
				if err := lp.Refresh(tryCtx); err != nil {
					return nil, err
				}
				lp.StartPolling(bgCtx)
				if segReplica != nil {
					_ = segReplica.Sync(tryCtx)
					segReplica.Start(bgCtx)
				}
				wt.Start(bgCtx)
				return lp, nil
			})
			return rt
		}
		if segReplica != nil {
			if err := segReplica.Sync(bootCtx); err != nil {
				cfg.logger.Warn("toggle Big Segment initial sync failed; continuing with L2/fail-closed behavior",
					"app", app,
					"error", err.Error(),
				)
			}
			segReplica.Start(bgCtx)
		}
		lp.StartPolling(bgCtx)
		wt.Start(bgCtx)
		_ = openfeature.SetNamedProviderAndWait(cfg.domain, lp)
		rt.client = openfeature.NewClient(cfg.domain)
		rt.setState(ctx, StateOn)
		return rt
	}
}

func (r *Runtime) startRetryLoop(
	bgCtx context.Context,
	cfg initConfig,
	connect func(context.Context) (openfeature.FeatureProvider, error),
) {
	backoff := cfg.retryInitial
	if backoff <= 0 {
		backoff = 5 * time.Second
	}
	maxBackoff := cfg.retryMax
	if maxBackoff < backoff {
		maxBackoff = 5 * time.Minute
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			timer := time.NewTimer(backoff)
			select {
			case <-bgCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}

			tryCtx, cancel := context.WithTimeout(bgCtx, 5*time.Second)
			prov, err := connect(tryCtx)
			cancel()
			if err == nil && prov != nil {
				_ = openfeature.SetNamedProviderAndWait(r.domain, prov)
				r.setState(bgCtx, StateOn)
				cfg.logger.Info("toggle provider recovered from degraded state", "domain", r.domain, "version", Version)
				return
			}

			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}()
}
