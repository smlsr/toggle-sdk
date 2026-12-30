package flags

import (
	"context"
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
	endpoint         string
	apiKey           string
	flagSet          string
	mode             EvaluationMode
	staticFlags      FlagDocument
	pollInterval     time.Duration
	bootstrapTimeout time.Duration
	retryInitial     time.Duration
	retryMax         time.Duration
	logger           *slog.Logger
	meterProvider    metric.MeterProvider
	httpClient       *http.Client
	enabledOverride  *bool
	pepper           string
	domain           string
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
	pepper  string

	cancelOnce sync.Once
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	localProv  *LocalProvider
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
func (r *Runtime) Shutdown(_ context.Context) error {
	r.cancelOnce.Do(func() {
		if r.cancel != nil {
			r.cancel()
		}
		if r.localProv != nil {
			r.localProv.Shutdown()
		}
	})
	r.wg.Wait()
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
		endpoint:         resolveEnvFirst("GOFF_PROXY_URL", "TOGGLE_RELAY_URL"),
		apiKey:           resolveEnvFirst("GOFF_API_KEY", "TOGGLE_SERVER_SDK_KEY"),
		flagSet:          os.Getenv("TOGGLE_FLAG_SET"),
		mode:             ModeLocal,
		pollInterval:     parseDurationMsEnv("TOGGLE_POLL_INTERVAL_MS", 10*time.Second),
		bootstrapTimeout: parseDurationMsEnv("TOGGLE_BOOTSTRAP_TIMEOUT_MS", 1*time.Second),
		retryInitial:     5 * time.Second,
		retryMax:         5 * time.Minute,
		logger:           slog.Default(),
		pepper:           os.Getenv("FLAGS_HASH_PEPPER"),
		domain:           strings.TrimSpace(app),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.domain == "" {
		cfg.domain = "toggle-default"
	}
	if cfg.flagSet == "" {
		cfg.flagSet = cfg.domain
	}
	if cfg.logger == nil {
		cfg.logger = slog.Default()
	}

	metrics, err := NewMetrics(cfg.meterProvider, cfg.flagSet)
	if err != nil {
		cfg.logger.Warn("toggle metrics initialization failed; continuing without metrics", "error", err.Error())
	}

	bgCtx, cancel := context.WithCancel(context.Background())
	rt := &Runtime{
		domain:  cfg.domain,
		metrics: metrics,
		pepper:  cfg.pepper,
		cancel:  cancel,
	}

	// Kill switch always wins.
	killSwitchOff := resolveKillSwitchOff()
	if cfg.enabledOverride != nil {
		killSwitchOff = !*cfg.enabledOverride
	}
	if killSwitchOff {
		_ = openfeature.SetNamedProviderAndWait(cfg.domain, openfeature.NoopProvider{})
		rt.client = openfeature.NewClient(cfg.domain)
		rt.setState(ctx, StateOff)
		return rt
	}

	// Static in-process flags work offline without endpoint or API key.
	if cfg.staticFlags != nil && isDisabledValue(cfg.endpoint) {
		lp := NewLocalProvider(LocalProviderConfig{
			InitialFlags: cfg.staticFlags,
			Metrics:      metrics,
			Logger:       cfg.logger,
		})
		rt.localProv = lp
		_ = openfeature.SetNamedProviderAndWait(cfg.domain, lp)
		rt.client = openfeature.NewClient(cfg.domain)
		rt.setState(ctx, StateOn)
		return rt
	}

	// Dormant by default when endpoint is empty, unset, or "disabled".
	if isDisabledValue(cfg.endpoint) {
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
		_ = openfeature.SetNamedProviderAndWait(cfg.domain, openfeature.NoopProvider{})
		rt.client = openfeature.NewClient(cfg.domain)
		rt.setState(ctx, StateOff)
		return rt
	}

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
			Endpoint:   cfg.endpoint,
			APIKey:     cfg.apiKey,
			HTTPClient: cfg.httpClient,
			Metrics:    metrics,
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
		lp := NewLocalProvider(LocalProviderConfig{
			InitialFlags: cfg.staticFlags,
			Endpoint:     cfg.endpoint,
			APIKey:       cfg.apiKey,
			HTTPClient:   cfg.httpClient,
			PollInterval: cfg.pollInterval,
			Metrics:      metrics,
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
				return lp, nil
			})
			return rt
		}
		lp.StartPolling(bgCtx)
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
