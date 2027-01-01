// SPDX-License-Identifier: MIT
#include "toggle/client.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <random>
#include <shared_mutex>
#include <thread>
#include <utility>
#include <vector>

#include "internal.hpp"
#include "toggle/version.hpp"

namespace toggle {

#if !defined(TOGGLE_HAS_WINHTTP) && !defined(TOGGLE_HAS_CURL)
std::shared_ptr<IHttpTransport> CreateDefaultHttpTransport() { return nullptr; }
#endif

struct ToggleDesktopClient::Impl {
  ToggleDesktopConfig config;
  std::string resolved_source_name;
  std::shared_ptr<IHttpTransport> transport;
  std::unique_ptr<detail::WatcherCollector> watcher;
  std::unique_ptr<detail::OtelMetricsExporter> otel;

  std::atomic<State> state{State::Off};
  std::atomic<uint64_t> identity_gen{1};
  std::atomic<bool> authenticated_flag{false};

  // Protected by snapshot_mu_ (lock-free-like shared_mutex read path for Get*()).
  mutable std::shared_mutex snapshot_mu;
  std::shared_ptr<detail::FlagSnapshot> global_snapshot;
  std::shared_ptr<detail::FlagSnapshot> active_snapshot;

  // Protected by state_mu_.
  mutable std::mutex state_mu;
  AuthIdentity identity;
  std::map<std::string, std::string> device_attrs;
  std::string current_etag;
  uint64_t etag_gen = 0;

  // Worker lifecycle & wakeups (protected by worker_mu).
  std::mutex worker_mu;
  std::condition_variable worker_cv;
  std::condition_variable ready_cv;
  std::thread worker_thread;
  bool started = false;
  bool stop_requested = false;
  bool wake_requested = false;
  bool first_poll_completed = false;

  // Background async logout revocation threads (reaped lazily & joined cleanly in Stop()).
  struct PendingRevoke {
    std::shared_ptr<std::atomic<bool>> done;
    std::thread thread;

    PendingRevoke() = default;
    PendingRevoke(std::shared_ptr<std::atomic<bool>> d, std::thread t) noexcept
        : done(std::move(d)), thread(std::move(t)) {}
    PendingRevoke(const PendingRevoke&) = delete;
    PendingRevoke& operator=(const PendingRevoke&) = delete;
    PendingRevoke(PendingRevoke&&) noexcept = default;
    PendingRevoke& operator=(PendingRevoke&& other) noexcept {
      if (this != &other) {
        JoinOrDetach();
        done = std::move(other.done);
        thread = std::move(other.thread);
      }
      return *this;
    }
    ~PendingRevoke() { JoinOrDetach(); }

    void JoinOrDetach() noexcept {
      if (!thread.joinable()) return;
      if (thread.get_id() != std::this_thread::get_id()) {
        try {
          thread.join();
        } catch (...) {
        }
      } else {
        thread.detach();
      }
    }
  };
  std::mutex revoke_mu;
  bool revokes_closed = false;
  std::vector<PendingRevoke> revoke_threads;

  // Subscriptions (protected by sub_mu).
  struct FlagSub {
    uint64_t id = 0;
    std::string key;  // empty means wildcard (all keys)
    FlagChangedCallback cb;
  };
  struct SnapshotSub {
    uint64_t id = 0;
    SnapshotUpdatedCallback cb;
  };
  struct StateSub {
    uint64_t id = 0;
    StateChangedCallback cb;
  };
  struct ErrorSub {
    uint64_t id = 0;
    ErrorCallback cb;
  };
  std::mutex sub_mu;
  uint64_t next_sub_id = 1;
  std::vector<FlagSub> flag_subs;
  std::vector<SnapshotSub> snapshot_subs;
  std::vector<StateSub> state_subs;
  std::vector<ErrorSub> error_subs;

  Impl(ToggleDesktopConfig cfg, std::shared_ptr<IHttpTransport> tx)
      : config(std::move(cfg)),
        resolved_source_name(ResolveSourceName(config)),
        transport(std::move(tx)),
        global_snapshot(std::make_shared<detail::FlagSnapshot>()),
        active_snapshot(global_snapshot),
        device_attrs(SanitizeDeviceAttributes(config.device_attributes)) {
    const std::string watcher_url =
        IsDisabledEndpoint(config.endpoint)
            ? std::string{}
            : detail::JoinUrl(config.endpoint, config.watcher_ingest_path);
    watcher = std::make_unique<detail::WatcherCollector>(
        config.watcher_enabled && !IsDisabledEndpoint(config.endpoint), watcher_url,
        config.client_key, resolved_source_name, config.watcher_max_unknown_keys,
        config.request_timeout, config.spki_pins, config.mtls, transport);

    otel = std::make_unique<detail::OtelMetricsExporter>(
        config.otel_metrics_endpoint, config.client_key, resolved_source_name,
        config.request_timeout, config.spki_pins, config.mtls, transport);
  }

  void Log(LogLevel lvl, std::string_view msg) const noexcept {
    if (!config.log_sink) return;
    try {
      config.log_sink(lvl, msg);
    } catch (...) {
    }
  }

  void Dispatch(std::function<void()> fn) {
    if (!fn) return;
    if (config.callback_dispatcher) {
      config.callback_dispatcher->Post(std::move(fn));
    } else {
      try {
        fn();
      } catch (...) {
      }
    }
  }

  void SetState(State next) {
    const State prev = state.exchange(next, std::memory_order_acq_rel);
    if (prev == next) return;
    std::vector<StateChangedCallback> cbs;
    {
      std::lock_guard<std::mutex> lock(sub_mu);
      cbs.reserve(state_subs.size());
      for (const auto& s : state_subs) {
        cbs.push_back(s.cb);
      }
    }
    for (auto& cb : cbs) {
      Dispatch([cb = std::move(cb), prev, next]() { cb(prev, next); });
    }
  }

  void EmitFlagDiffs(const detail::FlagSnapshot& prev,
                     const detail::FlagSnapshot& cur,
                     uint64_t gen) {
    auto diffs = detail::DiffSnapshots(prev, cur, gen);
    if (diffs.empty()) return;

    std::vector<FlagSub> subs_copy;
    {
      std::lock_guard<std::mutex> lock(sub_mu);
      subs_copy = flag_subs;
    }
    for (const auto& ev : diffs) {
      for (const auto& sub : subs_copy) {
        if (sub.key.empty() || sub.key == ev.key) {
          Dispatch([cb = sub.cb, ev]() { cb(ev); });
        }
      }
    }
  }

  void EmitSnapshotUpdated(const detail::FlagSnapshot& cur) {
    SnapshotUpdatedEvent ev;
    ev.identity_generation = cur.identity_generation;
    ev.authenticated = cur.authenticated;
    ev.flag_count = cur.flags.size();
    ev.etag = cur.etag;

    std::vector<SnapshotUpdatedCallback> cbs;
    {
      std::lock_guard<std::mutex> lock(sub_mu);
      cbs.reserve(snapshot_subs.size());
      for (const auto& s : snapshot_subs) {
        cbs.push_back(s.cb);
      }
    }
    for (auto& cb : cbs) {
      Dispatch([cb = std::move(cb), ev]() { cb(ev); });
    }
  }

  void EmitError(ErrorCode code, std::string msg) {
    std::vector<ErrorCallback> cbs;
    {
      std::lock_guard<std::mutex> lock(sub_mu);
      cbs.reserve(error_subs.size());
      for (const auto& s : error_subs) {
        cbs.push_back(s.cb);
      }
    }
    for (auto& cb : cbs) {
      Dispatch([cb = std::move(cb), code, msg]() { cb(code, msg); });
    }
  }

  std::shared_ptr<detail::FlagSnapshot> LoadActiveSnapshot() const noexcept {
    std::shared_lock<std::shared_mutex> lock(snapshot_mu);
    return active_snapshot;
  }

  // Proactive refresh check: returns true if token has an exp hint and we are past 80% of TTL
  // (or within 60s of expiry).
  bool ShouldProactivelyRefreshTokenLocked() const noexcept {
    if (!identity.IsAuthenticated() || !identity.RefreshCallback()) {
      return false;
    }
    const auto hint = identity.ExpiryHint();
    if (!hint.exp_unix.has_value()) {
      return false;
    }
    const int64_t now_s = std::chrono::duration_cast<std::chrono::seconds>(
                              std::chrono::system_clock::now().time_since_epoch())
                              .count();
    const int64_t exp_s = *hint.exp_unix;
    if (now_s >= exp_s - 60) {
      return true;
    }
    if (hint.iat_unix.has_value() && exp_s > *hint.iat_unix) {
      const int64_t ttl = exp_s - *hint.iat_unix;
      const int64_t threshold = *hint.iat_unix + static_cast<int64_t>((ttl * 4) / 5);
      return now_s >= threshold;
    }
    return false;
  }

  // Attempts to invoke refresh_cb outside state_mu and installs the refreshed token ONLY if
  // identity_gen has not advanced.
  bool TryRefreshToken(uint64_t expected_gen) {
    TokenRefreshCallback cb;
    {
      std::lock_guard<std::mutex> lock(state_mu);
      if (identity_gen.load(std::memory_order_acquire) != expected_gen ||
          !identity.IsAuthenticated()) {
        return false;
      }
      cb = identity.RefreshCallback();
    }
    if (!cb) {
      return false;
    }
    std::optional<SecureString> next_token;
    try {
      next_token = cb();
    } catch (...) {
      return false;
    }
    if (!next_token || next_token->Empty()) {
      return false;
    }
    std::lock_guard<std::mutex> lock(state_mu);
    if (identity_gen.load(std::memory_order_acquire) != expected_gen ||
        !identity.IsAuthenticated()) {
      next_token->Clear();
      return false;
    }
    identity.ReplaceToken(std::move(*next_token));
    current_etag.clear();
    etag_gen = expected_gen;
    otel->IncrementAuthTransition("token_refreshed");
    return true;
  }

  // Sends best-effort server-side JTI revocation for a detached SecureString before scrubbing it.
  void BestEffortRevokeToken(AuthMode mode, SecureString detached_token) {
    if (!transport || IsDisabledEndpoint(config.endpoint) || detached_token.Empty() ||
        mode == AuthMode::Anonymous) {
      detached_token.Clear();
      return;
    }
    HttpRequest req;
    req.method = "POST";
    req.url = detail::JoinUrl(config.endpoint, config.desktop_revoke_path);
    req.body = R"({"reason":"user_logout"})";
    req.timeout = config.request_timeout;
    req.spki_pins = config.spki_pins;
    req.mtls = config.mtls;
    req.headers["Content-Type"] = "application/json";
    req.headers["X-Toggle-Client-Key"] = config.client_key;
    req.headers["X-Toggle-SDK"] = std::string(kSdkName) + "/" + std::string(Version());
    req.headers["X-Toggle-SDK-Version"] = std::string(Version());
    req.headers["User-Agent"] = std::string(kSdkName) + "/" + std::string(Version());
    detail::ApplyOfrepSourceHeaders(req.headers, resolved_source_name);
    if (mode == AuthMode::OidcBearerJwt) {
      req.headers["Authorization"] = "Bearer " + std::string(detached_token.View());
    } else if (mode == AuthMode::SignedContextToken) {
      req.headers["X-Toggle-Context-Token"] = std::string(detached_token.View());
    }
    (void)transport->Send(req);

    // Scrub headers containing the token before exiting.
    for (auto& [k, v] : req.headers) {
      if (k == "Authorization" || k == "X-Toggle-Context-Token") {
        SecureZeroBytes(v.data(), v.size());
      }
    }
    detached_token.Clear();
  }

  struct PollOutcome {
    ErrorCode code = ErrorCode::Ok;
    std::optional<std::chrono::milliseconds> retry_after;
  };

  PollOutcome ExecuteSinglePoll() {
    PollOutcome result;
    if (IsDisabledEndpoint(config.endpoint) || !transport) {
      result.code = ErrorCode::Ok;
      return result;
    }

    const uint64_t gen = identity_gen.load(std::memory_order_acquire);

    // Check proactive 80% TTL token refresh before hitting Toggle.
    bool needs_proactive_refresh = false;
    {
      std::lock_guard<std::mutex> lock(state_mu);
      needs_proactive_refresh = ShouldProactivelyRefreshTokenLocked();
    }
    if (needs_proactive_refresh) {
      (void)TryRefreshToken(gen);
    }

    for (int attempt = 0; attempt < 2; ++attempt) {
      if (identity_gen.load(std::memory_order_acquire) != gen) {
        return result;  // Generation changed mid-flight; discard stale cycle.
      }

      AuthMode mode = AuthMode::Anonymous;
      SecureString token_copy;
      std::map<std::string, std::string> attrs_copy;
      std::string etag_copy;
      {
        std::lock_guard<std::mutex> lock(state_mu);
        if (identity_gen.load(std::memory_order_acquire) != gen) {
          return result;
        }
        mode = identity.Mode();
        if (identity.IsAuthenticated()) {
          token_copy = SecureString(identity.TokenView());
        }
        attrs_copy = device_attrs;
        if (etag_gen == gen) {
          etag_copy = current_etag;
        }
      }

      HttpRequest req;
      req.method = "POST";
      req.url = detail::JoinUrl(config.endpoint, config.ofrep_bulk_path);
      req.body = detail::BuildOfrepRequestBody(attrs_copy);
      req.timeout = config.request_timeout;
      req.spki_pins = config.spki_pins;
      req.mtls = config.mtls;
      req.headers["Content-Type"] = "application/json";
      req.headers["Accept"] = "application/json";
      req.headers["X-Toggle-Client-Key"] = config.client_key;
      req.headers["X-Toggle-SDK"] = std::string(kSdkName) + "/" + std::string(Version());
      req.headers["X-Toggle-SDK-Version"] = std::string(Version());
      req.headers["User-Agent"] = std::string(kSdkName) + "/" + std::string(Version());
      detail::ApplyOfrepSourceHeaders(req.headers, resolved_source_name);
      if (!etag_copy.empty()) {
        req.headers["If-None-Match"] = etag_copy;
      }
      if (mode == AuthMode::OidcBearerJwt && !token_copy.Empty()) {
        req.headers["Authorization"] = "Bearer " + std::string(token_copy.View());
      } else if (mode == AuthMode::SignedContextToken && !token_copy.Empty()) {
        req.headers["X-Toggle-Context-Token"] = std::string(token_copy.View());
      }

      HttpResponse resp = transport->Send(req);

      // Immediately scrub request authorization header bytes & token copy from RAM.
      for (auto& [k, v] : req.headers) {
        if (k == "Authorization" || k == "X-Toggle-Context-Token") {
          SecureZeroBytes(v.data(), v.size());
        }
      }
      token_copy.Clear();

      // Fence against identity transitions while HTTP request was in-flight!
      if (identity_gen.load(std::memory_order_acquire) != gen) {
        return result;
      }

      if (resp.status_code == 304) {
        otel->IncrementPoll("304");
        SetState(State::Ready);
        result.code = ErrorCode::Ok;
        return result;
      }

      if (resp.status_code == 200) {
        otel->IncrementPoll("200");
        auto parsed = detail::ParseOfrepBulkResponse(resp.body);
        if (parsed.error != ErrorCode::Ok) {
          const std::string err_msg = "Failed to parse OFREP bulk payload: " + parsed.error_message;
          Log(LogLevel::Error, err_msg);
          SetState(State::Degraded);
          EmitError(ErrorCode::ParseError, err_msg);
          result.code = ErrorCode::ParseError;
          return result;
        }

        const std::string next_etag = resp.Header("etag");
        auto next_snap = std::make_shared<detail::FlagSnapshot>();
        next_snap->flags = std::move(parsed.flags);
        next_snap->etag = next_etag;
        next_snap->identity_generation = gen;
        next_snap->authenticated = (mode != AuthMode::Anonymous);

        std::shared_ptr<detail::FlagSnapshot> prev_snap;
        {
          // Atomic fence check while swapping snapshot.
          std::lock_guard<std::mutex> st_lock(state_mu);
          if (identity_gen.load(std::memory_order_acquire) != gen) {
            // ~FlagSnapshot() scrubs next_snap safely when it leaves scope.
            return result;
          }
          current_etag = next_etag;
          etag_gen = gen;

          std::unique_lock<std::shared_mutex> sn_lock(snapshot_mu);
          prev_snap = active_snapshot;
          active_snapshot = next_snap;
          if (!next_snap->authenticated) {
            global_snapshot = next_snap;
          } else {
            // Keep global_snapshot refreshed with any flags marked client_global.
            auto updated_global = std::make_shared<detail::FlagSnapshot>(*global_snapshot);
            for (const auto& [k, e] : next_snap->flags) {
              if (e.visibility == FlagVisibility::ClientGlobal) {
                updated_global->flags[k] = e;
              }
            }
            global_snapshot = std::move(updated_global);
          }
        }

        SetState(State::Ready);
        if (prev_snap) {
          EmitFlagDiffs(*prev_snap, *next_snap, gen);
        }
        EmitSnapshotUpdated(*next_snap);
        result.code = ErrorCode::Ok;
        return result;
      }

      if (resp.status_code == 401) {
        otel->IncrementPoll("401");
        if (attempt == 0 && mode != AuthMode::Anonymous && TryRefreshToken(gen)) {
          continue;  // Single retry with freshly refreshed token.
        }
        // Fail closed on unrecoverable 401: wipe RAM token and drop back to global snapshot!
        if (mode != AuthMode::Anonymous) {
          std::shared_ptr<detail::FlagSnapshot> prev_snap;
          std::shared_ptr<detail::FlagSnapshot> restored_global;
          bool had_auth_snap = false;
          uint64_t next_gen = 0;
          {
            std::lock_guard<std::mutex> st_lock(state_mu);
            if (identity_gen.load(std::memory_order_acquire) == gen) {
              next_gen = identity_gen.fetch_add(1, std::memory_order_acq_rel) + 1;
              identity.Clear();
              authenticated_flag.store(false, std::memory_order_release);
              current_etag.clear();
              etag_gen = next_gen;

              std::unique_lock<std::shared_mutex> sn_lock(snapshot_mu);
              prev_snap = active_snapshot;
              had_auth_snap = prev_snap && prev_snap->authenticated;
              restored_global = std::make_shared<detail::FlagSnapshot>(*global_snapshot);
              restored_global->identity_generation = next_gen;
              restored_global->authenticated = false;
              active_snapshot = restored_global;
            }
          }
          if (had_auth_snap && prev_snap && restored_global) {
            EmitFlagDiffs(*prev_snap, *restored_global, next_gen);
            EmitSnapshotUpdated(*restored_global);
          }
          // prev_snap scrubs automatically in ~FlagSnapshot() once the last reader releases it.
          otel->IncrementAuthTransition("expired_reverted_global");
        }
        SetState(State::Degraded);
        EmitError(ErrorCode::Unauthorized, "Toggle OFREP returned HTTP 401 Unauthorized");
        result.code = ErrorCode::Unauthorized;
        return result;
      }

      if (resp.status_code == 403) {
        otel->IncrementPoll("403");
        SetState(State::Degraded);
        EmitError(ErrorCode::Forbidden, "Toggle OFREP returned HTTP 403 Forbidden");
        result.code = ErrorCode::Forbidden;
        return result;
      }

      if (resp.status_code == 429) {
        otel->IncrementPoll("429");
        const std::string retry_hdr = resp.Header("retry-after");
        if (!retry_hdr.empty()) {
          try {
            const long secs = std::stol(retry_hdr);
            if (secs > 0) {
              result.retry_after = std::chrono::milliseconds(secs * 1000);
            }
          } catch (...) {
          }
        }
        SetState(State::Degraded);
        EmitError(ErrorCode::RateLimited, "Toggle OFREP returned HTTP 429 Too Many Requests");
        result.code = ErrorCode::RateLimited;
        return result;
      }

      otel->IncrementPoll(resp.status_code >= 500 ? "5xx" : "transport_err");
      SetState(State::Degraded);
      const std::string err_msg = !resp.transport_error.empty()
                                      ? resp.transport_error
                                      : ("Toggle OFREP HTTP error " + std::to_string(resp.status_code));
      EmitError(ErrorCode::TransportError, err_msg);
      result.code = ErrorCode::TransportError;
      return result;
    }

    return result;
  }

  void WorkerLoop() {
    std::mt19937_64 rng(std::random_device{}());
    std::uniform_real_distribution<double> jitter(0.90, 1.10);

    std::chrono::milliseconds current_backoff =
        std::max(std::chrono::milliseconds(500), config.poll_interval / 4);
    auto last_telemetry_flush = std::chrono::steady_clock::now();

    while (true) {
      {
        std::unique_lock<std::mutex> lock(worker_mu);
        if (stop_requested) {
          break;
        }
        wake_requested = false;
      }

      const auto outcome = ExecuteSinglePoll();
      {
        std::lock_guard<std::mutex> lock(worker_mu);
        if (!first_poll_completed) {
          first_poll_completed = true;
          ready_cv.notify_all();
        }
      }

      const auto now = std::chrono::steady_clock::now();
      if (now - last_telemetry_flush >= config.watcher_flush_interval) {
        watcher->Flush();
        otel->Flush();
        last_telemetry_flush = now;
      }

      std::chrono::milliseconds wait_ms = config.poll_interval;
      if (outcome.code == ErrorCode::Ok) {
        current_backoff = std::max(std::chrono::milliseconds(500), config.poll_interval / 4);
      } else if (outcome.retry_after.has_value()) {
        wait_ms = std::min(*outcome.retry_after, config.max_backoff);
      } else {
        wait_ms = std::min(current_backoff, config.max_backoff);
        current_backoff = std::min(current_backoff * 2, config.max_backoff);
      }

      const auto jittered =
          std::chrono::milliseconds(static_cast<int64_t>(wait_ms.count() * jitter(rng)));

      std::unique_lock<std::mutex> lock(worker_mu);
      worker_cv.wait_for(lock, jittered, [this]() { return stop_requested || wake_requested; });
      if (stop_requested) {
        break;
      }
    }

    watcher->Flush();
    otel->Flush();
  }
};

ToggleDesktopClient::ToggleDesktopClient(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

ToggleDesktopClient::~ToggleDesktopClient() { Stop(); }

Result<std::unique_ptr<ToggleDesktopClient>> ToggleDesktopClient::Create(
    ToggleDesktopConfig config) {
  Result<std::unique_ptr<ToggleDesktopClient>> res;

  // Fail-closed guardrail: never allow server/relay/service/ingest keys in desktop builds!
  if (IsForbiddenServerKeyPrefix(config.client_key)) {
    res.code = ErrorCode::ForbiddenServerKey;
    res.error_message =
        "Refusing to initialize ToggleDesktopClient with a privileged server/relay/service key. "
        "Desktop applications must use a publishable tgl_client_<env>_* key only.";
    return res;
  }

  // SPKI pinning safety check: require >= 2 pins (active + backup) when enabled.
  if (config.spki_pins.size() == 1) {
    res.code = ErrorCode::InvalidConfig;
    res.error_message =
        "spki_pins must contain at least 2 SHA-256 SPKI pins (active + backup) when enabled.";
    return res;
  }

  const bool disabled = IsDisabledEndpoint(config.endpoint);
  if (!disabled && config.client_key.empty()) {
    res.code = ErrorCode::InvalidConfig;
    res.error_message = "client_key (tgl_client_<env>_*) is required when endpoint is configured.";
    return res;
  }

  if (config.poll_interval.count() < 1000) {
    config.poll_interval = std::chrono::milliseconds(1000);
  }
  if (config.request_timeout.count() < 100) {
    config.request_timeout = std::chrono::milliseconds(100);
  }
  if (config.max_backoff < config.poll_interval) {
    config.max_backoff = config.poll_interval;
  }

  std::shared_ptr<IHttpTransport> transport = config.http_transport;
  if (!disabled && !transport) {
    transport = CreateDefaultHttpTransport();
    if (!transport) {
      res.code = ErrorCode::InvalidConfig;
      res.error_message =
          "No HTTP transport available. Provide config.http_transport or compile with "
          "TOGGLE_ENABLE_DEFAULT_HTTP=ON.";
      return res;
    }
  }

  auto impl = std::make_unique<Impl>(std::move(config), std::move(transport));
  impl->state.store(disabled ? State::Off : State::Starting, std::memory_order_release);
  res.value = std::unique_ptr<ToggleDesktopClient>(new ToggleDesktopClient(std::move(impl)));
  res.code = ErrorCode::Ok;
  return res;
}

void ToggleDesktopClient::Start() {
  if (!impl_ || IsDisabledEndpoint(impl_->config.endpoint)) {
    return;
  }
  std::lock_guard<std::mutex> lock(impl_->worker_mu);
  if (impl_->started) {
    return;
  }
  impl_->stop_requested = false;
  impl_->started = true;
  impl_->worker_thread = std::thread([this]() { impl_->WorkerLoop(); });
}

bool ToggleDesktopClient::WaitUntilReady(std::chrono::milliseconds timeout) {
  if (!impl_) return false;
  if (IsDisabledEndpoint(impl_->config.endpoint)) return true;
  std::unique_lock<std::mutex> lock(impl_->worker_mu);
  return impl_->ready_cv.wait_for(
      lock, timeout, [this]() { return impl_->first_poll_completed || impl_->stop_requested; });
}

void ToggleDesktopClient::Stop() noexcept {
  if (!impl_) return;
  try {
    {
      std::lock_guard<std::mutex> lock(impl_->worker_mu);
      impl_->stop_requested = true;
      impl_->wake_requested = true;
    }
    impl_->worker_cv.notify_all();
    impl_->ready_cv.notify_all();

    if (impl_->worker_thread.joinable()) {
      impl_->worker_thread.join();
    }

    std::vector<Impl::PendingRevoke> pending_revokes;
    {
      std::lock_guard<std::mutex> lock(impl_->revoke_mu);
      impl_->revokes_closed = true;
      pending_revokes.swap(impl_->revoke_threads);
    }
    for (auto& pr : pending_revokes) {
      if (pr.thread.joinable()) {
        pr.thread.join();
      }
    }

    // Scrub sensitive identity token and flag snapshots from process RAM on shutdown!
    {
      std::lock_guard<std::mutex> st_lock(impl_->state_mu);
      impl_->identity.Clear();
      impl_->authenticated_flag.store(false, std::memory_order_release);
      if (!impl_->current_etag.empty()) {
        SecureZeroBytes(impl_->current_etag.data(), impl_->current_etag.size());
        impl_->current_etag.clear();
      }
    }
    {
      // Replace snapshots with a fresh empty snapshot (never nullptr) so concurrent
      // readers safely finish and ~FlagSnapshot() scrubs released snapshots race-free.
      auto empty = std::make_shared<detail::FlagSnapshot>();
      std::unique_lock<std::shared_mutex> sn_lock(impl_->snapshot_mu);
      impl_->global_snapshot = empty;
      impl_->active_snapshot = std::move(empty);
    }

    impl_->SetState(State::Stopped);
  } catch (...) {
  }
}

void ToggleDesktopClient::RefreshNow() noexcept {
  if (!impl_ || IsDisabledEndpoint(impl_->config.endpoint)) return;
  try {
    {
      std::lock_guard<std::mutex> lock(impl_->worker_mu);
      impl_->wake_requested = true;
    }
    impl_->worker_cv.notify_one();
  } catch (...) {
  }
}

ErrorCode ToggleDesktopClient::RefreshSync() {
  if (!impl_) return ErrorCode::InvalidConfig;
  const auto outcome = impl_->ExecuteSinglePoll();
  {
    std::lock_guard<std::mutex> lock(impl_->worker_mu);
    impl_->first_poll_completed = true;
    impl_->ready_cv.notify_all();
  }
  return outcome.code;
}

void ToggleDesktopClient::SetAuthenticatedIdentity(AuthIdentity identity) {
  if (!impl_) return;
  if (!identity.IsAuthenticated()) {
    ClearIdentity(false);
    return;
  }
  std::shared_ptr<detail::FlagSnapshot> prev_snap;
  std::shared_ptr<detail::FlagSnapshot> restored_global;
  bool should_revert = false;
  uint64_t next_gen = 0;
  {
    std::lock_guard<std::mutex> lock(impl_->state_mu);
    const bool same_principal_renewal =
        impl_->identity.IsAuthenticated() && impl_->identity.Mode() == identity.Mode() &&
        detail::IsSameJwtPrincipal(impl_->identity.TokenView(), identity.TokenView());
    next_gen = impl_->identity_gen.fetch_add(1, std::memory_order_acq_rel) + 1;
    impl_->identity = std::move(identity);
    impl_->authenticated_flag.store(true, std::memory_order_release);
    impl_->current_etag.clear();
    impl_->etag_gen = next_gen;

    // On user/tenant/role/mode switch, drop prior user's client_authenticated flags immediately
    // so User A's flags never leak under User B. For same-principal proactive token renewals,
    // preserve the active snapshot seamlessly so UI features do not flicker off during refresh.
    if (!same_principal_renewal) {
      std::unique_lock<std::shared_mutex> sn_lock(impl_->snapshot_mu);
      prev_snap = impl_->active_snapshot;
      if (prev_snap && prev_snap->authenticated) {
        should_revert = true;
        restored_global = std::make_shared<detail::FlagSnapshot>(*impl_->global_snapshot);
        restored_global->identity_generation = next_gen;
        restored_global->authenticated = false;
        impl_->active_snapshot = restored_global;
      }
    }
  }
  if (should_revert && prev_snap && restored_global) {
    impl_->EmitFlagDiffs(*prev_snap, *restored_global, next_gen);
    impl_->EmitSnapshotUpdated(*restored_global);
  }
  impl_->otel->IncrementAuthTransition("login");
  RefreshNow();
}

ErrorCode ToggleDesktopClient::SetAuthenticatedIdentityAndRefresh(AuthIdentity identity) {
  if (!impl_) return ErrorCode::InvalidConfig;
  if (!identity.IsAuthenticated()) {
    ClearIdentity(false);
    return ErrorCode::Ok;
  }
  std::shared_ptr<detail::FlagSnapshot> prev_snap;
  std::shared_ptr<detail::FlagSnapshot> restored_global;
  bool should_revert = false;
  uint64_t next_gen = 0;
  {
    std::lock_guard<std::mutex> lock(impl_->state_mu);
    const bool same_principal_renewal =
        impl_->identity.IsAuthenticated() && impl_->identity.Mode() == identity.Mode() &&
        detail::IsSameJwtPrincipal(impl_->identity.TokenView(), identity.TokenView());
    next_gen = impl_->identity_gen.fetch_add(1, std::memory_order_acq_rel) + 1;
    impl_->identity = std::move(identity);
    impl_->authenticated_flag.store(true, std::memory_order_release);
    impl_->current_etag.clear();
    impl_->etag_gen = next_gen;

    if (!same_principal_renewal) {
      std::unique_lock<std::shared_mutex> sn_lock(impl_->snapshot_mu);
      prev_snap = impl_->active_snapshot;
      if (prev_snap && prev_snap->authenticated) {
        should_revert = true;
        restored_global = std::make_shared<detail::FlagSnapshot>(*impl_->global_snapshot);
        restored_global->identity_generation = next_gen;
        restored_global->authenticated = false;
        impl_->active_snapshot = restored_global;
      }
    }
  }
  if (should_revert && prev_snap && restored_global) {
    impl_->EmitFlagDiffs(*prev_snap, *restored_global, next_gen);
    impl_->EmitSnapshotUpdated(*restored_global);
  }
  impl_->otel->IncrementAuthTransition("login");
  return RefreshSync();
}

void ToggleDesktopClient::UpdateDeviceAttributes(
    std::map<std::string, std::string> device_attributes) {
  if (!impl_) return;
  {
    std::lock_guard<std::mutex> lock(impl_->state_mu);
    impl_->device_attrs = SanitizeDeviceAttributes(device_attributes);
    impl_->current_etag.clear();
  }
  RefreshNow();
}

void ToggleDesktopClient::ClearIdentity(bool revoke_remotely, bool clear_device_attributes) {
  if (!impl_) return;

  AuthMode prev_mode = AuthMode::Anonymous;
  SecureString detached_token;
  std::shared_ptr<detail::FlagSnapshot> prev_snap;
  std::shared_ptr<detail::FlagSnapshot> restored_global;
  bool had_auth_snap = false;
  uint64_t next_gen = 0;

  {
    std::lock_guard<std::mutex> st_lock(impl_->state_mu);
    next_gen = impl_->identity_gen.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (impl_->identity.IsAuthenticated()) {
      prev_mode = impl_->identity.Mode();
      if (revoke_remotely) {
        detached_token = SecureString(impl_->identity.TokenView());
      }
    }
    impl_->identity.Clear();
    impl_->authenticated_flag.store(false, std::memory_order_release);
    if (clear_device_attributes) {
      impl_->device_attrs.clear();
    }
    impl_->current_etag.clear();
    impl_->etag_gen = next_gen;

    std::unique_lock<std::shared_mutex> sn_lock(impl_->snapshot_mu);
    prev_snap = impl_->active_snapshot;
    had_auth_snap = prev_snap && prev_snap->authenticated;
    restored_global = std::make_shared<detail::FlagSnapshot>(*impl_->global_snapshot);
    restored_global->identity_generation = next_gen;
    restored_global->authenticated = false;
    impl_->active_snapshot = restored_global;
  }

  // Immediately fire diff callbacks for all dropped authenticated flags.
  // prev_snap scrubs automatically in ~FlagSnapshot() when the last reader releases it.
  if (had_auth_snap && prev_snap && restored_global) {
    impl_->EmitFlagDiffs(*prev_snap, *restored_global, next_gen);
    impl_->EmitSnapshotUpdated(*restored_global);
  }

  impl_->otel->IncrementAuthTransition("logout");

  if (revoke_remotely && !detached_token.Empty() &&
      impl_->state.load(std::memory_order_acquire) != State::Stopped) {
    impl_->BestEffortRevokeToken(prev_mode, std::move(detached_token));
  } else {
    detached_token.Clear();
  }

  RefreshNow();
}

void ToggleDesktopClient::ClearIdentityAsync(bool revoke_remotely, bool clear_device_attributes) {
  if (!impl_) return;

  AuthMode prev_mode = AuthMode::Anonymous;
  SecureString detached_token;
  std::shared_ptr<detail::FlagSnapshot> prev_snap;
  std::shared_ptr<detail::FlagSnapshot> restored_global;
  bool had_auth_snap = false;
  uint64_t next_gen = 0;

  {
    std::lock_guard<std::mutex> st_lock(impl_->state_mu);
    next_gen = impl_->identity_gen.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (impl_->identity.IsAuthenticated()) {
      prev_mode = impl_->identity.Mode();
      if (revoke_remotely) {
        detached_token = SecureString(impl_->identity.TokenView());
      }
    }
    impl_->identity.Clear();
    impl_->authenticated_flag.store(false, std::memory_order_release);
    if (clear_device_attributes) {
      impl_->device_attrs.clear();
    }
    impl_->current_etag.clear();
    impl_->etag_gen = next_gen;

    std::unique_lock<std::shared_mutex> sn_lock(impl_->snapshot_mu);
    prev_snap = impl_->active_snapshot;
    had_auth_snap = prev_snap && prev_snap->authenticated;
    restored_global = std::make_shared<detail::FlagSnapshot>(*impl_->global_snapshot);
    restored_global->identity_generation = next_gen;
    restored_global->authenticated = false;
    impl_->active_snapshot = restored_global;
  }

  if (had_auth_snap && prev_snap && restored_global) {
    impl_->EmitFlagDiffs(*prev_snap, *restored_global, next_gen);
    impl_->EmitSnapshotUpdated(*restored_global);
  }

  impl_->otel->IncrementAuthTransition("logout");

  if (revoke_remotely && !detached_token.Empty() && !IsDisabledEndpoint(impl_->config.endpoint)) {
    Impl* raw_impl = impl_.get();
    // Reap completed revoke threads outside the catch so RAII PendingRevoke joins safely.
    std::vector<Impl::PendingRevoke> finished;
    try {
      auto tok_ptr = std::make_shared<SecureString>(std::move(detached_token));
      auto done = std::make_shared<std::atomic<bool>>(false);
      {
        std::lock_guard<std::mutex> lock(impl_->revoke_mu);
        if (impl_->revokes_closed) {
          tok_ptr->Clear();
        } else {
          auto it = impl_->revoke_threads.begin();
          while (it != impl_->revoke_threads.end()) {
            if (it->done && it->done->load(std::memory_order_acquire)) {
              finished.push_back(std::move(*it));
              it = impl_->revoke_threads.erase(it);
            } else {
              ++it;
            }
          }
          // Pre-reserve capacity BEFORE constructing the thread so emplace_back is noexcept.
          impl_->revoke_threads.reserve(impl_->revoke_threads.size() + 1);
          std::thread revoke_thread([raw_impl, prev_mode, tok_ptr, done]() noexcept {
            try {
              raw_impl->BestEffortRevokeToken(prev_mode, std::move(*tok_ptr));
            } catch (...) {
              tok_ptr->Clear();
            }
            done->store(true, std::memory_order_release);
          });
          impl_->revoke_threads.emplace_back(std::move(done), std::move(revoke_thread));
        }
      }
    } catch (...) {
      detached_token.Clear();
    }
    // `finished` joins cleanly here outside revoke_mu via ~PendingRevoke().
  } else {
    detached_token.Clear();
  }

  RefreshNow();
}

void ToggleDesktopClient::FlushTelemetry() {
  if (!impl_) return;
  impl_->watcher->Flush();
  impl_->otel->Flush();
}

SubscriptionHandle ToggleDesktopClient::SubscribeFlagChanged(std::string key,
                                                             FlagChangedCallback cb) {
  if (!impl_ || !cb) return SubscriptionHandle{};
  uint64_t id = 0;
  {
    std::lock_guard<std::mutex> lock(impl_->sub_mu);
    id = impl_->next_sub_id++;
    impl_->flag_subs.push_back(Impl::FlagSub{id, std::move(key), std::move(cb)});
  }
  Impl* raw_impl = impl_.get();
  return SubscriptionHandle([raw_impl, id]() {
    std::lock_guard<std::mutex> lock(raw_impl->sub_mu);
    auto& vec = raw_impl->flag_subs;
    vec.erase(std::remove_if(vec.begin(), vec.end(),
                             [id](const Impl::FlagSub& s) { return s.id == id; }),
              vec.end());
  });
}

SubscriptionHandle ToggleDesktopClient::SubscribeAnyFlagChanged(FlagChangedCallback cb) {
  return SubscribeFlagChanged(std::string{}, std::move(cb));
}

SubscriptionHandle ToggleDesktopClient::SubscribeSnapshotUpdated(SnapshotUpdatedCallback cb) {
  if (!impl_ || !cb) return SubscriptionHandle{};
  uint64_t id = 0;
  {
    std::lock_guard<std::mutex> lock(impl_->sub_mu);
    id = impl_->next_sub_id++;
    impl_->snapshot_subs.push_back(Impl::SnapshotSub{id, std::move(cb)});
  }
  Impl* raw_impl = impl_.get();
  return SubscriptionHandle([raw_impl, id]() {
    std::lock_guard<std::mutex> lock(raw_impl->sub_mu);
    auto& vec = raw_impl->snapshot_subs;
    vec.erase(std::remove_if(vec.begin(), vec.end(),
                             [id](const Impl::SnapshotSub& s) { return s.id == id; }),
              vec.end());
  });
}

SubscriptionHandle ToggleDesktopClient::SubscribeStateChanged(StateChangedCallback cb) {
  if (!impl_ || !cb) return SubscriptionHandle{};
  uint64_t id = 0;
  {
    std::lock_guard<std::mutex> lock(impl_->sub_mu);
    id = impl_->next_sub_id++;
    impl_->state_subs.push_back(Impl::StateSub{id, std::move(cb)});
  }
  Impl* raw_impl = impl_.get();
  return SubscriptionHandle([raw_impl, id]() {
    std::lock_guard<std::mutex> lock(raw_impl->sub_mu);
    auto& vec = raw_impl->state_subs;
    vec.erase(std::remove_if(vec.begin(), vec.end(),
                             [id](const Impl::StateSub& s) { return s.id == id; }),
              vec.end());
  });
}

SubscriptionHandle ToggleDesktopClient::SubscribeError(ErrorCallback cb) {
  if (!impl_ || !cb) return SubscriptionHandle{};
  uint64_t id = 0;
  {
    std::lock_guard<std::mutex> lock(impl_->sub_mu);
    id = impl_->next_sub_id++;
    impl_->error_subs.push_back(Impl::ErrorSub{id, std::move(cb)});
  }
  Impl* raw_impl = impl_.get();
  return SubscriptionHandle([raw_impl, id]() {
    std::lock_guard<std::mutex> lock(raw_impl->sub_mu);
    auto& vec = raw_impl->error_subs;
    vec.erase(std::remove_if(vec.begin(), vec.end(),
                             [id](const Impl::ErrorSub& s) { return s.id == id; }),
              vec.end());
  });
}

State ToggleDesktopClient::GetState() const noexcept {
  return impl_ ? impl_->state.load(std::memory_order_acquire) : State::Off;
}

bool ToggleDesktopClient::IsAuthenticated() const noexcept {
  return impl_ && impl_->authenticated_flag.load(std::memory_order_acquire);
}

uint64_t ToggleDesktopClient::IdentityGeneration() const noexcept {
  return impl_ ? impl_->identity_gen.load(std::memory_order_acquire) : 0;
}

std::map<std::string, EvaluatedFlagEntry> ToggleDesktopClient::CurrentSnapshot() const {
  if (!impl_) return {};
  auto snap = impl_->LoadActiveSnapshot();
  return snap ? snap->flags : std::map<std::string, EvaluatedFlagEntry>{};
}

bool ToggleDesktopClient::GetBool(std::string_view key, bool fallback) const noexcept {
  return EvaluateBoolDetails(key, fallback).value;
}

std::string ToggleDesktopClient::GetString(std::string_view key,
                                           std::string_view fallback) const noexcept {
  return EvaluateStringDetails(key, fallback).value;
}

int64_t ToggleDesktopClient::GetInt64(std::string_view key, int64_t fallback) const noexcept {
  return EvaluateInt64Details(key, fallback).value;
}

double ToggleDesktopClient::GetDouble(std::string_view key, double fallback) const noexcept {
  return EvaluateDoubleDetails(key, fallback).value;
}

nlohmann::json ToggleDesktopClient::GetJson(std::string_view key,
                                            const nlohmann::json& fallback) const noexcept {
  return EvaluateJsonDetails(key, fallback).value;
}

EvaluationDetails<bool> ToggleDesktopClient::EvaluateBoolDetails(std::string_view key,
                                                                 bool fallback) const noexcept {
  EvaluationDetails<bool> out;
  out.flag_key = std::string(key);
  out.value = fallback;
  if (!impl_) return out;

  try {
    auto snap = impl_->LoadActiveSnapshot();
    const std::string k(key);
    if (!snap) {
      out.error_code = ErrorCode::FlagNotFound;
      out.reason = "DEFAULT";
      impl_->watcher->Record(key, "boolean", "miss", "FLAG_NOT_FOUND");
      impl_->otel->IncrementEvaluation("miss");
      return out;
    }
    auto it = snap->flags.find(k);
    if (it == snap->flags.end()) {
      out.error_code = ErrorCode::FlagNotFound;
      out.reason = "DEFAULT";
      impl_->watcher->Record(key, "boolean", "miss", "FLAG_NOT_FOUND");
      impl_->otel->IncrementEvaluation("miss");
      return out;
    }
    const auto& entry = it->second;
    if (!entry.value.IsBool()) {
      out.error_code = ErrorCode::TypeMismatch;
      out.reason = "ERROR";
      out.error_message = "Flag value is not boolean";
      impl_->watcher->Record(key, "boolean", "type_mismatch", "TYPE_MISMATCH");
      impl_->otel->IncrementEvaluation("type_mismatch");
      return out;
    }
    out.value = entry.value.AsBool(fallback);
    out.variant = entry.variant;
    out.reason = entry.reason.empty() ? "STATIC" : entry.reason;
    out.version = entry.version;
    out.big_segments_status = entry.big_segments_status;
    out.metadata = entry.metadata;
    const std::string_view outcome = (out.reason == "DISABLED") ? "disabled" : "hit";
    impl_->watcher->Record(key, "boolean", outcome);
    impl_->otel->IncrementEvaluation(outcome);
  } catch (...) {
  }
  return out;
}

EvaluationDetails<std::string> ToggleDesktopClient::EvaluateStringDetails(
    std::string_view key,
    std::string_view fallback) const noexcept {
  EvaluationDetails<std::string> out;
  out.flag_key = std::string(key);
  out.value = std::string(fallback);
  if (!impl_) return out;

  try {
    auto snap = impl_->LoadActiveSnapshot();
    const std::string k(key);
    if (!snap || snap->flags.find(k) == snap->flags.end()) {
      out.error_code = ErrorCode::FlagNotFound;
      out.reason = "DEFAULT";
      impl_->watcher->Record(key, "string", "miss", "FLAG_NOT_FOUND");
      impl_->otel->IncrementEvaluation("miss");
      return out;
    }
    const auto& entry = snap->flags.at(k);
    if (!entry.value.IsString()) {
      out.error_code = ErrorCode::TypeMismatch;
      out.reason = "ERROR";
      out.error_message = "Flag value is not string";
      impl_->watcher->Record(key, "string", "type_mismatch", "TYPE_MISMATCH");
      impl_->otel->IncrementEvaluation("type_mismatch");
      return out;
    }
    out.value = entry.value.AsString(fallback);
    out.variant = entry.variant;
    out.reason = entry.reason.empty() ? "STATIC" : entry.reason;
    out.version = entry.version;
    out.big_segments_status = entry.big_segments_status;
    out.metadata = entry.metadata;
    const std::string_view outcome = (out.reason == "DISABLED") ? "disabled" : "hit";
    impl_->watcher->Record(key, "string", outcome);
    impl_->otel->IncrementEvaluation(outcome);
  } catch (...) {
  }
  return out;
}

EvaluationDetails<int64_t> ToggleDesktopClient::EvaluateInt64Details(
    std::string_view key,
    int64_t fallback) const noexcept {
  EvaluationDetails<int64_t> out;
  out.flag_key = std::string(key);
  out.value = fallback;
  if (!impl_) return out;

  try {
    auto snap = impl_->LoadActiveSnapshot();
    const std::string k(key);
    if (!snap || snap->flags.find(k) == snap->flags.end()) {
      out.error_code = ErrorCode::FlagNotFound;
      out.reason = "DEFAULT";
      impl_->watcher->Record(key, "number", "miss", "FLAG_NOT_FOUND");
      impl_->otel->IncrementEvaluation("miss");
      return out;
    }
    const auto& entry = snap->flags.at(k);
    if (!entry.value.IsInt64() && !entry.value.IsDouble()) {
      out.error_code = ErrorCode::TypeMismatch;
      out.reason = "ERROR";
      out.error_message = "Flag value is not numeric";
      impl_->watcher->Record(key, "number", "type_mismatch", "TYPE_MISMATCH");
      impl_->otel->IncrementEvaluation("type_mismatch");
      return out;
    }
    out.value = entry.value.AsInt64(fallback);
    out.variant = entry.variant;
    out.reason = entry.reason.empty() ? "STATIC" : entry.reason;
    out.version = entry.version;
    out.big_segments_status = entry.big_segments_status;
    out.metadata = entry.metadata;
    const std::string_view outcome = (out.reason == "DISABLED") ? "disabled" : "hit";
    impl_->watcher->Record(key, "number", outcome);
    impl_->otel->IncrementEvaluation(outcome);
  } catch (...) {
  }
  return out;
}

EvaluationDetails<double> ToggleDesktopClient::EvaluateDoubleDetails(
    std::string_view key,
    double fallback) const noexcept {
  EvaluationDetails<double> out;
  out.flag_key = std::string(key);
  out.value = fallback;
  if (!impl_) return out;

  try {
    auto snap = impl_->LoadActiveSnapshot();
    const std::string k(key);
    if (!snap || snap->flags.find(k) == snap->flags.end()) {
      out.error_code = ErrorCode::FlagNotFound;
      out.reason = "DEFAULT";
      impl_->watcher->Record(key, "number", "miss", "FLAG_NOT_FOUND");
      impl_->otel->IncrementEvaluation("miss");
      return out;
    }
    const auto& entry = snap->flags.at(k);
    if (!entry.value.IsDouble() && !entry.value.IsInt64()) {
      out.error_code = ErrorCode::TypeMismatch;
      out.reason = "ERROR";
      out.error_message = "Flag value is not numeric";
      impl_->watcher->Record(key, "number", "type_mismatch", "TYPE_MISMATCH");
      impl_->otel->IncrementEvaluation("type_mismatch");
      return out;
    }
    out.value = entry.value.AsDouble(fallback);
    out.variant = entry.variant;
    out.reason = entry.reason.empty() ? "STATIC" : entry.reason;
    out.version = entry.version;
    out.big_segments_status = entry.big_segments_status;
    out.metadata = entry.metadata;
    const std::string_view outcome = (out.reason == "DISABLED") ? "disabled" : "hit";
    impl_->watcher->Record(key, "number", outcome);
    impl_->otel->IncrementEvaluation(outcome);
  } catch (...) {
  }
  return out;
}

EvaluationDetails<nlohmann::json> ToggleDesktopClient::EvaluateJsonDetails(
    std::string_view key,
    const nlohmann::json& fallback) const noexcept {
  EvaluationDetails<nlohmann::json> out;
  out.flag_key = std::string(key);
  out.value = fallback;
  if (!impl_) return out;

  try {
    auto snap = impl_->LoadActiveSnapshot();
    const std::string k(key);
    if (!snap || snap->flags.find(k) == snap->flags.end()) {
      out.error_code = ErrorCode::FlagNotFound;
      out.reason = "DEFAULT";
      impl_->watcher->Record(key, "object", "miss", "FLAG_NOT_FOUND");
      impl_->otel->IncrementEvaluation("miss");
      return out;
    }
    const auto& entry = snap->flags.at(k);
    out.value = entry.value.AsJson(fallback);
    out.variant = entry.variant;
    out.reason = entry.reason.empty() ? "STATIC" : entry.reason;
    out.version = entry.version;
    out.big_segments_status = entry.big_segments_status;
    out.metadata = entry.metadata;
    const std::string_view outcome = (out.reason == "DISABLED") ? "disabled" : "hit";
    impl_->watcher->Record(key, "object", outcome);
    impl_->otel->IncrementEvaluation(outcome);
  } catch (...) {
  }
  return out;
}

}  // namespace toggle
