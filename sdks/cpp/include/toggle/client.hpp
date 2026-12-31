// SPDX-License-Identifier: MIT
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

#include "toggle/auth.hpp"
#include "toggle/config.hpp"
#include "toggle/types.hpp"

namespace toggle {

// Abstract interface implemented by ToggleDesktopClient and InMemoryMockClient
// for dependency injection and deterministic consumer GoogleTests.
class IToggleClient {
 public:
  virtual ~IToggleClient() = default;

  [[nodiscard]] virtual State GetState() const noexcept = 0;
  [[nodiscard]] virtual bool IsAuthenticated() const noexcept = 0;

  [[nodiscard]] virtual bool GetBool(std::string_view key, bool fallback) const noexcept = 0;
  [[nodiscard]] virtual std::string GetString(std::string_view key,
                                              std::string_view fallback) const noexcept = 0;
  [[nodiscard]] virtual int64_t GetInt64(std::string_view key, int64_t fallback) const noexcept = 0;
  [[nodiscard]] virtual double GetDouble(std::string_view key, double fallback) const noexcept = 0;
  [[nodiscard]] virtual nlohmann::json GetJson(std::string_view key,
                                               const nlohmann::json& fallback) const noexcept = 0;

  [[nodiscard]] virtual EvaluationDetails<bool> EvaluateBoolDetails(
      std::string_view key,
      bool fallback) const noexcept = 0;
  [[nodiscard]] virtual EvaluationDetails<std::string> EvaluateStringDetails(
      std::string_view key,
      std::string_view fallback) const noexcept = 0;
  [[nodiscard]] virtual EvaluationDetails<int64_t> EvaluateInt64Details(
      std::string_view key,
      int64_t fallback) const noexcept = 0;
  [[nodiscard]] virtual EvaluationDetails<double> EvaluateDoubleDetails(
      std::string_view key,
      double fallback) const noexcept = 0;
  [[nodiscard]] virtual EvaluationDetails<nlohmann::json> EvaluateJsonDetails(
      std::string_view key,
      const nlohmann::json& fallback) const noexcept = 0;
};

// RAII subscription token — automatically unsubscribes when destroyed or Reset().
class SubscriptionHandle {
 public:
  SubscriptionHandle() noexcept = default;
  explicit SubscriptionHandle(std::function<void()> unsubscribe) noexcept
      : unsubscribe_(std::move(unsubscribe)) {}

  SubscriptionHandle(const SubscriptionHandle&) = delete;
  SubscriptionHandle& operator=(const SubscriptionHandle&) = delete;

  SubscriptionHandle(SubscriptionHandle&& other) noexcept
      : unsubscribe_(std::move(other.unsubscribe_)) {
    other.unsubscribe_ = nullptr;
  }
  SubscriptionHandle& operator=(SubscriptionHandle&& other) noexcept {
    if (this != &other) {
      Reset();
      unsubscribe_ = std::move(other.unsubscribe_);
      other.unsubscribe_ = nullptr;
    }
    return *this;
  }

  ~SubscriptionHandle() noexcept { Reset(); }

  void Reset() noexcept {
    if (unsubscribe_) {
      auto fn = std::move(unsubscribe_);
      unsubscribe_ = nullptr;
      try {
        fn();
      } catch (...) {
      }
    }
  }

  [[nodiscard]] bool Active() const noexcept { return static_cast<bool>(unsubscribe_); }

 private:
  std::function<void()> unsubscribe_;
};

using FlagChangedCallback = std::function<void(const FlagChangeEvent&)>;
using SnapshotUpdatedCallback = std::function<void(const SnapshotUpdatedEvent&)>;
using StateChangedCallback = std::function<void(State old_state, State new_state)>;
using ErrorCallback = std::function<void(ErrorCode code, std::string_view message)>;

// Production 100% in-memory Toggle C++ Desktop Client.
// Never writes tokens or flag snapshots to disk or OS credential vaults.
class ToggleDesktopClient final : public IToggleClient {
 public:
  [[nodiscard]] static Result<std::unique_ptr<ToggleDesktopClient>> Create(
      ToggleDesktopConfig config);

  ToggleDesktopClient(const ToggleDesktopClient&) = delete;
  ToggleDesktopClient& operator=(const ToggleDesktopClient&) = delete;
  ~ToggleDesktopClient() override;

  // Starts asynchronous pre-login global flag polling (non-blocking; compiled-in defaults
  // remain immediately readable via Get*() before the first HTTP response returns).
  void Start();

  // Synchronously blocks up to `timeout` for the initial snapshot (useful in CLI/tests).
  [[nodiscard]] bool WaitUntilReady(std::chrono::milliseconds timeout);

  // Stops polling, flushes telemetry, joins background worker, and scrubs sensitive RAM.
  void Stop() noexcept;

  // Triggers an immediate conditional refresh (e.g. on laptop wake or VPN reconnect).
  void RefreshNow() noexcept;
  void NotifyNetworkChanged() noexcept { RefreshNow(); }

  // Synchronously executes one refresh cycle immediately (useful in deterministic tests
  // or apps that want to await post-login flag hydration before opening the main window).
  [[nodiscard]] ErrorCode RefreshSync();

  // Post-login / client-switch transition. Holds token strictly in RAM (SecureString),
  // increments identity generation to fence stale in-flight responses, clears ETag,
  // and immediately schedules an authenticated bulk OFREP fetch.
  void SetAuthenticatedIdentity(AuthIdentity identity);

  // Convenience helper that installs the verified identity and synchronously awaits
  // the first authenticated OFREP fetch.
  [[nodiscard]] ErrorCode SetAuthenticatedIdentityAndRefresh(AuthIdentity identity);

  // Updates non-identity device attributes (e.g. locale change) and triggers a refresh.
  void UpdateDeviceAttributes(std::map<std::string, std::string> device_attributes);

  // Logout transition: increments identity generation, optionally clears non-identity
  // device attributes atomically under the same lock, optionally fires best-effort
  // POST /ofrep/v1/desktop/revoke, immediately wipes token RAM (SecureZeroMemory /
  // explicit_bzero), atomically drops all client_authenticated flags back to the
  // pre-login client_global RAM snapshot, and dispatches diff callbacks.
  void ClearIdentity(bool revoke_remotely = true, bool clear_device_attributes = false);

  // Non-blocking logout transition suited for GUI threads (Qt Widgets / QML):
  // performs the identical synchronous RAM wipe, optional device-attribute clear,
  // and snapshot revert immediately, then dispatches best-effort remote revocation
  // on a tracked background thread joined by Stop().
  void ClearIdentityAsync(bool revoke_remotely = true, bool clear_device_attributes = false);

  // Flushes buffered Flag Query Watcher & OTel metric counters immediately.
  void FlushTelemetry();

  // Reactive RAII subscriptions (dispatched via callback_dispatcher if configured).
  [[nodiscard]] SubscriptionHandle SubscribeFlagChanged(std::string key, FlagChangedCallback cb);
  [[nodiscard]] SubscriptionHandle SubscribeAnyFlagChanged(FlagChangedCallback cb);
  [[nodiscard]] SubscriptionHandle SubscribeSnapshotUpdated(SnapshotUpdatedCallback cb);
  [[nodiscard]] SubscriptionHandle SubscribeStateChanged(StateChangedCallback cb);
  [[nodiscard]] SubscriptionHandle SubscribeError(ErrorCallback cb);

  // IToggleClient lock-free noexcept evaluation API (< 1 us read).
  [[nodiscard]] State GetState() const noexcept override;
  [[nodiscard]] bool IsAuthenticated() const noexcept override;
  [[nodiscard]] uint64_t IdentityGeneration() const noexcept;
  [[nodiscard]] std::map<std::string, EvaluatedFlagEntry> CurrentSnapshot() const;

  [[nodiscard]] bool GetBool(std::string_view key, bool fallback) const noexcept override;
  [[nodiscard]] std::string GetString(std::string_view key,
                                      std::string_view fallback) const noexcept override;
  [[nodiscard]] int64_t GetInt64(std::string_view key, int64_t fallback) const noexcept override;
  [[nodiscard]] double GetDouble(std::string_view key, double fallback) const noexcept override;
  [[nodiscard]] nlohmann::json GetJson(std::string_view key,
                                       const nlohmann::json& fallback) const noexcept override;

  [[nodiscard]] EvaluationDetails<bool> EvaluateBoolDetails(
      std::string_view key,
      bool fallback) const noexcept override;
  [[nodiscard]] EvaluationDetails<std::string> EvaluateStringDetails(
      std::string_view key,
      std::string_view fallback) const noexcept override;
  [[nodiscard]] EvaluationDetails<int64_t> EvaluateInt64Details(
      std::string_view key,
      int64_t fallback) const noexcept override;
  [[nodiscard]] EvaluationDetails<double> EvaluateDoubleDetails(
      std::string_view key,
      double fallback) const noexcept override;
  [[nodiscard]] EvaluationDetails<nlohmann::json> EvaluateJsonDetails(
      std::string_view key,
      const nlohmann::json& fallback) const noexcept override;

 private:
  struct Impl;
  explicit ToggleDesktopClient(std::unique_ptr<Impl> impl) noexcept;

  std::unique_ptr<Impl> impl_;
};

// Convenience aliases for idiomatic C++17 consumers.
using Client = ToggleDesktopClient;
using ClientOptions = ToggleDesktopConfig;

}  // namespace toggle
