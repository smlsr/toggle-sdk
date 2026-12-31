// SPDX-License-Identifier: MIT
#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

#include "toggle/client.hpp"
#include "toggle/types.hpp"

namespace toggle::testing {

// Deterministic 100% in-memory mock client for consumer C++ GoogleTest suites.
// Zero network sockets, zero background threads; supports simulating pre-login global flags,
// authenticated user/client flags, login/logout transitions, and state degradation.
class InMemoryMockClient final : public IToggleClient {
 public:
  InMemoryMockClient() = default;

  void SetState(State state) noexcept { state_.store(state, std::memory_order_release); }

  void SetGlobalBool(std::string key, bool val, std::string variant = "mock") {
    SetEntry(global_flags_, std::move(key), FlagValue(val), std::move(variant),
             FlagVisibility::ClientGlobal);
  }
  void SetGlobalString(std::string key, std::string val, std::string variant = "mock") {
    SetEntry(global_flags_, std::move(key), FlagValue(std::move(val)), std::move(variant),
             FlagVisibility::ClientGlobal);
  }
  void SetGlobalInt64(std::string key, int64_t val, std::string variant = "mock") {
    SetEntry(global_flags_, std::move(key), FlagValue(val), std::move(variant),
             FlagVisibility::ClientGlobal);
  }
  void SetGlobalDouble(std::string key, double val, std::string variant = "mock") {
    SetEntry(global_flags_, std::move(key), FlagValue(val), std::move(variant),
             FlagVisibility::ClientGlobal);
  }
  void SetGlobalJson(std::string key, nlohmann::json val, std::string variant = "mock") {
    SetEntry(global_flags_, std::move(key), FlagValue(std::move(val)), std::move(variant),
             FlagVisibility::ClientGlobal);
  }

  void SetAuthenticatedBool(std::string key, bool val, std::string variant = "mock") {
    SetEntry(auth_flags_, std::move(key), FlagValue(val), std::move(variant),
             FlagVisibility::ClientAuthenticated);
  }
  void SetAuthenticatedString(std::string key, std::string val, std::string variant = "mock") {
    SetEntry(auth_flags_, std::move(key), FlagValue(std::move(val)), std::move(variant),
             FlagVisibility::ClientAuthenticated);
  }
  void SetAuthenticatedInt64(std::string key, int64_t val, std::string variant = "mock") {
    SetEntry(auth_flags_, std::move(key), FlagValue(val), std::move(variant),
             FlagVisibility::ClientAuthenticated);
  }
  void SetAuthenticatedDouble(std::string key, double val, std::string variant = "mock") {
    SetEntry(auth_flags_, std::move(key), FlagValue(val), std::move(variant),
             FlagVisibility::ClientAuthenticated);
  }
  void SetAuthenticatedJson(std::string key, nlohmann::json val, std::string variant = "mock") {
    SetEntry(auth_flags_, std::move(key), FlagValue(std::move(val)), std::move(variant),
             FlagVisibility::ClientAuthenticated);
  }

  void SimulateLogin() noexcept { authenticated_.store(true, std::memory_order_release); }
  void SimulateLogout() {
    authenticated_.store(false, std::memory_order_release);
    std::lock_guard<std::mutex> lock(mu_);
    auth_flags_.clear();
  }

  [[nodiscard]] State GetState() const noexcept override {
    return state_.load(std::memory_order_acquire);
  }
  [[nodiscard]] bool IsAuthenticated() const noexcept override {
    return authenticated_.load(std::memory_order_acquire);
  }

  [[nodiscard]] bool GetBool(std::string_view key, bool fallback) const noexcept override {
    return EvaluateBoolDetails(key, fallback).value;
  }
  [[nodiscard]] std::string GetString(std::string_view key,
                                      std::string_view fallback) const noexcept override {
    return EvaluateStringDetails(key, fallback).value;
  }
  [[nodiscard]] int64_t GetInt64(std::string_view key, int64_t fallback) const noexcept override {
    return EvaluateInt64Details(key, fallback).value;
  }
  [[nodiscard]] double GetDouble(std::string_view key, double fallback) const noexcept override {
    return EvaluateDoubleDetails(key, fallback).value;
  }
  [[nodiscard]] nlohmann::json GetJson(std::string_view key,
                                       const nlohmann::json& fallback) const noexcept override {
    return EvaluateJsonDetails(key, fallback).value;
  }

  [[nodiscard]] EvaluationDetails<bool> EvaluateBoolDetails(std::string_view key,
                                                            bool fallback) const noexcept override {
    EvaluationDetails<bool> out;
    out.flag_key = std::string(key);
    out.value = fallback;
    auto entry = Lookup(key);
    if (!entry) {
      out.error_code = ErrorCode::FlagNotFound;
      return out;
    }
    if (!entry->value.IsBool()) {
      out.error_code = ErrorCode::TypeMismatch;
      out.reason = "ERROR";
      return out;
    }
    out.value = entry->value.AsBool(fallback);
    out.variant = entry->variant;
    out.reason = entry->reason;
    return out;
  }

  [[nodiscard]] EvaluationDetails<std::string> EvaluateStringDetails(
      std::string_view key,
      std::string_view fallback) const noexcept override {
    EvaluationDetails<std::string> out;
    out.flag_key = std::string(key);
    out.value = std::string(fallback);
    auto entry = Lookup(key);
    if (!entry) {
      out.error_code = ErrorCode::FlagNotFound;
      return out;
    }
    if (!entry->value.IsString()) {
      out.error_code = ErrorCode::TypeMismatch;
      out.reason = "ERROR";
      return out;
    }
    out.value = entry->value.AsString(fallback);
    out.variant = entry->variant;
    out.reason = entry->reason;
    return out;
  }

  [[nodiscard]] EvaluationDetails<int64_t> EvaluateInt64Details(
      std::string_view key,
      int64_t fallback) const noexcept override {
    EvaluationDetails<int64_t> out;
    out.flag_key = std::string(key);
    out.value = fallback;
    auto entry = Lookup(key);
    if (!entry) {
      out.error_code = ErrorCode::FlagNotFound;
      return out;
    }
    if (!entry->value.IsInt64() && !entry->value.IsDouble()) {
      out.error_code = ErrorCode::TypeMismatch;
      out.reason = "ERROR";
      return out;
    }
    out.value = entry->value.AsInt64(fallback);
    out.variant = entry->variant;
    out.reason = entry->reason;
    return out;
  }

  [[nodiscard]] EvaluationDetails<double> EvaluateDoubleDetails(
      std::string_view key,
      double fallback) const noexcept override {
    EvaluationDetails<double> out;
    out.flag_key = std::string(key);
    out.value = fallback;
    auto entry = Lookup(key);
    if (!entry) {
      out.error_code = ErrorCode::FlagNotFound;
      return out;
    }
    if (!entry->value.IsDouble() && !entry->value.IsInt64()) {
      out.error_code = ErrorCode::TypeMismatch;
      out.reason = "ERROR";
      return out;
    }
    out.value = entry->value.AsDouble(fallback);
    out.variant = entry->variant;
    out.reason = entry->reason;
    return out;
  }

  [[nodiscard]] EvaluationDetails<nlohmann::json> EvaluateJsonDetails(
      std::string_view key,
      const nlohmann::json& fallback) const noexcept override {
    EvaluationDetails<nlohmann::json> out;
    out.flag_key = std::string(key);
    out.value = fallback;
    auto entry = Lookup(key);
    if (!entry) {
      out.error_code = ErrorCode::FlagNotFound;
      return out;
    }
    out.value = entry->value.AsJson(fallback);
    out.variant = entry->variant;
    out.reason = entry->reason;
    return out;
  }

 private:
  void SetEntry(std::map<std::string, EvaluatedFlagEntry>& target, std::string key, FlagValue val,
                std::string variant, FlagVisibility vis) {
    std::lock_guard<std::mutex> lock(mu_);
    EvaluatedFlagEntry e;
    e.key = key;
    e.value = std::move(val);
    e.variant = std::move(variant);
    e.reason = "TARGETING_MATCH";
    e.visibility = vis;
    target[std::move(key)] = std::move(e);
  }

  std::optional<EvaluatedFlagEntry> Lookup(std::string_view key) const noexcept {
    try {
      std::lock_guard<std::mutex> lock(mu_);
      const std::string k(key);
      if (authenticated_.load(std::memory_order_acquire)) {
        auto it = auth_flags_.find(k);
        if (it != auth_flags_.end()) {
          return it->second;
        }
      }
      auto it = global_flags_.find(k);
      if (it != global_flags_.end()) {
        return it->second;
      }
    } catch (...) {
    }
    return std::nullopt;
  }

  std::atomic<State> state_{State::Ready};
  std::atomic<bool> authenticated_{false};
  mutable std::mutex mu_;
  std::map<std::string, EvaluatedFlagEntry> global_flags_;
  std::map<std::string, EvaluatedFlagEntry> auth_flags_;
};

}  // namespace toggle::testing
