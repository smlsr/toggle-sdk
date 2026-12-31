// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <map>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

namespace toggle {

enum class State {
  Off,          // Unprovisioned or disabled endpoint (zero network traffic)
  Starting,     // Initial async fetch in progress (serving compiled-in defaults)
  Ready,        // Live snapshot loaded in RAM
  Degraded,     // Poll/auth failure; serving last valid RAM snapshot or defaults
  Stopped,      // Cleanly shut down; sensitive RAM scrubbed
};

enum class ErrorCode {
  Ok,
  InvalidConfig,
  ForbiddenServerKey,
  TransportError,
  Unauthorized,
  Forbidden,
  RateLimited,
  FlagNotFound,
  TypeMismatch,
  ParseError,
};

enum class BigSegmentsStatus {
  NotApplicable,
  Healthy,
  Stale,
  Unavailable,
};

enum class FlagVisibility {
  Unknown,
  ClientGlobal,
  ClientAuthenticated,
};

enum class LogLevel {
  Debug,
  Info,
  Warn,
  Error,
};

struct FlagValue {
  using Storage = std::variant<std::monostate, bool, int64_t, double, std::string, nlohmann::json>;

  Storage data;

  FlagValue() noexcept = default;
  explicit FlagValue(bool v) noexcept : data(v) {}
  explicit FlagValue(int64_t v) noexcept : data(v) {}
  explicit FlagValue(double v) noexcept : data(v) {}
  explicit FlagValue(std::string v) noexcept : data(std::move(v)) {}
  explicit FlagValue(nlohmann::json v) noexcept : data(std::move(v)) {}

  [[nodiscard]] bool IsEmpty() const noexcept {
    return std::holds_alternative<std::monostate>(data);
  }
  [[nodiscard]] bool IsBool() const noexcept { return std::holds_alternative<bool>(data); }
  [[nodiscard]] bool IsInt64() const noexcept { return std::holds_alternative<int64_t>(data); }
  [[nodiscard]] bool IsDouble() const noexcept { return std::holds_alternative<double>(data); }
  [[nodiscard]] bool IsString() const noexcept { return std::holds_alternative<std::string>(data); }
  [[nodiscard]] bool IsJson() const noexcept { return std::holds_alternative<nlohmann::json>(data); }

  [[nodiscard]] bool AsBool(bool fallback = false) const noexcept {
    if (const auto* v = std::get_if<bool>(&data)) {
      return *v;
    }
    return fallback;
  }

  [[nodiscard]] int64_t AsInt64(int64_t fallback = 0) const noexcept {
    if (const auto* v = std::get_if<int64_t>(&data)) {
      return *v;
    }
    if (const auto* d = std::get_if<double>(&data)) {
      return static_cast<int64_t>(*d);
    }
    return fallback;
  }

  [[nodiscard]] double AsDouble(double fallback = 0.0) const noexcept {
    if (const auto* d = std::get_if<double>(&data)) {
      return *d;
    }
    if (const auto* i = std::get_if<int64_t>(&data)) {
      return static_cast<double>(*i);
    }
    return fallback;
  }

  [[nodiscard]] std::string AsString(std::string_view fallback = "") const {
    if (const auto* s = std::get_if<std::string>(&data)) {
      return *s;
    }
    return std::string(fallback);
  }

  [[nodiscard]] nlohmann::json AsJson(const nlohmann::json& fallback = nlohmann::json::object()) const {
    if (const auto* j = std::get_if<nlohmann::json>(&data)) {
      return *j;
    }
    if (const auto* b = std::get_if<bool>(&data)) {
      return nlohmann::json(*b);
    }
    if (const auto* i = std::get_if<int64_t>(&data)) {
      return nlohmann::json(*i);
    }
    if (const auto* d = std::get_if<double>(&data)) {
      return nlohmann::json(*d);
    }
    if (const auto* s = std::get_if<std::string>(&data)) {
      return nlohmann::json(*s);
    }
    return fallback;
  }

  [[nodiscard]] std::string ValueKind() const {
    if (IsBool()) return "boolean";
    if (IsString()) return "string";
    if (IsInt64() || IsDouble()) return "number";
    if (IsJson()) return "object";
    return "unknown";
  }

  [[nodiscard]] bool operator==(const FlagValue& other) const noexcept {
    return data == other.data;
  }
  [[nodiscard]] bool operator!=(const FlagValue& other) const noexcept {
    return data != other.data;
  }
};

struct EvaluatedFlagEntry {
  std::string key;
  FlagValue value;
  std::string variant;
  std::string reason;
  std::string error_code;
  std::string version;
  FlagVisibility visibility = FlagVisibility::Unknown;
  BigSegmentsStatus big_segments_status = BigSegmentsStatus::NotApplicable;
  std::map<std::string, std::string> metadata;

  [[nodiscard]] bool operator==(const EvaluatedFlagEntry& other) const noexcept {
    return key == other.key && value == other.value && variant == other.variant &&
           reason == other.reason && error_code == other.error_code &&
           version == other.version && visibility == other.visibility &&
           big_segments_status == other.big_segments_status;
  }
  [[nodiscard]] bool operator!=(const EvaluatedFlagEntry& other) const noexcept {
    return !(*this == other);
  }
};

template <typename T>
struct EvaluationDetails {
  std::string flag_key;
  T value{};
  std::string variant;
  std::string reason = "DEFAULT";
  ErrorCode error_code = ErrorCode::Ok;
  std::string error_message;
  std::string version;
  BigSegmentsStatus big_segments_status = BigSegmentsStatus::NotApplicable;
  std::map<std::string, std::string> metadata;
};

struct FlagChangeEvent {
  std::string key;
  bool existed_before = false;
  bool exists_now = false;
  FlagValue old_value;
  FlagValue new_value;
  std::string old_variant;
  std::string new_variant;
  std::string reason;
  uint64_t identity_generation = 0;
};

struct SnapshotUpdatedEvent {
  uint64_t identity_generation = 0;
  bool authenticated = false;
  size_t flag_count = 0;
  std::string etag;
};

template <typename T>
struct Result {
  ErrorCode code = ErrorCode::Ok;
  std::string error_message;
  T value{};

  [[nodiscard]] bool Ok() const noexcept { return code == ErrorCode::Ok; }
  explicit operator bool() const noexcept { return Ok(); }
};

[[nodiscard]] inline std::string_view StateToString(State state) noexcept {
  switch (state) {
    case State::Off:
      return "off";
    case State::Starting:
      return "starting";
    case State::Ready:
      return "ready";
    case State::Degraded:
      return "degraded";
    case State::Stopped:
      return "stopped";
  }
  return "unknown";
}

[[nodiscard]] inline std::string_view ErrorCodeToString(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::Ok:
      return "OK";
    case ErrorCode::InvalidConfig:
      return "INVALID_CONFIG";
    case ErrorCode::ForbiddenServerKey:
      return "FORBIDDEN_SERVER_KEY";
    case ErrorCode::TransportError:
      return "TRANSPORT_ERROR";
    case ErrorCode::Unauthorized:
      return "UNAUTHORIZED";
    case ErrorCode::Forbidden:
      return "FORBIDDEN";
    case ErrorCode::RateLimited:
      return "RATE_LIMITED";
    case ErrorCode::FlagNotFound:
      return "FLAG_NOT_FOUND";
    case ErrorCode::TypeMismatch:
      return "TYPE_MISMATCH";
    case ErrorCode::ParseError:
      return "PARSE_ERROR";
  }
  return "UNKNOWN";
}

[[nodiscard]] inline std::string_view BigSegmentsStatusToString(BigSegmentsStatus status) noexcept {
  switch (status) {
    case BigSegmentsStatus::NotApplicable:
      return "NOT_APPLICABLE";
    case BigSegmentsStatus::Healthy:
      return "HEALTHY";
    case BigSegmentsStatus::Stale:
      return "STALE";
    case BigSegmentsStatus::Unavailable:
      return "UNAVAILABLE";
  }
  return "NOT_APPLICABLE";
}

}  // namespace toggle
