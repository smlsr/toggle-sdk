// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

#include "toggle/client.hpp"
#include "toggle/types.hpp"
#include "toggle/version.hpp"

namespace toggle {

// OpenFeature C++ Provider adapter wrapping any IToggleClient (ToggleDesktopClient
// or InMemoryMockClient) so desktop apps using OpenFeature semantics can evaluate
// flags consistently with standard ResolutionDetails<T>.
class OpenFeatureProvider {
 public:
  struct Metadata {
    std::string name = "toggle-cpp-desktop-provider";
    std::string version = std::string(Version());
  };

  template <typename T>
  struct ResolutionDetails {
    T value{};
    std::string variant;
    std::string reason = "DEFAULT";
    std::string error_code;
    std::string error_message;
    std::map<std::string, std::string> flag_metadata;
  };

  explicit OpenFeatureProvider(const IToggleClient* client) noexcept : client_(client) {}
  explicit OpenFeatureProvider(std::shared_ptr<IToggleClient> owned_client) noexcept
      : owned_client_(std::move(owned_client)), client_(owned_client_.get()) {}

  [[nodiscard]] Metadata GetMetadata() const { return Metadata{}; }

  [[nodiscard]] ResolutionDetails<bool> ResolveBoolean(std::string_view flag_key,
                                                       bool default_value) const noexcept {
    if (!client_) {
      return ProviderNotReady(default_value);
    }
    return ToResolution(client_->EvaluateBoolDetails(flag_key, default_value));
  }

  [[nodiscard]] ResolutionDetails<std::string> ResolveString(
      std::string_view flag_key,
      std::string_view default_value) const noexcept {
    if (!client_) {
      return ProviderNotReady(std::string(default_value));
    }
    return ToResolution(client_->EvaluateStringDetails(flag_key, default_value));
  }

  [[nodiscard]] ResolutionDetails<int64_t> ResolveInteger(std::string_view flag_key,
                                                          int64_t default_value) const noexcept {
    if (!client_) {
      return ProviderNotReady(default_value);
    }
    return ToResolution(client_->EvaluateInt64Details(flag_key, default_value));
  }

  [[nodiscard]] ResolutionDetails<double> ResolveDouble(std::string_view flag_key,
                                                        double default_value) const noexcept {
    if (!client_) {
      return ProviderNotReady(default_value);
    }
    return ToResolution(client_->EvaluateDoubleDetails(flag_key, default_value));
  }

  [[nodiscard]] ResolutionDetails<nlohmann::json> ResolveObject(
      std::string_view flag_key,
      const nlohmann::json& default_value) const noexcept {
    if (!client_) {
      return ProviderNotReady(default_value);
    }
    return ToResolution(client_->EvaluateJsonDetails(flag_key, default_value));
  }

 private:
  template <typename T>
  static ResolutionDetails<T> ProviderNotReady(T fallback) noexcept {
    ResolutionDetails<T> res;
    res.value = std::move(fallback);
    res.reason = "ERROR";
    res.error_code = "PROVIDER_NOT_READY";
    res.error_message = "Toggle desktop client is null";
    return res;
  }

  template <typename T>
  static ResolutionDetails<T> ToResolution(const EvaluationDetails<T>& details) noexcept {
    ResolutionDetails<T> res;
    res.value = details.value;
    res.variant = details.variant;
    res.reason = details.reason;
    if (details.error_code != ErrorCode::Ok) {
      res.error_code = std::string(ErrorCodeToString(details.error_code));
      res.error_message = details.error_message;
    }
    res.flag_metadata = details.metadata;
    if (details.big_segments_status == BigSegmentsStatus::Healthy) {
      res.flag_metadata["toggle.bigSegmentsStatus"] = "HEALTHY";
    } else if (details.big_segments_status == BigSegmentsStatus::Stale ||
               details.big_segments_status == BigSegmentsStatus::Unavailable) {
      res.flag_metadata["toggle.bigSegmentsStatus"] = "BIG_SEGMENT_STALE";
    }
    return res;
  }

  std::shared_ptr<IToggleClient> owned_client_;
  const IToggleClient* client_ = nullptr;
};

}  // namespace toggle
