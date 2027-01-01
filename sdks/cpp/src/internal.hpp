// SPDX-License-Identifier: MIT
#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <vector>

#include "toggle/config.hpp"
#include "toggle/transport.hpp"
#include "toggle/types.hpp"

namespace toggle::detail {

struct FlagSnapshot {
  std::map<std::string, EvaluatedFlagEntry> flags;
  std::string etag;
  uint64_t identity_generation = 0;
  bool authenticated = false;

  FlagSnapshot() = default;
  FlagSnapshot(const FlagSnapshot&) = default;
  FlagSnapshot& operator=(const FlagSnapshot&) = default;
  FlagSnapshot(FlagSnapshot&&) noexcept = default;
  FlagSnapshot& operator=(FlagSnapshot&&) noexcept = default;
  ~FlagSnapshot();
};

[[nodiscard]] std::vector<FlagChangeEvent> DiffSnapshots(
    const FlagSnapshot& previous,
    const FlagSnapshot& current,
    uint64_t identity_generation);

void ScrubSnapshot(FlagSnapshot& snapshot) noexcept;

struct OfrepBulkParseResult {
  ErrorCode error = ErrorCode::Ok;
  std::string error_message;
  std::map<std::string, EvaluatedFlagEntry> flags;
};

[[nodiscard]] std::string BuildOfrepRequestBody(
    const std::map<std::string, std::string>& device_attributes);

void ApplyOfrepSourceHeaders(std::map<std::string, std::string>& headers,
                             std::string_view source_name);

[[nodiscard]] OfrepBulkParseResult ParseOfrepBulkResponse(std::string_view json_body);

[[nodiscard]] std::string JoinUrl(std::string_view base, std::string_view path);

[[nodiscard]] std::string FormatIso8601UtcNow();

// Returns true iff both compact JWTs parse as objects with identical non-empty "sub" and
// identical identity/targeting claims (ignoring only ephemeral token-rotation fields such as
// exp, iat, nbf, jti, auth_time, nonce, sid). Used to preserve live snapshots across routine
// same-user proactive token renewals while immediately dropping flags on user/role/tenant switches.
[[nodiscard]] bool IsSameJwtPrincipal(std::string_view prev_jwt, std::string_view next_jwt) noexcept;

class WatcherCollector {
 public:
  WatcherCollector(bool enabled,
                   std::string endpoint,
                   std::string client_key,
                   std::string service_name,
                   size_t max_unknown_keys,
                   std::chrono::milliseconds request_timeout,
                   std::vector<std::string> spki_pins,
                   MtlsConfig mtls,
                   std::shared_ptr<IHttpTransport> transport);

  void Record(std::string_view flag_key,
              std::string_view value_kind,
              std::string_view outcome,
              std::string_view error_code = "") noexcept;

  // Builds a JSON payload and clears accumulated buckets. Returns empty string if no events.
  [[nodiscard]] std::string DrainPayloadJson();

  void Flush();

 private:
  struct Bucket {
    std::string flag_key;
    std::string value_kind;
    std::string outcome;
    std::string error_code;
    uint64_t count = 0;
    std::string first_seen_at;
    std::string last_seen_at;
  };

  bool enabled_ = false;
  std::string endpoint_;
  std::string client_key_;
  std::string service_name_;
  size_t max_unknown_keys_ = 1000;
  std::chrono::milliseconds request_timeout_{3000};
  std::vector<std::string> spki_pins_;
  MtlsConfig mtls_;
  std::shared_ptr<IHttpTransport> transport_;

  mutable std::mutex mu_;
  std::map<std::string, Bucket> buckets_;
  size_t unknown_key_count_ = 0;
};

class OtelMetricsExporter {
 public:
  OtelMetricsExporter(std::string endpoint,
                      std::string client_key,
                      std::string service_name,
                      std::chrono::milliseconds request_timeout,
                      std::vector<std::string> spki_pins,
                      MtlsConfig mtls,
                      std::shared_ptr<IHttpTransport> transport);

  void IncrementEvaluation(std::string_view outcome) noexcept;
  void IncrementPoll(std::string_view status_bucket) noexcept;
  void IncrementAuthTransition(std::string_view transition) noexcept;
  void Flush();

 private:
  std::string endpoint_;
  std::string client_key_;
  std::string service_name_;
  std::chrono::milliseconds request_timeout_{3000};
  std::vector<std::string> spki_pins_;
  MtlsConfig mtls_;
  std::shared_ptr<IHttpTransport> transport_;

  mutable std::mutex mu_;
  std::map<std::string, uint64_t> eval_counts_;
  std::map<std::string, uint64_t> poll_counts_;
  std::map<std::string, uint64_t> auth_counts_;
};

}  // namespace toggle::detail
