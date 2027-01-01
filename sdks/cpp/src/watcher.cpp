// SPDX-License-Identifier: MIT
#include "internal.hpp"
#include "toggle/version.hpp"

namespace toggle::detail {

namespace {
constexpr std::string_view kOverflowFlagKey = "__cardinality_overflow__";
}  // namespace

WatcherCollector::WatcherCollector(bool enabled,
                                   std::string endpoint,
                                   std::string client_key,
                                   std::string service_name,
                                   size_t max_unknown_keys,
                                   std::chrono::milliseconds request_timeout,
                                   std::vector<std::string> spki_pins,
                                   MtlsConfig mtls,
                                   std::shared_ptr<IHttpTransport> transport)
    : enabled_(enabled),
      endpoint_(std::move(endpoint)),
      client_key_(std::move(client_key)),
      service_name_(std::move(service_name)),
      max_unknown_keys_(max_unknown_keys == 0 ? 1000 : max_unknown_keys),
      request_timeout_(request_timeout),
      spki_pins_(std::move(spki_pins)),
      mtls_(std::move(mtls)),
      transport_(std::move(transport)) {}

void WatcherCollector::Record(std::string_view flag_key,
                              std::string_view value_kind,
                              std::string_view outcome,
                              std::string_view error_code) noexcept {
  if (!enabled_ || endpoint_.empty()) {
    return;
  }
  try {
    std::lock_guard<std::mutex> lock(mu_);
    std::string effective_key(flag_key);
    const std::string kind_str(value_kind);
    const std::string outcome_str(outcome);
    const std::string err_str(error_code);

    const bool is_unknown = (outcome_str == "miss");
    std::string bucket_id = effective_key + "|" + kind_str + "|" + outcome_str + "|" + err_str;

    auto it = buckets_.find(bucket_id);
    if (it == buckets_.end()) {
      if (is_unknown) {
        if (unknown_key_count_ >= max_unknown_keys_) {
          effective_key = std::string(kOverflowFlagKey);
          bucket_id = effective_key + "|" + kind_str + "|" + outcome_str + "|" + err_str;
          it = buckets_.find(bucket_id);
        } else {
          ++unknown_key_count_;
        }
      }
    }

    const std::string now_iso = FormatIso8601UtcNow();
    if (it == buckets_.end()) {
      Bucket b;
      b.flag_key = std::move(effective_key);
      b.value_kind = kind_str;
      b.outcome = outcome_str;
      b.error_code = err_str;
      b.count = 1;
      b.first_seen_at = now_iso;
      b.last_seen_at = now_iso;
      buckets_.emplace(std::move(bucket_id), std::move(b));
    } else {
      ++it->second.count;
      it->second.last_seen_at = now_iso;
    }
  } catch (...) {
  }
}

std::string WatcherCollector::DrainPayloadJson() {
  std::map<std::string, Bucket> drained;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (buckets_.empty()) {
      return {};
    }
    drained.swap(buckets_);
    unknown_key_count_ = 0;
  }

  nlohmann::json events = nlohmann::json::array();
  for (const auto& [id, b] : drained) {
    (void)id;
    nlohmann::json ev = {
        {"flag_key", b.flag_key},
        {"value_kind", b.value_kind},
        {"outcome", b.outcome},
        {"count", b.count},
        {"first_seen_at", b.first_seen_at},
        {"last_seen_at", b.last_seen_at},
    };
    if (!b.error_code.empty()) {
      ev["error_code"] = b.error_code;
    }
    events.push_back(std::move(ev));
  }

  nlohmann::json payload = {
      {"sdk_name", std::string(kSdkName)},
      {"sdk_version", std::string(Version())},
      {"source_name", service_name_},
      {"service_name", service_name_},
      {"source", "sdk_ingest"},
      {"events", std::move(events)},
  };
  return payload.dump();
}

void WatcherCollector::Flush() {
  if (!enabled_ || !transport_ || endpoint_.empty()) {
    return;
  }
  const std::string body = DrainPayloadJson();
  if (body.empty()) {
    return;
  }

  HttpRequest req;
  req.method = "POST";
  req.url = endpoint_;
  req.body = body;
  req.timeout = request_timeout_;
  req.spki_pins = spki_pins_;
  req.mtls = mtls_;
  req.headers["Content-Type"] = "application/json";
  req.headers["Accept"] = "application/json";
  req.headers["X-Toggle-Client-Key"] = client_key_;
  req.headers["X-Toggle-SDK"] = std::string(kSdkName) + "/" + std::string(Version());
  req.headers["X-Toggle-SDK-Version"] = std::string(Version());
  req.headers["User-Agent"] = std::string(kSdkName) + "/" + std::string(Version());
  ApplyOfrepSourceHeaders(req.headers, service_name_);
  (void)transport_->Send(req);
}

}  // namespace toggle::detail
