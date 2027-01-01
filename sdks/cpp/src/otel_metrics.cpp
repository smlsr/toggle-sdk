// SPDX-License-Identifier: MIT
#include "internal.hpp"
#include "toggle/version.hpp"

#include <chrono>

namespace toggle::detail {

OtelMetricsExporter::OtelMetricsExporter(std::string endpoint,
                                         std::string client_key,
                                         std::string service_name,
                                         std::chrono::milliseconds request_timeout,
                                         std::vector<std::string> spki_pins,
                                         MtlsConfig mtls,
                                         std::shared_ptr<IHttpTransport> transport)
    : endpoint_(std::move(endpoint)),
      client_key_(std::move(client_key)),
      service_name_(std::move(service_name)),
      request_timeout_(request_timeout),
      spki_pins_(std::move(spki_pins)),
      mtls_(std::move(mtls)),
      transport_(std::move(transport)) {}

void OtelMetricsExporter::IncrementEvaluation(std::string_view outcome) noexcept {
  if (endpoint_.empty()) return;
  try {
    std::lock_guard<std::mutex> lock(mu_);
    ++eval_counts_[std::string(outcome)];
  } catch (...) {
  }
}

void OtelMetricsExporter::IncrementPoll(std::string_view status_bucket) noexcept {
  if (endpoint_.empty()) return;
  try {
    std::lock_guard<std::mutex> lock(mu_);
    ++poll_counts_[std::string(status_bucket)];
  } catch (...) {
  }
}

void OtelMetricsExporter::IncrementAuthTransition(std::string_view transition) noexcept {
  if (endpoint_.empty()) return;
  try {
    std::lock_guard<std::mutex> lock(mu_);
    ++auth_counts_[std::string(transition)];
  } catch (...) {
  }
}

void OtelMetricsExporter::Flush() {
  if (endpoint_.empty() || !transport_) {
    return;
  }

  std::map<std::string, uint64_t> evals;
  std::map<std::string, uint64_t> polls;
  std::map<std::string, uint64_t> auths;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (eval_counts_.empty() && poll_counts_.empty() && auth_counts_.empty()) {
      return;
    }
    evals.swap(eval_counts_);
    polls.swap(poll_counts_);
    auths.swap(auth_counts_);
  }

  const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();

  auto make_metric = [&](const std::string& name, const std::string& attr_key,
                         const std::map<std::string, uint64_t>& counts) -> nlohmann::json {
    nlohmann::json dps = nlohmann::json::array();
    for (const auto& [label, val] : counts) {
      dps.push_back({
          {"asInt", std::to_string(val)},
          {"timeUnixNano", std::to_string(now_ns)},
          {"attributes",
           nlohmann::json::array({{{"key", attr_key}, {"value", {{"stringValue", label}}}}})},
      });
    }
    return {
        {"name", name},
        {"sum",
         {{"aggregationTemporality", 1}, {"isMonotonic", true}, {"dataPoints", std::move(dps)}}},
    };
  };

  nlohmann::json metrics = nlohmann::json::array();
  if (!evals.empty()) {
    metrics.push_back(make_metric("toggle.sdk.evaluations.total", "outcome", evals));
  }
  if (!polls.empty()) {
    metrics.push_back(make_metric("toggle.sdk.polls.total", "status_bucket", polls));
  }
  if (!auths.empty()) {
    metrics.push_back(make_metric("toggle.sdk.auth_transitions.total", "transition", auths));
  }

  nlohmann::json otlp = {
      {"resourceMetrics",
       nlohmann::json::array(
           {{{"resource",
              {{"attributes",
                nlohmann::json::array({
                    {{"key", "service.name"}, {"value", {{"stringValue", service_name_}}}},
                    {{"key", "toggle.source_name"}, {"value", {{"stringValue", service_name_}}}},
                    {{"key", "service.version"}, {"value", {{"stringValue", std::string(Version())}}}},
                    {{"key", "telemetry.sdk.name"}, {"value", {{"stringValue", std::string(kSdkName)}}}},
                })}}},
             {"scopeMetrics",
              nlohmann::json::array(
                  {{{"scope", {{"name", std::string(kSdkName)}, {"version", std::string(Version())}}},
                    {"metrics", std::move(metrics)}}})}}})},
  };

  HttpRequest req;
  req.method = "POST";
  req.url = endpoint_;
  req.body = otlp.dump();
  req.timeout = request_timeout_;
  req.spki_pins = spki_pins_;
  req.mtls = mtls_;
  req.headers["Content-Type"] = "application/json";
  req.headers["X-Toggle-Client-Key"] = client_key_;
  req.headers["X-Toggle-SDK"] = std::string(kSdkName) + "/" + std::string(Version());
  req.headers["User-Agent"] = std::string(kSdkName) + "/" + std::string(Version());
  ApplyOfrepSourceHeaders(req.headers, service_name_);
  (void)transport_->Send(req);
}

}  // namespace toggle::detail
