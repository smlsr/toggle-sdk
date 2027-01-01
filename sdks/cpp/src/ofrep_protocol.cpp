// SPDX-License-Identifier: MIT
#include "internal.hpp"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace toggle::detail {

std::string JoinUrl(std::string_view base, std::string_view path) {
  std::string out(base);
  while (!out.empty() && out.back() == '/') {
    out.pop_back();
  }
  if (!path.empty() && path.front() != '/') {
    out.push_back('/');
  }
  out.append(path.data(), path.size());
  return out;
}

std::string FormatIso8601UtcNow() {
  const auto now = std::chrono::system_clock::now();
  const std::time_t tt = std::chrono::system_clock::to_time_t(now);
  std::tm utc_tm{};
#if defined(_WIN32)
  gmtime_s(&utc_tm, &tt);
#else
  gmtime_r(&tt, &utc_tm);
#endif
  std::ostringstream oss;
  oss << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");
  return oss.str();
}

std::string BuildOfrepRequestBody(const std::map<std::string, std::string>& device_attributes) {
  const auto clean = SanitizeDeviceAttributes(device_attributes);
  nlohmann::json ctx = nlohmann::json::object();
  for (const auto& [k, v] : clean) {
    ctx[k] = v;
  }
  if (!ctx.contains("targetingKey")) {
    auto it = clean.find("machineCohort");
    ctx["targetingKey"] = (it != clean.end() && !it->second.empty()) ? it->second : "anonymous";
  }
  nlohmann::json payload = {{"context", std::move(ctx)}};
  return payload.dump();
}

void ApplyOfrepSourceHeaders(std::map<std::string, std::string>& headers,
                             std::string_view source_name) {
  if (source_name.empty()) {
    return;
  }
  const std::string value(source_name);
  headers["X-Toggle-Source-Name"] = value;
  headers["X-Toggle-Service"] = value;
}

namespace {

FlagValue ParseJsonFlagValue(const nlohmann::json& j) {
  if (j.is_boolean()) {
    return FlagValue(j.get<bool>());
  }
  if (j.is_number_integer()) {
    return FlagValue(j.get<int64_t>());
  }
  if (j.is_number_unsigned()) {
    return FlagValue(static_cast<int64_t>(j.get<uint64_t>()));
  }
  if (j.is_number_float()) {
    return FlagValue(j.get<double>());
  }
  if (j.is_string()) {
    return FlagValue(j.get<std::string>());
  }
  if (j.is_object() || j.is_array()) {
    return FlagValue(j);
  }
  return FlagValue{};
}

BigSegmentsStatus ParseBigSegmentsStatus(const std::string& status) {
  if (status == "HEALTHY" || status == "ok") {
    return BigSegmentsStatus::Healthy;
  }
  if (status == "BIG_SEGMENT_STALE" || status == "stale") {
    return BigSegmentsStatus::Stale;
  }
  if (status == "UNAVAILABLE" || status == "unavailable") {
    return BigSegmentsStatus::Unavailable;
  }
  return BigSegmentsStatus::NotApplicable;
}

FlagVisibility ParseVisibility(const std::string& vis) {
  if (vis == "client_global") {
    return FlagVisibility::ClientGlobal;
  }
  if (vis == "client_authenticated") {
    return FlagVisibility::ClientAuthenticated;
  }
  return FlagVisibility::Unknown;
}

}  // namespace

OfrepBulkParseResult ParseOfrepBulkResponse(std::string_view json_body) {
  OfrepBulkParseResult res;
  try {
    const auto parsed = nlohmann::json::parse(json_body.begin(), json_body.end());
    if (!parsed.is_object() || !parsed.contains("flags") || !parsed["flags"].is_array()) {
      res.error = ErrorCode::ParseError;
      res.error_message = "OFREP bulk response missing 'flags' array";
      return res;
    }

    for (const auto& item : parsed["flags"]) {
      if (!item.is_object() || !item.contains("key") || !item["key"].is_string()) {
        continue;
      }
      EvaluatedFlagEntry entry;
      entry.key = item["key"].get<std::string>();
      if (item.contains("value") && !item["value"].is_null()) {
        entry.value = ParseJsonFlagValue(item["value"]);
      }
      if (item.contains("variant") && item["variant"].is_string()) {
        entry.variant = item["variant"].get<std::string>();
      }
      if (item.contains("reason") && item["reason"].is_string()) {
        entry.reason = item["reason"].get<std::string>();
      }
      if (item.contains("errorCode") && item["errorCode"].is_string()) {
        entry.error_code = item["errorCode"].get<std::string>();
      }
      if (item.contains("metadata") && item["metadata"].is_object()) {
        for (const auto& [mk, mv] : item["metadata"].items()) {
          if (mv.is_string()) {
            entry.metadata[mk] = mv.get<std::string>();
          } else if (mv.is_boolean()) {
            entry.metadata[mk] = mv.get<bool>() ? "true" : "false";
          } else if (mv.is_number()) {
            entry.metadata[mk] = mv.dump();
          }
        }
        auto bs_it = entry.metadata.find("toggle.bigSegmentsStatus");
        if (bs_it != entry.metadata.end()) {
          entry.big_segments_status = ParseBigSegmentsStatus(bs_it->second);
        }
        auto vis_it = entry.metadata.find("toggle.clientVisibility");
        if (vis_it != entry.metadata.end()) {
          entry.visibility = ParseVisibility(vis_it->second);
        }
        auto ver_it = entry.metadata.find("version");
        if (ver_it != entry.metadata.end()) {
          entry.version = ver_it->second;
        }
      }
      res.flags[entry.key] = std::move(entry);
    }
  } catch (const std::exception& ex) {
    res.error = ErrorCode::ParseError;
    res.error_message = ex.what();
  }
  return res;
}

}  // namespace toggle::detail
