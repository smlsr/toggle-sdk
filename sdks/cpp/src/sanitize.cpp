// SPDX-License-Identifier: MIT
#include "toggle/config.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <string>

namespace toggle {

namespace {

std::string TrimAscii(std::string_view input) {
  size_t start = 0;
  while (start < input.size() &&
         std::isspace(static_cast<unsigned char>(input[start])) != 0) {
    ++start;
  }
  size_t end = input.size();
  while (end > start && std::isspace(static_cast<unsigned char>(input[end - 1])) != 0) {
    --end;
  }
  return std::string(input.substr(start, end - start));
}

std::string ReadTrimmedEnv(const char* name) {
  if (name == nullptr) {
    return {};
  }
#if defined(_MSC_VER)
  char* buf = nullptr;
  size_t len = 0;
  if (_dupenv_s(&buf, &len, name) != 0 || buf == nullptr) {
    return {};
  }
  std::string out = TrimAscii(buf);
  std::free(buf);
  return out;
#else
  const char* raw = std::getenv(name);
  if (raw == nullptr) {
    return {};
  }
  return TrimAscii(raw);
#endif
}

std::string ToLowerAscii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (unsigned char c : input) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

bool StartsWith(std::string_view haystack, std::string_view prefix) noexcept {
  return haystack.size() >= prefix.size() && haystack.substr(0, prefix.size()) == prefix;
}

}  // namespace

bool IsForbiddenServerKeyPrefix(std::string_view key) noexcept {
  static constexpr std::array<std::string_view, 6> kForbiddenPrefixes = {
      "tgl_sdk_",
      "tgl_srv_",
      "tgl_rly_",
      "tgl_svc_",
      "tgl_ing_",
      "tgl_scim_",
  };
  for (const auto prefix : kForbiddenPrefixes) {
    if (StartsWith(key, prefix)) {
      return true;
    }
  }
  return false;
}

bool IsDisabledEndpoint(std::string_view endpoint) noexcept {
  // Trim ASCII whitespace.
  size_t start = 0;
  while (start < endpoint.size() &&
         std::isspace(static_cast<unsigned char>(endpoint[start])) != 0) {
    ++start;
  }
  size_t end = endpoint.size();
  while (end > start && std::isspace(static_cast<unsigned char>(endpoint[end - 1])) != 0) {
    --end;
  }
  const std::string trimmed = ToLowerAscii(endpoint.substr(start, end - start));
  return trimmed.empty() || trimmed == "disabled" || trimmed == "off" || trimmed == "none";
}

std::string ResolveSourceName(const ToggleDesktopConfig& config) {
  if (auto explicit_src = TrimAscii(config.source_name); !explicit_src.empty()) {
    return explicit_src;
  }
  if (auto env_src = ReadTrimmedEnv("TOGGLE_SOURCE_NAME"); !env_src.empty()) {
    return env_src;
  }
  const std::string svc = TrimAscii(config.service_name);
  if (!svc.empty() && svc != "cpp-desktop-app") {
    return svc;
  }
  if (auto env_svc = ReadTrimmedEnv("TOGGLE_SERVICE_NAME"); !env_svc.empty()) {
    return env_svc;
  }
  if (auto otel_svc = ReadTrimmedEnv("OTEL_SERVICE_NAME"); !otel_svc.empty()) {
    return otel_svc;
  }
  return svc.empty() ? std::string("cpp-desktop-app") : svc;
}

std::map<std::string, std::string> SanitizeDeviceAttributes(
    const std::map<std::string, std::string>& attrs) {
  std::map<std::string, std::string> clean;
  for (const auto& [k, v] : attrs) {
    const std::string lower = ToLowerAscii(k);
    // Strip ADR-0030 reserved namespaces and gofeatureflag evaluation overrides.
    if (lower == "toggle" || StartsWith(lower, "toggle.") || lower == "gofeatureflag" ||
        StartsWith(lower, "gofeatureflag.")) {
      continue;
    }
    clean[k] = v;
  }
  return clean;
}

}  // namespace toggle
