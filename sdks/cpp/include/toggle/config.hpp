// SPDX-License-Identifier: MIT
#pragma once

#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "toggle/transport.hpp"
#include "toggle/types.hpp"

namespace toggle {

// Optional UI-thread dispatcher interface (e.g., toggle::qt::QtCallbackDispatcher,
// Win32 PostMessage, macOS dispatch_async(dispatch_get_main_queue())).
class ICallbackDispatcher {
 public:
  virtual ~ICallbackDispatcher() = default;
  virtual void Post(std::function<void()> task) = 0;
};

using LogSink = std::function<void(LogLevel level, std::string_view message)>;

struct ToggleDesktopConfig {
  // Base HTTPS URL of Toggle reachable over corporate VPN (e.g. "https://toggle.corp.internal").
  // Empty string or "disabled"/"off" puts the SDK in State::Off with zero network calls.
  std::string endpoint;

  // Publishable Toggle Desktop Client Key ("tgl_client_<env>_...").
  // Server/relay/service keys (tgl_sdk_*, tgl_rly_*, tgl_svc_*, tgl_ing_*, tgl_scim_*) are
  // strictly rejected at ToggleDesktopClient::Create() time.
  std::string client_key;

  // Preferred canonical Caller Source Name transmitted via X-Toggle-Source-Name,
  // X-Toggle-Service, Flag Query Watcher JSON, and OTel toggle.source_name.
  // When empty, resolves TOGGLE_SOURCE_NAME -> service_name -> TOGGLE_SERVICE_NAME -> OTEL_SERVICE_NAME.
  std::string source_name;

  // Logical desktop application service name for Flag Query Watcher and OTel resource attributes.
  std::string service_name = "cpp-desktop-app";

  // Non-identity device attributes sent on anonymous & authenticated evaluations
  // (e.g. appVersion, os, osVersion, arch, releaseChannel, locale, machineCohort).
  // Reserved namespaces (toggle.*, gofeatureflag.*) are stripped automatically.
  std::map<std::string, std::string> device_attributes;

  // Optional custom OFREP path prefix (defaults to "/ofrep/v1/evaluate/flags";
  // set to "/desktop/ofrep/v1/evaluate/flags" for URL-path-only proxies).
  std::string ofrep_bulk_path = "/ofrep/v1/evaluate/flags";
  std::string desktop_revoke_path = "/ofrep/v1/desktop/revoke";
  std::string watcher_ingest_path = "/ingest/v1/watcher";

  // Conditional polling interval (uses ETag / If-None-Match -> 304 Not Modified).
  std::chrono::milliseconds poll_interval{60000};
  std::chrono::milliseconds request_timeout{3000};
  std::chrono::milliseconds max_backoff{300000};

  // Optional TLS SPKI SHA-256 certificate pins (requires >= 2 pins when non-empty).
  std::vector<std::string> spki_pins;
  MtlsConfig mtls;

  // Flag Query Watcher telemetry (batched to POST /ingest/v1/watcher).
  bool watcher_enabled = true;
  std::chrono::milliseconds watcher_flush_interval{15000};
  size_t watcher_max_unknown_keys = 1000;

  // Optional OTLP/HTTP JSON metrics endpoint (e.g. "https://toggle.corp.internal/otlp/v1/metrics").
  // Low-cardinality counters only — zero PII, tokens, or flag values.
  std::string otel_metrics_endpoint;

  // Optional custom HTTP transport (defaults to WinHTTP on Windows, libcurl on macOS/Linux).
  std::shared_ptr<IHttpTransport> http_transport;

  // Optional callback dispatcher (defaults to inline worker delivery).
  std::shared_ptr<ICallbackDispatcher> callback_dispatcher;

  // Optional structured log sink (never receives raw auth tokens).
  LogSink log_sink;
};

// Client-side validation & sanitization helpers (also unit-tested directly).
[[nodiscard]] bool IsForbiddenServerKeyPrefix(std::string_view key) noexcept;
[[nodiscard]] bool IsDisabledEndpoint(std::string_view endpoint) noexcept;
[[nodiscard]] std::string ResolveSourceName(const ToggleDesktopConfig& config);
[[nodiscard]] std::map<std::string, std::string> SanitizeDeviceAttributes(
    const std::map<std::string, std::string>& attrs);

}  // namespace toggle
