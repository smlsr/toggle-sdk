// SPDX-License-Identifier: MIT
#pragma once

#include <chrono>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace toggle {

struct MtlsConfig {
  // Optional PKCS#12 or PEM client cert path (macOS/Linux libcurl) or Windows MY cert thumbprint.
  std::string client_cert_path;
  std::string client_key_path;
  std::string client_key_password;
  std::string windows_cert_thumbprint_sha1;
};

struct HttpRequest {
  std::string method = "POST";
  std::string url;
  std::map<std::string, std::string> headers;
  std::string body;
  std::chrono::milliseconds timeout{3000};
  // Optional SPKI SHA-256 base64 pins ("sha256/<base64>" or "sha256//<base64>").
  // When non-empty, requires >= 2 pins for zero-downtime certificate rotation.
  std::vector<std::string> spki_pins;
  MtlsConfig mtls;
};

struct HttpResponse {
  int status_code = 0;  // 0 on network/TLS failure
  std::map<std::string, std::string> headers;  // Lowercased header names
  std::string body;
  std::string transport_error;

  [[nodiscard]] std::string Header(const std::string& lower_name) const {
    auto it = headers.find(lower_name);
    return it == headers.end() ? std::string{} : it->second;
  }
};

// Pluggable HTTP transport interface. Applications using Qt (QNetworkAccessManager),
// Boost.Beast, WinRT, or CPR can inject a custom implementation via ToggleDesktopConfig.
class IHttpTransport {
 public:
  virtual ~IHttpTransport() = default;
  virtual HttpResponse Send(const HttpRequest& request) = 0;
};

// Creates the platform-native default HTTP transport (WinHTTP on Windows, libcurl on macOS/Linux).
// Returns nullptr if built with -DTOGGLE_ENABLE_DEFAULT_HTTP=OFF.
[[nodiscard]] std::shared_ptr<IHttpTransport> CreateDefaultHttpTransport();

}  // namespace toggle
