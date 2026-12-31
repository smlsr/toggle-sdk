// SPDX-License-Identifier: MIT
#include "toggle/transport.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <cctype>
#include <mutex>
#include <string>

namespace toggle {

namespace {

std::once_flag g_curl_init_flag;

void EnsureCurlGlobalInit() {
  std::call_once(g_curl_init_flag, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

size_t WriteBodyCallback(char* ptr, size_t size, size_t nmemb, void* userdata) {
  const size_t total = size * nmemb;
  auto* body = static_cast<std::string*>(userdata);
  body->append(ptr, total);
  return total;
}

size_t WriteHeaderCallback(char* buffer, size_t size, size_t nitems, void* userdata) {
  const size_t total = size * nitems;
  auto* headers = static_cast<std::map<std::string, std::string>*>(userdata);
  std::string line(buffer, total);
  const size_t colon = line.find(':');
  if (colon != std::string::npos) {
    std::string key = line.substr(0, colon);
    std::string val = line.substr(colon + 1);
    std::transform(key.begin(), key.end(), key.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    while (!val.empty() &&
           (val.front() == ' ' || val.front() == '\t')) {
      val.erase(val.begin());
    }
    while (!val.empty() &&
           (val.back() == '\r' || val.back() == '\n' || val.back() == ' ' || val.back() == '\t')) {
      val.pop_back();
    }
    if (!key.empty()) {
      (*headers)[std::move(key)] = std::move(val);
    }
  }
  return total;
}

// Normalizes pins into libcurl's "sha256//<b64>;sha256//<b64>" format.
std::string FormatCurlPinnedPublicKey(const std::vector<std::string>& pins) {
  std::string joined;
  for (const auto& raw : pins) {
    if (raw.empty()) continue;
    std::string pin = raw;
    if (pin.rfind("sha256//", 0) == 0) {
      // Already in libcurl syntax.
    } else if (pin.rfind("sha256/", 0) == 0) {
      pin = "sha256//" + pin.substr(7);
    } else {
      pin = "sha256//" + pin;
    }
    if (!joined.empty()) {
      joined.push_back(';');
    }
    joined += pin;
  }
  return joined;
}

class CurlHttpTransport final : public IHttpTransport {
 public:
  CurlHttpTransport() { EnsureCurlGlobalInit(); }

  HttpResponse Send(const HttpRequest& request) override {
    HttpResponse resp;
    CURL* curl = curl_easy_init();
    if (!curl) {
      resp.transport_error = "curl_easy_init failed";
      return resp;
    }

    struct curl_slist* req_headers = nullptr;
    for (const auto& [k, v] : request.headers) {
      const std::string line = k + ": " + v;
      req_headers = curl_slist_append(req_headers, line.c_str());
    }

    curl_easy_setopt(curl, CURLOPT_URL, request.url.c_str());
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(request.timeout.count()));
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS,
                     static_cast<long>(std::min<int64_t>(request.timeout.count(), 2000)));

    // Enforce TLS 1.2+ and strict certificate & hostname verification.
    curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);

    std::string pinned_keys;
    if (!request.spki_pins.empty()) {
      pinned_keys = FormatCurlPinnedPublicKey(request.spki_pins);
      curl_easy_setopt(curl, CURLOPT_PINNEDPUBLICKEY, pinned_keys.c_str());
    }

    if (!request.mtls.client_cert_path.empty()) {
      curl_easy_setopt(curl, CURLOPT_SSLCERT, request.mtls.client_cert_path.c_str());
    }
    if (!request.mtls.client_key_path.empty()) {
      curl_easy_setopt(curl, CURLOPT_SSLKEY, request.mtls.client_key_path.c_str());
    }
    if (!request.mtls.client_key_password.empty()) {
      curl_easy_setopt(curl, CURLOPT_KEYPASSWD, request.mtls.client_key_password.c_str());
    }

    if (request.method == "POST") {
      curl_easy_setopt(curl, CURLOPT_POST, 1L);
      curl_easy_setopt(curl, CURLOPT_POSTFIELDS, request.body.data());
      curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE,
                       static_cast<curl_off_t>(request.body.size()));
    } else if (request.method != "GET") {
      curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, request.method.c_str());
      if (!request.body.empty()) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, request.body.data());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE,
                         static_cast<curl_off_t>(request.body.size()));
      }
    }

    if (req_headers) {
      curl_easy_setopt(curl, CURLOPT_HTTPHEADER, req_headers);
    }

    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteBodyCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp.body);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, WriteHeaderCallback);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &resp.headers);

    const CURLcode rc = curl_easy_perform(curl);
    if (rc != CURLE_OK) {
      resp.transport_error = curl_easy_strerror(rc);
      resp.status_code = 0;
    } else {
      long http_code = 0;
      curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
      resp.status_code = static_cast<int>(http_code);
    }

    if (req_headers) {
      curl_slist_free_all(req_headers);
    }
    curl_easy_cleanup(curl);
    return resp;
  }
};

}  // namespace

std::shared_ptr<IHttpTransport> CreateDefaultHttpTransport() {
  return std::make_shared<CurlHttpTransport>();
}

}  // namespace toggle
