// SPDX-License-Identifier: MIT
#include "toggle/transport.hpp"

#if defined(_WIN32)

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <sstream>
#include <string>
#include <vector>

namespace toggle {

namespace {

std::wstring Utf8ToWide(const std::string& input) {
  if (input.empty()) return {};
  const int needed = MultiByteToWideChar(CP_UTF8, 0, input.data(), static_cast<int>(input.size()),
                                         nullptr, 0);
  if (needed <= 0) return {};
  std::wstring out(static_cast<size_t>(needed), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, input.data(), static_cast<int>(input.size()), out.data(), needed);
  return out;
}

std::string WideToUtf8(const std::wstring& input) {
  if (input.empty()) return {};
  const int needed = WideCharToMultiByte(CP_UTF8, 0, input.data(), static_cast<int>(input.size()),
                                         nullptr, 0, nullptr, nullptr);
  if (needed <= 0) return {};
  std::string out(static_cast<size_t>(needed), '\0');
  WideCharToMultiByte(CP_UTF8, 0, input.data(), static_cast<int>(input.size()), out.data(), needed,
                      nullptr, nullptr);
  return out;
}

std::string Base64Encode(const unsigned char* data, size_t len) {
  DWORD out_len = 0;
  if (!CryptBinaryToStringA(data, static_cast<DWORD>(len),
                            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &out_len)) {
    return {};
  }
  std::string out(out_len, '\0');
  if (!CryptBinaryToStringA(data, static_cast<DWORD>(len),
                            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &out_len)) {
    return {};
  }
  while (!out.empty() && out.back() == '\0') {
    out.pop_back();
  }
  return out;
}

std::string NormalizePinDigest(const std::string& raw) {
  if (raw.rfind("sha256//", 0) == 0) return raw.substr(8);
  if (raw.rfind("sha256/", 0) == 0) return raw.substr(7);
  return raw;
}

bool VerifyWinHttpSpkiPins(HINTERNET hRequest, const std::vector<std::string>& pins) {
  if (pins.empty()) {
    return true;
  }
  PCCERT_CONTEXT cert = nullptr;
  DWORD cert_size = sizeof(cert);
  if (!WinHttpQueryOption(hRequest, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &cert_size) ||
      !cert) {
    return false;
  }

  bool matched = false;
  DWORD spki_len = 0;
  if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
                          &cert->pCertInfo->SubjectPublicKeyInfo, 0, nullptr, nullptr, &spki_len) &&
      spki_len > 0) {
    std::vector<BYTE> spki_der(spki_len);
    if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
                            &cert->pCertInfo->SubjectPublicKeyInfo, 0, nullptr, spki_der.data(),
                            &spki_len)) {
      BCRYPT_ALG_HANDLE alg = nullptr;
      if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        BYTE hash[32] = {};
        if (BCryptHash(alg, nullptr, 0, spki_der.data(), spki_len, hash, sizeof(hash)) == 0) {
          const std::string actual_b64 = Base64Encode(hash, sizeof(hash));
          for (const auto& p : pins) {
            if (!actual_b64.empty() && actual_b64 == NormalizePinDigest(p)) {
              matched = true;
              break;
            }
          }
        }
        BCryptCloseAlgorithmProvider(alg, 0);
      }
    }
  }
  CertFreeCertificateContext(cert);
  return matched;
}

bool HexToBytes(const std::string& hex, std::vector<BYTE>& out) {
  std::string clean;
  for (char c : hex) {
    if (std::isxdigit(static_cast<unsigned char>(c))) {
      clean.push_back(c);
    }
  }
  if (clean.size() % 2 != 0 || clean.empty()) return false;
  out.clear();
  out.reserve(clean.size() / 2);
  for (size_t i = 0; i < clean.size(); i += 2) {
    out.push_back(static_cast<BYTE>(std::stoul(clean.substr(i, 2), nullptr, 16)));
  }
  return true;
}

class WinHttpTransport final : public IHttpTransport {
 public:
  HttpResponse Send(const HttpRequest& request) override {
    HttpResponse resp;

    const std::wstring wide_url = Utf8ToWide(request.url);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    parts.dwSchemeLength = static_cast<DWORD>(-1);
    parts.dwHostNameLength = static_cast<DWORD>(-1);
    parts.dwUrlPathLength = static_cast<DWORD>(-1);
    parts.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(wide_url.c_str(), static_cast<DWORD>(wide_url.size()), 0, &parts)) {
      resp.transport_error = "WinHttpCrackUrl failed";
      return resp;
    }

    const std::wstring host(parts.lpszHostName, parts.dwHostNameLength);
    std::wstring path(parts.lpszUrlPath, parts.dwUrlPathLength);
    if (parts.dwExtraInfoLength > 0) {
      path.append(parts.lpszExtraInfo, parts.dwExtraInfoLength);
    }
    if (path.empty()) path = L"/";

    HINTERNET hSession =
        WinHttpOpen(L"toggle-cpp", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
      resp.transport_error = "WinHttpOpen failed";
      return resp;
    }

    const int timeout_ms = static_cast<int>(request.timeout.count());
    WinHttpSetTimeouts(hSession, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

    // Enforce TLS 1.2 / TLS 1.3 minimum.
    DWORD tls_flags = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls_flags, sizeof(tls_flags));

    HINTERNET hConnect = WinHttpConnect(hSession, host.c_str(), parts.nPort, 0);
    if (!hConnect) {
      WinHttpCloseHandle(hSession);
      resp.transport_error = "WinHttpConnect failed";
      return resp;
    }

    const DWORD flags = (parts.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    const std::wstring method = Utf8ToWide(request.method);
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, method.c_str(), path.c_str(), nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest) {
      WinHttpCloseHandle(hConnect);
      WinHttpCloseHandle(hSession);
      resp.transport_error = "WinHttpOpenRequest failed";
      return resp;
    }

    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy,
                     sizeof(redirect_policy));

    HCERTSTORE hMyStore = nullptr;
    PCCERT_CONTEXT client_cert = nullptr;
    if (flags == WINHTTP_FLAG_SECURE && !request.mtls.windows_cert_thumbprint_sha1.empty()) {
      std::vector<BYTE> thumbprint;
      if (HexToBytes(request.mtls.windows_cert_thumbprint_sha1, thumbprint)) {
        hMyStore = CertOpenSystemStoreW(0, L"MY");
        if (hMyStore) {
          CRYPT_HASH_BLOB blob{static_cast<DWORD>(thumbprint.size()), thumbprint.data()};
          client_cert = CertFindCertificateInStore(hMyStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                   0, CERT_FIND_SHA1_HASH, &blob, nullptr);
          if (client_cert) {
            WinHttpSetOption(hRequest, WINHTTP_OPTION_CLIENT_CERT_CONTEXT,
                             const_cast<PCERT_CONTEXT>(client_cert), sizeof(CERT_CONTEXT));
          }
        }
      }
    }

    std::wostringstream hdr_stream;
    for (const auto& [k, v] : request.headers) {
      hdr_stream << Utf8ToWide(k) << L": " << Utf8ToWide(v) << L"\r\n";
    }
    const std::wstring hdrs = hdr_stream.str();

    BOOL ok = WinHttpSendRequest(
        hRequest, hdrs.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdrs.c_str(),
        hdrs.empty() ? 0 : static_cast<DWORD>(hdrs.size()),
        request.body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(request.body.data()),
        static_cast<DWORD>(request.body.size()), static_cast<DWORD>(request.body.size()), 0);

    if (ok && flags == WINHTTP_FLAG_SECURE && !request.spki_pins.empty()) {
      if (!VerifyWinHttpSpkiPins(hRequest, request.spki_pins)) {
        resp.transport_error = "SPKI certificate pin verification failed";
        ok = FALSE;
      }
    }

    if (ok) {
      ok = WinHttpReceiveResponse(hRequest, nullptr);
      if (!ok && resp.transport_error.empty()) {
        resp.transport_error = "WinHttpReceiveResponse failed";
      }
    } else if (resp.transport_error.empty()) {
      resp.transport_error = "WinHttpSendRequest failed";
    }

    if (ok) {
      DWORD status_code = 0;
      DWORD status_size = sizeof(status_code);
      WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                          WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &status_size,
                          WINHTTP_NO_HEADER_INDEX);
      resp.status_code = static_cast<int>(status_code);

      DWORD raw_hdr_bytes = 0;
      WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX,
                          WINHTTP_NO_OUTPUT_BUFFER, &raw_hdr_bytes, WINHTTP_NO_HEADER_INDEX);
      if (raw_hdr_bytes > 0) {
        std::wstring raw_hdrs(raw_hdr_bytes / sizeof(wchar_t), L'\0');
        if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_RAW_HEADERS_CRLF,
                                WINHTTP_HEADER_NAME_BY_INDEX, raw_hdrs.data(), &raw_hdr_bytes,
                                WINHTTP_NO_HEADER_INDEX)) {
          std::istringstream iss(WideToUtf8(raw_hdrs));
          std::string line;
          while (std::getline(iss, line)) {
            const size_t colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string k = line.substr(0, colon);
            std::string v = line.substr(colon + 1);
            std::transform(k.begin(), k.end(), k.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
            while (!v.empty() && (v.back() == '\r' || v.back() == '\n')) v.pop_back();
            resp.headers[std::move(k)] = std::move(v);
          }
        }
      }

      DWORD avail = 0;
      while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
        std::string chunk(avail, '\0');
        DWORD read = 0;
        if (WinHttpReadData(hRequest, chunk.data(), avail, &read) && read > 0) {
          resp.body.append(chunk.data(), read);
        } else {
          break;
        }
      }
    }

    if (client_cert) CertFreeCertificateContext(client_cert);
    if (hMyStore) CertCloseStore(hMyStore, 0);
    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return resp;
  }
};

}  // namespace

std::shared_ptr<IHttpTransport> CreateDefaultHttpTransport() {
  return std::make_shared<WinHttpTransport>();
}

}  // namespace toggle

#endif  // defined(_WIN32)
