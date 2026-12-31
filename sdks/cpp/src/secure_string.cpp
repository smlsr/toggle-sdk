// SPDX-License-Identifier: MIT
#if defined(__APPLE__) && !defined(__STDC_WANT_LIB_EXT1__)
#define __STDC_WANT_LIB_EXT1__ 1
#endif

#include "toggle/auth.hpp"

#include "internal.hpp"

#include <cstring>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <string.h>
#else
#include <strings.h>
#endif

namespace toggle {

void SecureZeroBytes(void* ptr, size_t size) noexcept {
  if (!ptr || size == 0) {
    return;
  }
#if defined(_WIN32)
  SecureZeroMemory(ptr, size);
#elif defined(__APPLE__)
  (void)memset_s(ptr, size, 0, size);
#elif defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
  explicit_bzero(ptr, size);
#else
  volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
  while (size--) {
    *p++ = 0;
  }
#endif
}

SecureString::SecureString(std::string_view value) : data_(value.begin(), value.end()) {}

SecureString::SecureString(const char* value) : data_(value ? value : "") {}

SecureString::SecureString(std::string&& value) noexcept : data_(std::move(value)) {}

SecureString::SecureString(SecureString&& other) noexcept : data_(std::move(other.data_)) {
  other.Clear();
}

SecureString& SecureString::operator=(SecureString&& other) noexcept {
  if (this != &other) {
    Clear();
    data_ = std::move(other.data_);
    other.Clear();
  }
  return *this;
}

SecureString::~SecureString() noexcept { Clear(); }

SecureString SecureString::Clone() const { return SecureString(View()); }

void SecureString::Clear() noexcept {
  if (!data_.empty()) {
    SecureZeroBytes(data_.data(), data_.size());
    data_.clear();
  }
}

namespace {

int Base64UrlCharValue(unsigned char c) noexcept {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return (c - 'a') + 26;
  if (c >= '0' && c <= '9') return (c - '0') + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}

std::optional<std::string> Base64UrlDecode(std::string_view input) noexcept {
  try {
    std::string out;
    out.reserve((input.size() * 3) / 4);
    uint32_t val = 0;
    int valb = -8;
    for (unsigned char c : input) {
      if (c == '=') break;
      const int d = Base64UrlCharValue(c);
      if (d < 0) return std::nullopt;
      val = (val << 6) | static_cast<uint32_t>(d);
      valb += 6;
      if (valb >= 0) {
        out.push_back(static_cast<char>((val >> valb) & 0xFFu));
        valb -= 8;
      }
    }
    return out;
  } catch (...) {
    return std::nullopt;
  }
}

}  // namespace

TokenExpiryHint InspectJwtExpiryForScheduling(std::string_view compact_jwt) noexcept {
  TokenExpiryHint hint;
  const size_t dot1 = compact_jwt.find('.');
  if (dot1 == std::string_view::npos) {
    return hint;
  }
  const size_t dot2 = compact_jwt.find('.', dot1 + 1);
  if (dot2 == std::string_view::npos || dot2 <= dot1 + 1) {
    return hint;
  }
  const auto payload_raw = Base64UrlDecode(compact_jwt.substr(dot1 + 1, dot2 - dot1 - 1));
  if (!payload_raw) {
    return hint;
  }
  try {
    const auto parsed = nlohmann::json::parse(*payload_raw);
    if (parsed.is_object()) {
      if (parsed.contains("iat") && parsed["iat"].is_number_integer()) {
        hint.iat_unix = parsed["iat"].get<int64_t>();
      }
      if (parsed.contains("exp") && parsed["exp"].is_number_integer()) {
        hint.exp_unix = parsed["exp"].get<int64_t>();
      }
    }
  } catch (...) {
  }
  return hint;
}

AuthIdentity::AuthIdentity(AuthMode mode, SecureString token, TokenRefreshCallback refresh_cb)
    : mode_(mode),
      token_(std::move(token)),
      refresh_cb_(std::move(refresh_cb)),
      expiry_hint_(InspectJwtExpiryForScheduling(token_.View())) {}

AuthIdentity AuthIdentity::FromOidcBearer(SecureString oidc_jwt, TokenRefreshCallback refresh_cb) {
  return AuthIdentity(AuthMode::OidcBearerJwt, std::move(oidc_jwt), std::move(refresh_cb));
}

AuthIdentity AuthIdentity::FromSignedContextToken(SecureString signed_context_token,
                                                  TokenRefreshCallback refresh_cb) {
  return AuthIdentity(AuthMode::SignedContextToken, std::move(signed_context_token),
                      std::move(refresh_cb));
}

void AuthIdentity::ReplaceToken(SecureString new_token) noexcept {
  token_ = std::move(new_token);
  expiry_hint_ = InspectJwtExpiryForScheduling(token_.View());
}

void AuthIdentity::Clear() noexcept {
  mode_ = AuthMode::Anonymous;
  token_.Clear();
  refresh_cb_ = nullptr;
  expiry_hint_ = TokenExpiryHint{};
}

namespace detail {

bool IsSameJwtPrincipal(std::string_view prev_jwt, std::string_view next_jwt) noexcept {
  auto parse_normalized = [](std::string_view jwt) -> std::optional<nlohmann::json> {
    const size_t dot1 = jwt.find('.');
    if (dot1 == std::string_view::npos) return std::nullopt;
    const size_t dot2 = jwt.find('.', dot1 + 1);
    if (dot2 == std::string_view::npos || dot2 <= dot1 + 1) return std::nullopt;
    auto raw = Base64UrlDecode(jwt.substr(dot1 + 1, dot2 - dot1 - 1));
    if (!raw) return std::nullopt;
    std::optional<nlohmann::json> result;
    try {
      auto parsed = nlohmann::json::parse(*raw);
      if (parsed.is_object() && parsed.contains("sub") && parsed["sub"].is_string() &&
          !parsed["sub"].get_ref<const std::string&>().empty()) {
        static constexpr const char* kEphemeralClaims[] = {
            "exp", "iat", "nbf", "jti", "auth_time", "nonce", "sid", "at_hash", "c_hash",
        };
        for (const char* claim : kEphemeralClaims) {
          parsed.erase(claim);
        }
        result = std::move(parsed);
      }
    } catch (...) {
      result = std::nullopt;
    }
    if (!raw->empty()) {
      SecureZeroBytes(raw->data(), raw->size());
    }
    return result;
  };

  try {
    auto a = parse_normalized(prev_jwt);
    if (!a) return false;
    auto b = parse_normalized(next_jwt);
    if (!b) return false;
    return *a == *b;
  } catch (...) {
    return false;
  }
}

}  // namespace detail

}  // namespace toggle
