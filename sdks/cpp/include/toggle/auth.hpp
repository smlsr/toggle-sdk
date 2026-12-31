// SPDX-License-Identifier: MIT
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>

namespace toggle {

// Cryptographically scrubs `size` bytes of `ptr` in RAM in a manner that cannot be
// elided by dead-store optimization (SecureZeroMemory / memset_s / explicit_bzero).
void SecureZeroBytes(void* ptr, size_t size) noexcept;

// RAM-only sensitive credential wrapper. Automatically zeros its underlying buffer
// on Clear(), move-assignment, and destruction. Never written to disk or logged.
class SecureString {
 public:
  SecureString() noexcept = default;
  explicit SecureString(std::string_view value);
  explicit SecureString(const char* value);
  explicit SecureString(std::string&& value) noexcept;

  SecureString(const SecureString&) = delete;
  SecureString& operator=(const SecureString&) = delete;

  SecureString(SecureString&& other) noexcept;
  SecureString& operator=(SecureString&& other) noexcept;

  ~SecureString() noexcept;

  [[nodiscard]] SecureString Clone() const;
  void Clear() noexcept;

  [[nodiscard]] bool Empty() const noexcept { return data_.empty(); }
  [[nodiscard]] size_t Size() const noexcept { return data_.size(); }
  [[nodiscard]] std::string_view View() const noexcept { return data_; }
  [[nodiscard]] const char* Data() const noexcept { return data_.data(); }

 private:
  std::string data_;
};

// Always redacts token contents if accidentally streamed to logs.
inline std::ostream& operator<<(std::ostream& os, const SecureString&) {
  return os << "[REDACTED_SECURE_STRING]";
}

enum class AuthMode {
  Anonymous,
  OidcBearerJwt,        // Mode A: Authorization: Bearer <OIDC-JWT>
  SignedContextToken,   // Mode B: X-Toggle-Context-Token: <HS256-JWS>
};

using TokenRefreshCallback = std::function<std::optional<SecureString>()>;

// Parses an unverified JWT/JWS payload strictly to extract the `exp` and `iat` Unix timestamps
// for proactive 80% TTL refresh scheduling. Never trusted for authorization decisions.
struct TokenExpiryHint {
  std::optional<int64_t> iat_unix;
  std::optional<int64_t> exp_unix;
};
[[nodiscard]] TokenExpiryHint InspectJwtExpiryForScheduling(std::string_view compact_jwt) noexcept;

class AuthIdentity {
 public:
  AuthIdentity() noexcept = default;

  AuthIdentity(const AuthIdentity&) = delete;
  AuthIdentity& operator=(const AuthIdentity&) = delete;
  AuthIdentity(AuthIdentity&&) noexcept = default;
  AuthIdentity& operator=(AuthIdentity&&) noexcept = default;
  ~AuthIdentity() noexcept = default;

  // Mode A: Direct OIDC/SSO JWT Bearer (Authorization: Bearer <token>).
  [[nodiscard]] static AuthIdentity FromOidcBearer(
      SecureString oidc_jwt,
      TokenRefreshCallback refresh_cb = nullptr);

  // Mode B: Backend-minted Toggle Desktop Context Token (X-Toggle-Context-Token: <token>).
  [[nodiscard]] static AuthIdentity FromSignedContextToken(
      SecureString signed_context_token,
      TokenRefreshCallback refresh_cb = nullptr);

  [[nodiscard]] AuthMode Mode() const noexcept { return mode_; }
  [[nodiscard]] bool IsAuthenticated() const noexcept {
    return mode_ != AuthMode::Anonymous && !token_.Empty();
  }
  [[nodiscard]] std::string_view TokenView() const noexcept { return token_.View(); }
  [[nodiscard]] const TokenRefreshCallback& RefreshCallback() const noexcept { return refresh_cb_; }
  [[nodiscard]] TokenExpiryHint ExpiryHint() const noexcept { return expiry_hint_; }

  void ReplaceToken(SecureString new_token) noexcept;
  void Clear() noexcept;

 private:
  AuthIdentity(AuthMode mode, SecureString token, TokenRefreshCallback refresh_cb);

  AuthMode mode_ = AuthMode::Anonymous;
  SecureString token_;
  TokenRefreshCallback refresh_cb_;
  TokenExpiryHint expiry_hint_;
};

}  // namespace toggle
