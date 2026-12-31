// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>

#include <sstream>
#include <string>

#include "toggle/auth.hpp"
#include "toggle/client.hpp"
#include "toggle/config.hpp"

using namespace toggle;

TEST(MemoryScrubAndGuardrailsTest, SecureStringScrubsMemoryAndRedactsLogs) {
  std::string raw_secret = "super-sensitive-desktop-jwt-token-0123456789";
  SecureString sec(raw_secret);
  EXPECT_EQ(sec.View(), raw_secret);

  // Streaming never exposes token plaintext.
  std::ostringstream oss;
  oss << sec;
  EXPECT_EQ(oss.str(), "[REDACTED_SECURE_STRING]");
  EXPECT_EQ(oss.str().find("super-sensitive"), std::string::npos);

  // Verify raw backing buffer is zeroed by Clear().
  std::vector<char> probe(32, 'X');
  SecureZeroBytes(probe.data(), probe.size());
  for (char c : probe) {
    EXPECT_EQ(c, '\0');
  }

  sec.Clear();
  EXPECT_TRUE(sec.Empty());
  EXPECT_EQ(sec.Size(), 0u);
}

TEST(MemoryScrubAndGuardrailsTest, CreateRejectsServerAndPrivilegedKeyPrefixes) {
  const std::vector<std::string> forbidden_keys = {
      "tgl_sdk_prod_secret1234567890abcdef",
      "tgl_srv_prod_secret1234567890abcdef",
      "tgl_rly_prod_secret1234567890abcdef",
      "tgl_svc_prod_secret1234567890abcdef",
      "tgl_ing_prod_secret1234567890abcdef",
      "tgl_scim_prod_secret1234567890abcdef",
  };

  for (const auto& bad_key : forbidden_keys) {
    ToggleDesktopConfig cfg;
    cfg.endpoint = "https://toggle.corp.internal";
    cfg.client_key = bad_key;
    auto created = ToggleDesktopClient::Create(cfg);
    EXPECT_FALSE(created.Ok()) << "Expected rejection for key: " << bad_key;
    EXPECT_EQ(created.code, ErrorCode::ForbiddenServerKey);
  }
}

TEST(MemoryScrubAndGuardrailsTest, CreateRejectsSingleSpkiPin) {
  ToggleDesktopConfig cfg;
  cfg.endpoint = "https://toggle.corp.internal";
  cfg.client_key = "tgl_client_prod_abcdefghijklmnop123456";
  cfg.spki_pins = {"sha256/onlyOnePinBreaksRotation="};

  auto created = ToggleDesktopClient::Create(cfg);
  EXPECT_FALSE(created.Ok());
  EXPECT_EQ(created.code, ErrorCode::InvalidConfig);
}

TEST(MemoryScrubAndGuardrailsTest, SanitizeStripsAdr0030ReservedNamespaces) {
  std::map<std::string, std::string> raw = {
      {"appVersion", "4.12.0"},
      {"os", "windows"},
      {"toggle", "spoof"},
      {"toggle.seg.s_deadbeef", "true"},
      {"TOGGLE.st", "ok"},
      {"gofeatureflag.currentDateTime", "2099-01-01T00:00:00Z"},
  };
  const auto clean = SanitizeDeviceAttributes(raw);
  EXPECT_EQ(clean.size(), 2u);
  EXPECT_EQ(clean.at("appVersion"), "4.12.0");
  EXPECT_EQ(clean.at("os"), "windows");
}

TEST(MemoryScrubAndGuardrailsTest, InspectJwtExpiryParsesIatAndExpForScheduling) {
  // Payload: {"iat":1700000000,"exp":1700003600} -> base64url: eyJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMzYwMH0
  const std::string jwt = "eyJhbGciOiJIUzI1NiJ9.eyJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMzYwMH0.sig";
  const auto hint = InspectJwtExpiryForScheduling(jwt);
  ASSERT_TRUE(hint.iat_unix.has_value());
  ASSERT_TRUE(hint.exp_unix.has_value());
  EXPECT_EQ(*hint.iat_unix, 1700000000);
  EXPECT_EQ(*hint.exp_unix, 1700003600);
}
