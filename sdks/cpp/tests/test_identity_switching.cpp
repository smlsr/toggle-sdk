// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <vector>

#include "mock_ofrep_server.hpp"
#include "toggle/client.hpp"

using namespace toggle;
using namespace toggle::test_support;

TEST(IdentitySwitchingTest, ModeAAndModeBLoginSwitchAndLogoutRevocation) {
  std::atomic<int> revoke_calls{0};
  std::string last_revoked_header;

  auto tx = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) {
    HttpResponse r;
    if (req.url.find("/ofrep/v1/desktop/revoke") != std::string::npos) {
      ++revoke_calls;
      auto it = req.headers.find("X-Toggle-Context-Token");
      if (it != req.headers.end()) last_revoked_header = it->second;
      r.status_code = 204;
      return r;
    }

    r.status_code = 200;
    if (req.headers.count("Authorization") > 0) {
      // Mode A: OIDC JWT Bearer
      r.headers["etag"] = "\"mode-a\"";
      r.body = R"({
        "flags": [
          {"key":"desktop.sso","value":true,"variant":"on","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},
          {"key":"desktop.mode_label","value":"oidc-user","variant":"oidc","reason":"TARGETING_MATCH","metadata":{"toggle.clientVisibility":"client_authenticated","toggle.bigSegmentsStatus":"HEALTHY"}}
        ]
      })";
    } else if (req.headers.count("X-Toggle-Context-Token") > 0) {
      // Mode B: HOS Signed Context Token
      r.headers["etag"] = "\"mode-b\"";
      r.body = R"({
        "flags": [
          {"key":"desktop.sso","value":true,"variant":"on","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},
          {"key":"desktop.mode_label","value":"hos-client-acme","variant":"acme","reason":"TARGETING_MATCH","metadata":{"toggle.clientVisibility":"client_authenticated"}},
          {"key":"desktop.supervisor_panel","value":true,"variant":"enabled","reason":"TARGETING_MATCH","metadata":{"toggle.clientVisibility":"client_authenticated"}}
        ]
      })";
    } else {
      // Anonymous pre-login
      r.headers["etag"] = "\"anon\"";
      r.body = R"({
        "flags": [
          {"key":"desktop.sso","value":true,"variant":"on","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}}
        ]
      })";
    }
    return r;
  });

  ToggleDesktopConfig cfg;
  cfg.endpoint = "https://toggle.corp.internal";
  cfg.client_key = "tgl_client_prod_abcdefghijklmnop123456";
  cfg.watcher_enabled = false;
  cfg.http_transport = tx;

  auto created = ToggleDesktopClient::Create(cfg);
  ASSERT_TRUE(created.Ok());
  auto& client = *created.value;

  std::vector<FlagChangeEvent> supervisor_events;
  auto sub = client.SubscribeFlagChanged("desktop.supervisor_panel",
                                         [&](const FlagChangeEvent& ev) {
                                           supervisor_events.push_back(ev);
                                         });

  // 1. Pre-login anonymous evaluation.
  ASSERT_EQ(client.RefreshSync(), ErrorCode::Ok);
  EXPECT_TRUE(client.GetBool("desktop.sso", false));
  EXPECT_FALSE(client.GetBool("desktop.supervisor_panel", false));

  // 2. Mode A login (OIDC JWT Bearer).
  ASSERT_EQ(client.SetAuthenticatedIdentityAndRefresh(
                AuthIdentity::FromOidcBearer(SecureString("eyJ.oidc.token"))),
            ErrorCode::Ok);
  EXPECT_TRUE(client.IsAuthenticated());
  auto details = client.EvaluateStringDetails("desktop.mode_label", "none");
  EXPECT_EQ(details.value, "oidc-user");
  EXPECT_EQ(details.big_segments_status, BigSegmentsStatus::Healthy);

  // 3. Mode B switch (HOS Signed Context Token).
  ASSERT_EQ(client.SetAuthenticatedIdentityAndRefresh(
                AuthIdentity::FromSignedContextToken(SecureString("eyJ.hos.ctxtoken"))),
            ErrorCode::Ok);
  EXPECT_EQ(client.GetString("desktop.mode_label", "none"), "hos-client-acme");
  EXPECT_TRUE(client.GetBool("desktop.supervisor_panel", false));
  ASSERT_EQ(supervisor_events.size(), 1u);
  EXPECT_TRUE(supervisor_events[0].exists_now);
  EXPECT_TRUE(supervisor_events[0].new_value.AsBool(false));

  // 4. Logout via ClearIdentity(): drops authenticated flags IMMEDIATELY, keeps global, revokes!
  client.ClearIdentity(/*revoke_remotely=*/true);
  EXPECT_FALSE(client.IsAuthenticated());
  EXPECT_TRUE(client.GetBool("desktop.sso", false));
  EXPECT_FALSE(client.GetBool("desktop.supervisor_panel", false));
  EXPECT_EQ(client.GetString("desktop.mode_label", "none"), "none");
  EXPECT_EQ(revoke_calls.load(), 1);
  EXPECT_EQ(last_revoked_header, "eyJ.hos.ctxtoken");

  ASSERT_EQ(supervisor_events.size(), 2u);
  EXPECT_FALSE(supervisor_events[1].exists_now);
  EXPECT_EQ(supervisor_events[1].reason, "IDENTITY_CLEARED");
}

TEST(IdentitySwitchingTest, UnauthorizedTriggersSingleRefreshRetryAndFailsClosedIfStill401) {
  std::atomic<int> refresh_invocations{0};
  auto tx = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) {
    HttpResponse r;
    auto it = req.headers.find("X-Toggle-Context-Token");
    if (it == req.headers.end()) {
      r.status_code = 200;
      r.body =
          R"({"flags":[{"key":"desktop.global","value":true,"variant":"on","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}}]})";
      return r;
    }
    if (it->second == "expired-token") {
      r.status_code = 401;
      return r;
    }
    if (it->second == "fresh-token") {
      r.status_code = 200;
      r.body =
          R"({"flags":[{"key":"desktop.global","value":true,"variant":"on","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},{"key":"desktop.user_flag","value":true,"variant":"on","reason":"TARGETING_MATCH","metadata":{"toggle.clientVisibility":"client_authenticated"}}]})";
      return r;
    }
    r.status_code = 401;
    return r;
  });

  ToggleDesktopConfig cfg;
  cfg.endpoint = "https://toggle.corp.internal";
  cfg.client_key = "tgl_client_prod_abcdefghijklmnop123456";
  cfg.watcher_enabled = false;
  cfg.http_transport = tx;

  auto created = ToggleDesktopClient::Create(cfg);
  ASSERT_TRUE(created.Ok());
  auto& client = *created.value;
  ASSERT_EQ(client.RefreshSync(), ErrorCode::Ok);

  // First 401 succeeds after single refresh callback!
  auto id1 = AuthIdentity::FromSignedContextToken(SecureString("expired-token"), [&]() {
    ++refresh_invocations;
    return std::optional<SecureString>(SecureString("fresh-token"));
  });
  ASSERT_EQ(client.SetAuthenticatedIdentityAndRefresh(std::move(id1)), ErrorCode::Ok);
  EXPECT_EQ(refresh_invocations.load(), 1);
  EXPECT_TRUE(client.GetBool("desktop.user_flag", false));

  // Unrecoverable 401 (no refresh callback) MUST fail closed and revert to global snapshot!
  auto id2 = AuthIdentity::FromSignedContextToken(SecureString("permanently-bad"));
  EXPECT_EQ(client.SetAuthenticatedIdentityAndRefresh(std::move(id2)), ErrorCode::Unauthorized);
  EXPECT_FALSE(client.IsAuthenticated());
  EXPECT_FALSE(client.GetBool("desktop.user_flag", false));
  EXPECT_TRUE(client.GetBool("desktop.global", false));
}

TEST(IdentitySwitchingTest, StaleInFlightHttpResponseDiscardedAfterLogoutGenerationFence) {
  std::mutex gate_mu;
  std::condition_variable gate_cv;
  bool request_in_flight = false;
  bool release_response = false;

  auto tx = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) {
    HttpResponse r;
    if (req.url.find("/revoke") != std::string::npos) {
      r.status_code = 204;
      return r;
    }
    if (req.headers.count("X-Toggle-Context-Token") > 0) {
      {
        std::lock_guard<std::mutex> lock(gate_mu);
        request_in_flight = true;
      }
      gate_cv.notify_all();
      std::unique_lock<std::mutex> lock(gate_mu);
      gate_cv.wait(lock, [&]() { return release_response; });
      r.status_code = 200;
      r.body =
          R"({"flags":[{"key":"desktop.leaked_user_flag","value":true,"variant":"on","reason":"TARGETING_MATCH"}]})";
      return r;
    }
    r.status_code = 200;
    r.body = R"({"flags":[{"key":"desktop.global","value":true,"variant":"on","reason":"STATIC"}]})";
    return r;
  });

  ToggleDesktopConfig cfg;
  cfg.endpoint = "https://toggle.corp.internal";
  cfg.client_key = "tgl_client_prod_abcdefghijklmnop123456";
  cfg.watcher_enabled = false;
  cfg.http_transport = tx;

  auto created = ToggleDesktopClient::Create(cfg);
  ASSERT_TRUE(created.Ok());
  auto& client = *created.value;
  ASSERT_EQ(client.RefreshSync(), ErrorCode::Ok);

  // Start slow authenticated poll on another thread.
  client.SetAuthenticatedIdentity(
      AuthIdentity::FromSignedContextToken(SecureString("slow-user-token")));
  std::thread poll_thread([&]() { (void)client.RefreshSync(); });

  {
    std::unique_lock<std::mutex> lock(gate_mu);
    ASSERT_TRUE(gate_cv.wait_for(lock, std::chrono::seconds(2),
                                 [&]() { return request_in_flight; }));
  }

  // Logout BEFORE the slow User A response arrives!
  client.ClearIdentity(/*revoke_remotely=*/false);

  {
    std::lock_guard<std::mutex> lock(gate_mu);
    release_response = true;
  }
  gate_cv.notify_all();
  poll_thread.join();

  // Stale User A response MUST be discarded by generation fence!
  EXPECT_FALSE(client.IsAuthenticated());
  EXPECT_FALSE(client.GetBool("desktop.leaked_user_flag", false));
  EXPECT_TRUE(client.GetBool("desktop.global", false));
}
