// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>

#include <atomic>
#include <cctype>
#include <string>

#include "mock_ofrep_server.hpp"
#include "toggle/client.hpp"
#include "toggle/testing/mock_client.hpp"
#include "toggle/version.hpp"

using namespace toggle;
using namespace toggle::test_support;

namespace {

bool IsFiveComponentVersion(const std::string& ver) {
  std::size_t pos = 0;
  for (int part = 0; part < 4; ++part) {
    const std::size_t dot = ver.find('.', pos);
    if (dot == std::string::npos || dot == pos) {
      return false;
    }
    for (std::size_t i = pos; i < dot; ++i) {
      if (!std::isdigit(static_cast<unsigned char>(ver[i]))) {
        return false;
      }
    }
    pos = dot + 1;
  }
  if (ver.size() - pos != 7) {
    return false;
  }
  for (std::size_t i = pos; i < ver.size(); ++i) {
    const char c = ver[i];
    const bool is_lower_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    if (!is_lower_hex) {
      return false;
    }
  }
  return true;
}

}  // namespace

TEST(ClientLifecycleTest, VersionFollowsFiveComponentStandard) {
  const std::string ver(Version());
  EXPECT_TRUE(IsFiveComponentVersion(ver)) << "Invalid 5-component version: " << ver;
}

TEST(ClientLifecycleTest, DisabledEndpointStaysOffWithZeroNetworkCalls) {
  auto tx = std::make_shared<MockHttpTransport>([](const HttpRequest&) {
    HttpResponse r;
    r.status_code = 500;
    return r;
  });

  ToggleDesktopConfig cfg;
  cfg.endpoint = "disabled";
  cfg.http_transport = tx;

  auto created = ToggleDesktopClient::Create(cfg);
  ASSERT_TRUE(created.Ok());
  auto& client = *created.value;
  client.Start();
  EXPECT_EQ(client.GetState(), State::Off);
  EXPECT_TRUE(client.GetBool("any.flag", true));
  EXPECT_EQ(client.GetString("str.flag", "fallback"), "fallback");
  EXPECT_EQ(tx->RequestCount(), 0u);
  client.Stop();
}

TEST(ClientLifecycleTest, PreLoginGlobalFlagsAllTypesAndEtag304) {
  std::atomic<int> call_num{0};
  auto tx = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) {
    HttpResponse r;
    const int n = ++call_num;
    EXPECT_EQ(req.headers.at("X-Toggle-Client-Key"), "tgl_client_dev_abcdefghijklmnop123456");
    EXPECT_EQ(req.headers.count("Authorization"), 0u);
    EXPECT_EQ(req.headers.count("X-Toggle-Context-Token"), 0u);

    if (n == 1) {
      r.status_code = 200;
      r.headers["etag"] = "\"v1-global\"";
      r.body = R"({
        "flags": [
          {"key":"desktop.sso","value":true,"variant":"on","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global","version":"1"}},
          {"key":"desktop.banner","value":"Scheduled Maintenance","variant":"maint","reason":"TARGETING_MATCH","metadata":{"toggle.clientVisibility":"client_global"}},
          {"key":"desktop.max_tabs","value":12,"variant":"twelve","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},
          {"key":"desktop.scale","value":1.25,"variant":"hi","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},
          {"key":"desktop.theme","value":{"mode":"dark","accent":"cyan"},"variant":"dark","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}}
        ]
      })";
    } else {
      EXPECT_EQ(req.headers.at("If-None-Match"), "\"v1-global\"");
      r.status_code = 304;
    }
    return r;
  });

  ToggleDesktopConfig cfg;
  cfg.endpoint = "https://toggle.corp.internal";
  cfg.client_key = "tgl_client_dev_abcdefghijklmnop123456";
  cfg.watcher_enabled = false;
  cfg.http_transport = tx;

  auto created = ToggleDesktopClient::Create(cfg);
  ASSERT_TRUE(created.Ok());
  auto& client = *created.value;

  ASSERT_EQ(client.RefreshSync(), ErrorCode::Ok);
  EXPECT_EQ(client.GetState(), State::Ready);
  EXPECT_FALSE(client.IsAuthenticated());

  EXPECT_TRUE(client.GetBool("desktop.sso", false));
  EXPECT_EQ(client.GetString("desktop.banner", ""), "Scheduled Maintenance");
  EXPECT_EQ(client.GetInt64("desktop.max_tabs", 4), 12);
  EXPECT_DOUBLE_EQ(client.GetDouble("desktop.scale", 1.0), 1.25);
  EXPECT_EQ(client.GetJson("desktop.theme", nlohmann::json::object())["accent"], "cyan");

  // Type mismatch returns fallback and TypeMismatch error code.
  auto mismatch = client.EvaluateInt64Details("desktop.banner", 99);
  EXPECT_EQ(mismatch.value, 99);
  EXPECT_EQ(mismatch.error_code, ErrorCode::TypeMismatch);

  // Second poll sends If-None-Match and receives 304 Not Modified cleanly.
  ASSERT_EQ(client.RefreshSync(), ErrorCode::Ok);
  EXPECT_EQ(client.GetState(), State::Ready);
  EXPECT_EQ(client.GetString("desktop.banner", ""), "Scheduled Maintenance");
  EXPECT_EQ(tx->RequestCount(), 2u);
}

TEST(ClientLifecycleTest, RealDefaultHttpTransportLoopbackEndToEnd) {
  std::atomic<int> seen_requests{0};
  LoopbackHttpServer server([&](const LoopbackHttpServer::IncomingRequest& req) {
    ++seen_requests;
    LoopbackHttpServer::OutgoingResponse resp;
    if (req.path == "/ofrep/v1/evaluate/flags") {
      EXPECT_EQ(req.headers.at("x-toggle-client-key"), "tgl_client_dev_loopback123456789012");
      resp.status_code = 200;
      resp.headers["Content-Type"] = "application/json";
      resp.headers["ETag"] = "\"loopback-1\"";
      resp.body =
          R"({"flags":[{"key":"desktop.live","value":true,"variant":"on","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}}]})";
    } else {
      resp.status_code = 404;
    }
    return resp;
  });

  ToggleDesktopConfig cfg;
  cfg.endpoint = server.BaseUrl();
  cfg.client_key = "tgl_client_dev_loopback123456789012";
  cfg.watcher_enabled = false;
  // Uses platform default transport (libcurl on macOS/Linux, WinHTTP on Windows).

  auto created = ToggleDesktopClient::Create(cfg);
  ASSERT_TRUE(created.Ok());
  auto& client = *created.value;
  ASSERT_EQ(client.RefreshSync(), ErrorCode::Ok);
  EXPECT_TRUE(client.GetBool("desktop.live", false));
  EXPECT_GE(seen_requests.load(), 1);
  server.Stop();
}

TEST(ClientLifecycleTest, InMemoryMockClientSimulatesLoginAndLogout) {
  toggle::testing::InMemoryMockClient mock;
  mock.SetGlobalBool("desktop.sso", true);
  mock.SetAuthenticatedBool("desktop.supervisor", true);

  EXPECT_TRUE(mock.GetBool("desktop.sso", false));
  EXPECT_FALSE(mock.GetBool("desktop.supervisor", false));

  mock.SimulateLogin();
  EXPECT_TRUE(mock.IsAuthenticated());
  EXPECT_TRUE(mock.GetBool("desktop.supervisor", false));

  mock.SimulateLogout();
  EXPECT_FALSE(mock.IsAuthenticated());
  EXPECT_FALSE(mock.GetBool("desktop.supervisor", false));
  EXPECT_TRUE(mock.GetBool("desktop.sso", false));
}
