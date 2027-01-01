// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>

#include <nlohmann/json.hpp>
#include <string>
#include <vector>

#include "mock_ofrep_server.hpp"
#include "toggle/client.hpp"

using namespace toggle;
using namespace toggle::test_support;

TEST(WatcherTelemetryTest, BatchesHitsMissesAndEnforcesUnknownKeyCardinalityCap) {
  std::vector<HttpRequest> watcher_requests;
  std::vector<HttpRequest> otel_requests;

  auto tx = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) {
    HttpResponse r;
    if (req.url.find("/ingest/v1/watcher") != std::string::npos) {
      watcher_requests.push_back(req);
      r.status_code = 202;
      return r;
    }
    if (req.url.find("/otlp/v1/metrics") != std::string::npos) {
      otel_requests.push_back(req);
      r.status_code = 200;
      return r;
    }
    r.status_code = 200;
    r.body =
        R"({"flags":[{"key":"desktop.hit_flag","value":true,"variant":"on","reason":"STATIC"}]})";
    return r;
  });

  ToggleDesktopConfig cfg;
  cfg.endpoint = "https://toggle.corp.internal";
  cfg.client_key = "tgl_client_dev_watcher12345678901234";
  cfg.service_name = "hos-desktop-test";
  cfg.watcher_enabled = true;
  cfg.watcher_max_unknown_keys = 3;
  cfg.otel_metrics_endpoint = "https://toggle.corp.internal/otlp/v1/metrics";
  cfg.http_transport = tx;

  auto created = ToggleDesktopClient::Create(cfg);
  ASSERT_TRUE(created.Ok());
  auto& client = *created.value;
  ASSERT_EQ(client.RefreshSync(), ErrorCode::Ok);

  // Record 2 hits + 5 distinct unknown keys (cap=3 -> 2 rolled into __cardinality_overflow__).
  EXPECT_TRUE(client.GetBool("desktop.hit_flag", false));
  EXPECT_TRUE(client.GetBool("desktop.hit_flag", false));
  for (int i = 0; i < 5; ++i) {
    EXPECT_FALSE(client.GetBool("desktop.missing_" + std::to_string(i), false));
  }

  client.FlushTelemetry();

  ASSERT_EQ(watcher_requests.size(), 1u);
  EXPECT_EQ(watcher_requests[0].headers.at("X-Toggle-Client-Key"), cfg.client_key);
  EXPECT_EQ(watcher_requests[0].headers.at("X-Toggle-Source-Name"), "hos-desktop-test");
  EXPECT_EQ(watcher_requests[0].headers.at("X-Toggle-Service"), "hos-desktop-test");
  const auto payload = nlohmann::json::parse(watcher_requests[0].body);
  EXPECT_EQ(payload["sdk_name"], "toggle-cpp");
  EXPECT_EQ(payload["source_name"], "hos-desktop-test");
  EXPECT_EQ(payload["service_name"], "hos-desktop-test");
  EXPECT_EQ(payload["source"], "sdk_ingest");

  bool saw_hit = false;
  uint64_t overflow_count = 0;
  for (const auto& ev : payload["events"]) {
    if (ev["flag_key"] == "desktop.hit_flag" && ev["outcome"] == "hit") {
      saw_hit = true;
      EXPECT_EQ(ev["count"], 2);
    }
    if (ev["flag_key"] == "__cardinality_overflow__") {
      overflow_count += ev["count"].get<uint64_t>();
    }
  }
  EXPECT_TRUE(saw_hit);
  EXPECT_EQ(overflow_count, 2u);

  ASSERT_EQ(otel_requests.size(), 1u);
  EXPECT_EQ(otel_requests[0].headers.at("X-Toggle-Source-Name"), "hos-desktop-test");
  EXPECT_EQ(otel_requests[0].headers.at("X-Toggle-Service"), "hos-desktop-test");
  const auto otlp = nlohmann::json::parse(otel_requests[0].body);
  EXPECT_TRUE(otlp.contains("resourceMetrics"));
}

TEST(WatcherTelemetryTest, ExplicitSourceNameTransmittedOnOfrepWatcherAndOtel) {
  std::vector<HttpRequest> ofrep_requests;
  std::vector<HttpRequest> watcher_requests;
  std::vector<HttpRequest> otel_requests;

  auto tx = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) {
    HttpResponse r;
    if (req.url.find("/ingest/v1/watcher") != std::string::npos) {
      watcher_requests.push_back(req);
      r.status_code = 202;
      return r;
    }
    if (req.url.find("/otlp/v1/metrics") != std::string::npos) {
      otel_requests.push_back(req);
      r.status_code = 200;
      return r;
    }
    ofrep_requests.push_back(req);
    r.status_code = 200;
    r.body = R"({"flags":[{"key":"desktop.src","value":true,"variant":"on","reason":"STATIC"}]})";
    return r;
  });

  ToggleDesktopConfig cfg;
  cfg.endpoint = "https://toggle.corp.internal";
  cfg.client_key = "tgl_client_dev_source123456789012345";
  cfg.service_name = "legacy-desktop";
  cfg.source_name = "qt-contact-center-agent";
  cfg.watcher_enabled = true;
  cfg.otel_metrics_endpoint = "https://toggle.corp.internal/otlp/v1/metrics";
  cfg.http_transport = tx;

  auto created = ToggleDesktopClient::Create(cfg);
  ASSERT_TRUE(created.Ok());
  auto& client = *created.value;
  ASSERT_EQ(client.RefreshSync(), ErrorCode::Ok);
  EXPECT_TRUE(client.GetBool("desktop.src", false));
  client.FlushTelemetry();

  ASSERT_EQ(ofrep_requests.size(), 1u);
  EXPECT_EQ(ofrep_requests[0].headers.at("X-Toggle-Source-Name"), "qt-contact-center-agent");
  EXPECT_EQ(ofrep_requests[0].headers.at("X-Toggle-Service"), "qt-contact-center-agent");

  ASSERT_EQ(watcher_requests.size(), 1u);
  EXPECT_EQ(watcher_requests[0].headers.at("X-Toggle-Source-Name"), "qt-contact-center-agent");
  EXPECT_EQ(watcher_requests[0].headers.at("X-Toggle-Service"), "qt-contact-center-agent");
  const auto wjson = nlohmann::json::parse(watcher_requests[0].body);
  EXPECT_EQ(wjson["source_name"], "qt-contact-center-agent");
  EXPECT_EQ(wjson["service_name"], "qt-contact-center-agent");

  ASSERT_EQ(otel_requests.size(), 1u);
  EXPECT_EQ(otel_requests[0].headers.at("X-Toggle-Source-Name"), "qt-contact-center-agent");
  const auto otlp = nlohmann::json::parse(otel_requests[0].body);
  const auto& attrs = otlp["resourceMetrics"][0]["resource"]["attributes"];
  bool saw_source_attr = false;
  for (const auto& a : attrs) {
    if (a["key"] == "toggle.source_name" && a["value"]["stringValue"] == "qt-contact-center-agent") {
      saw_source_attr = true;
    }
  }
  EXPECT_TRUE(saw_source_attr);
}
