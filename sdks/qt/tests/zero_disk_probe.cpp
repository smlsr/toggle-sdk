// SPDX-License-Identifier: MIT
// Standalone probe executed under `strace` to verify Toggle::toggle_qt writes ZERO bytes to disk
// (no QSettings, no QStandardPaths, no SQLite, no temporary files, no OS credential vaults).
#include <QCoreApplication>
#include <QJsonObject>
#include <QVariantMap>
#include <iostream>

#include "mock_ofrep_server.hpp"
#include "toggle/qt/client.hpp"

using toggle::ToggleDesktopConfig;
using toggle::qt::Client;
using toggle::test_support::LoopbackHttpServer;

int main(int argc, char* argv[]) {
  QCoreApplication app(argc, argv);

  LoopbackHttpServer server([](const LoopbackHttpServer::IncomingRequest& req) {
    LoopbackHttpServer::OutgoingResponse resp;
    if (req.path == "/ofrep/v1/desktop/revoke") {
      resp.status_code = 200;
      resp.headers["Content-Type"] = "application/json";
      resp.body = R"({"revoked":true})";
      return resp;
    }
    if (req.path == "/ofrep/v1/evaluate/flags") {
      resp.status_code = 200;
      resp.headers["Content-Type"] = "application/json";
      resp.headers["ETag"] = "\"probe-v1\"";
      resp.body = R"({"flags":[
        {"key":"probe.bool","value":true,"variant":"on","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},
        {"key":"probe.str","value":"ram-only","variant":"v1","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},
        {"key":"probe.int","value":42,"variant":"n42","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},
        {"key":"probe.dbl","value":3.14,"variant":"pi","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},
        {"key":"probe.obj","value":{"disk":false},"variant":"zero","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_authenticated"}}
      ]})";
      return resp;
    }
    resp.status_code = 404;
    return resp;
  });

  ToggleDesktopConfig cfg;
  cfg.endpoint = server.BaseUrl();
  cfg.client_key = "tgl_client_dev_zerodiskprobe1234567";
  cfg.watcher_enabled = false;
  cfg.device_attributes = {{"appVersion", "1.0.0"}, {"os", "linux"}};

  Client client(cfg);
  if (!client.isValid()) {
    std::cerr << "Client init failed: " << client.lastError().toStdString() << "\n";
    return 1;
  }

  // 1. Anonymous pre-login fetch & evaluations.
  if (!client.refreshSync()) {
    std::cerr << "Pre-login refreshSync failed\n";
    return 2;
  }
  QCoreApplication::processEvents();

  if (!client.boolValue(QStringLiteral("probe.bool"), false) ||
      client.stringValue(QStringLiteral("probe.str")) != QStringLiteral("ram-only") ||
      client.intValue(QStringLiteral("probe.int")) != 42 ||
      client.doubleValue(QStringLiteral("probe.dbl")) < 3.0) {
    std::cerr << "Typed flag evaluation mismatch\n";
    return 3;
  }

  // 2. Mode B signed context token + context update + authenticated fetch.
  const QByteArray hdr = QByteArray(R"({"alg":"HS256","typ":"toggle-desktop-ctx+jwt"})")
                             .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
  const QByteArray pay = QByteArray(R"({"sub":"probe-user","exp":4102444800})")
                             .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
  client.setAccessToken(QString::fromLatin1(hdr + "." + pay + ".sig"));

  QVariantMap ctx;
  ctx.insert(QStringLiteral("locale"), QStringLiteral("en-US"));
  client.setContext(ctx);

  if (!client.refreshSync()) {
    std::cerr << "Authenticated refreshSync failed\n";
    return 4;
  }
  QCoreApplication::processEvents();

  const QJsonObject obj = client.jsonObjectValue(QStringLiteral("probe.obj"));
  if (obj.value(QStringLiteral("disk")).toBool(true) != false) {
    std::cerr << "JSON object flag mismatch\n";
    return 5;
  }

  // 3. Logout wipes volatile RAM and stops cleanly.
  client.clearSession(true);
  QCoreApplication::processEvents();
  client.stop();
  server.Stop();
  return 0;
}
