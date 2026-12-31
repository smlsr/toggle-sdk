// SPDX-License-Identifier: MIT
#include <gtest/gtest.h>

#include <QCoreApplication>
#include <QEventLoop>
#include <QTimer>
#include <atomic>
#include <string>
#include <thread>

#include "mock_ofrep_server.hpp"
#include "toggle/qt_integration.hpp"

using namespace toggle;
using namespace toggle::qt;
using namespace toggle::test_support;

TEST(QtIntegrationTest, DispatcherAndSignalBridgeDeliverOnQtMainThreadWithQtNetworkTransport) {
  int argc = 1;
  char arg0[] = "toggle_qt_test";
  char* argv[] = {arg0, nullptr};
  QCoreApplication app(argc, argv);

  LoopbackHttpServer server([](const LoopbackHttpServer::IncomingRequest& req) {
    LoopbackHttpServer::OutgoingResponse resp;
    if (req.path == "/ofrep/v1/evaluate/flags") {
      resp.status_code = 200;
      resp.headers["Content-Type"] = "application/json";
      resp.headers["ETag"] = "\"qt-v1\"";
      resp.body =
          R"({"flags":[{"key":"qt.panel.enabled","value":true,"variant":"on","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}}]})";
    } else {
      resp.status_code = 404;
    }
    return resp;
  });

  QObject gui_receiver;
  const std::thread::id main_thread_id = std::this_thread::get_id();

  ToggleDesktopConfig cfg;
  cfg.endpoint = server.BaseUrl();
  cfg.client_key = "tgl_client_dev_qt1234567890abcdefgh";
  cfg.watcher_enabled = false;
  cfg.http_transport = std::make_shared<QtNetworkTransport>();
  cfg.callback_dispatcher = std::make_shared<QtCallbackDispatcher>(&gui_receiver);

  auto created = ToggleDesktopClient::Create(cfg);
  ASSERT_TRUE(created.Ok());
  auto& client = *created.value;

  std::atomic<bool> dispatcher_ran_on_main{false};
  auto sub = client.SubscribeFlagChanged("qt.panel.enabled", [&](const FlagChangeEvent& ev) {
    if (std::this_thread::get_id() == main_thread_id && ev.new_value.AsBool(false)) {
      dispatcher_ran_on_main.store(true);
    }
  });

  QtSignalBridge bridge(client);
  bool signal_received = false;
  QString received_key;
  QVariant received_val;
  QObject::connect(&bridge, &QtSignalBridge::flagChanged, &gui_receiver,
                   [&](const QString& key, const QVariant& val, const QString&, const QString&) {
                     signal_received = true;
                     received_key = key;
                     received_val = val;
                   });

  // Execute HTTP refresh on a worker thread (matching Toggle's production worker model)
  // while the Qt event loop runs on the main thread.
  ErrorCode poll_rc = ErrorCode::TransportError;
  std::thread worker([&]() { poll_rc = client.RefreshSync(); });

  QEventLoop loop;
  QTimer::singleShot(1500, &loop, &QEventLoop::quit);
  QObject::connect(&bridge, &QtSignalBridge::flagChanged, &loop, &QEventLoop::quit);
  loop.exec();

  worker.join();
  // Drain any remaining queued invocations.
  QCoreApplication::processEvents();

  EXPECT_EQ(poll_rc, ErrorCode::Ok);
  EXPECT_TRUE(client.GetBool("qt.panel.enabled", false));
  EXPECT_TRUE(dispatcher_ran_on_main.load());
  EXPECT_TRUE(signal_received);
  EXPECT_EQ(received_key.toStdString(), "qt.panel.enabled");
  EXPECT_TRUE(received_val.toBool());

  server.Stop();
}
