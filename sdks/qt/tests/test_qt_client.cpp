// SPDX-License-Identifier: MIT
#include <QCoreApplication>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QThread>
#include <QtTest/QtTest>
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if defined(TOGGLE_QT_TEST_HAS_QML)
#include <QQmlComponent>
#include <QQmlEngine>
#endif

#include "mock_ofrep_server.hpp"
#include "toggle/qt/client.hpp"
#include "toggle/testing/mock_client.hpp"

using toggle::ErrorCode;
using toggle::ToggleDesktopConfig;
using toggle::qt::Client;
using toggle::qt::HasQmlSupport;
using toggle::qt::RegisterQmlSingleton;
using toggle::test_support::LoopbackHttpServer;
using toggle::testing::InMemoryMockClient;

namespace {

// Builds a synthetic compact JWT with the given protected header and payload JSON for unit tests.
QString MakeFakeJwt(const QByteArray& headerJson, const QByteArray& payloadJson) {
  const QByteArray h = headerJson.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
  const QByteArray p = payloadJson.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
  return QString::fromLatin1(h + "." + p + ".signature");
}

// RAII thread wrapper so QVERIFY early returns never terminate the test process.
struct ScopedThread {
  std::thread t;
  explicit ScopedThread(std::thread thread) : t(std::move(thread)) {}
  ~ScopedThread() {
    if (t.joinable()) {
      t.join();
    }
  }
  void join() {
    if (t.joinable()) {
      t.join();
    }
  }
};

}  // namespace

class ToggleQtClientTest : public QObject {
  Q_OBJECT

 private slots:
  void testVersionMatchesFiveComponentStandard() {
    auto client = Client::createOfflineForTesting();
    QVERIFY(client->isValid());
    const QString ver = client->version();
    const QRegularExpression re(QStringLiteral(R"(^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\.[0-9a-f]{7}$)"));
    QVERIFY2(re.match(ver).hasMatch(), qPrintable(QStringLiteral("Unexpected version: %1").arg(ver)));
  }

  void testOfflineTypedEvaluationsAndSignalSpy() {
    auto client = Client::createOfflineForTesting();
    QVERIFY(client->isValid());
    QCOMPARE(client->stateString(), QStringLiteral("off"));
    QVERIFY(client->isReady());
    QCOMPARE(client->revision(), 0);

    // Safe defaults before any override.
    QCOMPARE(client->boolValue(QStringLiteral("ui.dark_mode"), false), false);
    QCOMPARE(client->stringValue(QStringLiteral("ui.theme"), QStringLiteral("light")),
             QStringLiteral("light"));
    QCOMPARE(client->intValue(QStringLiteral("limits.max_tabs"), 8), static_cast<qint64>(8));
    QCOMPARE(client->doubleValue(QStringLiteral("audio.gain"), 0.75), 0.75);
    QJsonObject fallbackObj;
    fallbackObj.insert(QStringLiteral("mode"), QStringLiteral("compact"));
    QCOMPARE(client->jsonObjectValue(QStringLiteral("layout.config"), fallbackObj), fallbackObj);

    QSignalSpy updatedSpy(client.get(), &Client::flagsUpdated);
    QSignalSpy flagSpy(client.get(), &Client::flagChanged);

    QJsonObject customLayout;
    customLayout.insert(QStringLiteral("mode"), QStringLiteral("expanded"));
    customLayout.insert(QStringLiteral("columns"), 3);

    QVariantMap overrides;
    overrides.insert(QStringLiteral("ui.dark_mode"), true);
    overrides.insert(QStringLiteral("ui.theme"), QStringLiteral("nord"));
    overrides.insert(QStringLiteral("limits.max_tabs"), QVariant::fromValue<qint64>(24));
    overrides.insert(QStringLiteral("audio.gain"), 1.25);
    overrides.insert(QStringLiteral("layout.config"), customLayout);
    client->setOfflineFlags(overrides);

    QCOMPARE(updatedSpy.count(), 1);
    QCOMPARE(flagSpy.count(), 5);
    QCOMPARE(client->revision(), 1);

    QCOMPARE(client->boolValue(QStringLiteral("ui.dark_mode"), false), true);
    QCOMPARE(client->stringValue(QStringLiteral("ui.theme"), QStringLiteral("light")),
             QStringLiteral("nord"));
    QCOMPARE(client->intValue(QStringLiteral("limits.max_tabs"), 8), static_cast<qint64>(24));
    QCOMPARE(client->doubleValue(QStringLiteral("audio.gain"), 0.75), 1.25);
    QCOMPARE(client->jsonObjectValue(QStringLiteral("layout.config"), fallbackObj)
                 .value(QStringLiteral("mode"))
                 .toString(),
             QStringLiteral("expanded"));
    QCOMPARE(client->variantValue(QStringLiteral("ui.theme"), QStringLiteral("x")).toString(),
             QStringLiteral("nord"));

    // Type mismatch must fail safe to the caller's compiled-in default, including evaluateDetails()
    // and default-constructed QString() defaults (which report isNull()==true on Qt 5).
    QCOMPARE(client->boolValue(QStringLiteral("ui.theme"), true), true);
    QCOMPARE(client->intValue(QStringLiteral("ui.theme"), 42), static_cast<qint64>(42));
    const QVariantMap mismatchDetails = client->evaluateDetails(QStringLiteral("ui.theme"), false);
    QCOMPARE(mismatchDetails.value(QStringLiteral("value")).toBool(), false);
    QCOMPARE(mismatchDetails.value(QStringLiteral("reason")).toString(), QStringLiteral("ERROR"));
    QCOMPARE(mismatchDetails.value(QStringLiteral("errorCode")).toString(),
             QStringLiteral("TYPE_MISMATCH"));
    const QVariantMap nullStrMismatch =
        client->evaluateDetails(QStringLiteral("ui.dark_mode"), QVariant(QString()));
    QCOMPARE(nullStrMismatch.value(QStringLiteral("reason")).toString(), QStringLiteral("ERROR"));
    QCOMPARE(nullStrMismatch.value(QStringLiteral("errorCode")).toString(),
             QStringLiteral("TYPE_MISMATCH"));

    // Detailed evaluation map.
    const QVariantMap details = client->evaluateDetails(QStringLiteral("ui.dark_mode"), false);
    QCOMPARE(details.value(QStringLiteral("flagKey")).toString(), QStringLiteral("ui.dark_mode"));
    QCOMPARE(details.value(QStringLiteral("value")).toBool(), true);
    QCOMPARE(details.value(QStringLiteral("variant")).toString(), QStringLiteral("override"));
    QCOMPARE(details.value(QStringLiteral("reason")).toString(), QStringLiteral("STATIC"));
    QCOMPARE(details.value(QStringLiteral("errorCode")).toString(), QStringLiteral("OK"));

    // Clear overrides restores defaults and bumps revision.
    client->clearOfflineFlags();
    QCOMPARE(client->revision(), 2);
    QCOMPARE(client->boolValue(QStringLiteral("ui.dark_mode"), false), false);
  }

  void testForbiddenServerKeyFailsClosed() {
    ToggleDesktopConfig cfg;
    cfg.endpoint = "https://flags.example.com";
    cfg.client_key = "tgl_sdk_prod_secret_never_embed_in_desktop";
    cfg.watcher_enabled = false;

    Client client(cfg);
    QVERIFY(!client.isValid());
    QCOMPARE(client.lastErrorCode(), ErrorCode::ForbiddenServerKey);
    QVERIFY(!client.lastError().isEmpty());

    QSignalSpy errSpy(&client, &Client::errorOccurred);
    QVERIFY(errSpy.wait(1000) || errSpy.count() >= 1);
    QCOMPARE(errSpy.at(0).at(0).toString(), QStringLiteral("FORBIDDEN_SERVER_KEY"));
    QCOMPARE(client.boolValue(QStringLiteral("any.flag"), true), true);

    // Also verify tgl_srv_* server keys are rejected client-side.
    ToggleDesktopConfig srvCfg;
    srvCfg.endpoint = "https://flags.example.com";
    srvCfg.client_key = "tgl_srv_prod_secret_never_embed_in_desktop";
    srvCfg.watcher_enabled = false;
    auto srvRes = Client::create(srvCfg);
    QVERIFY(!srvRes.Ok());
    QCOMPARE(srvRes.code, ErrorCode::ForbiddenServerKey);
  }

  void testInjectedMockClientEvaluations() {
    auto mock = std::make_shared<InMemoryMockClient>();
    mock->SetGlobalString("desktop.region", "us-east", "east");
    mock->SetGlobalInt64("desktop.retry.max", 5, "five");
    mock->SetGlobalDouble("desktop.audio.threshold", 0.42, "mid");
    mock->SetGlobalJson("desktop.theme.tokens", nlohmann::json{{"accent", "#2563eb"}, {"radius", 8}});
    mock->SetAuthenticatedBool("desktop.ai.copilot", true, "enabled");

    Client client(mock);
    QVERIFY(client.isValid());
    QCOMPARE(client.boolValue(QStringLiteral("desktop.ai.copilot"), false), false);

    mock->SimulateLogin();
    QVERIFY(client.isAuthenticated());
    QCOMPARE(client.boolValue(QStringLiteral("desktop.ai.copilot"), false), true);
    QCOMPARE(client.stringValue(QStringLiteral("desktop.region"), QStringLiteral("us-west")),
             QStringLiteral("us-east"));
    QCOMPARE(client.intValue(QStringLiteral("desktop.retry.max"), 1), static_cast<qint64>(5));
    QCOMPARE(client.doubleValue(QStringLiteral("desktop.audio.threshold"), 0.1), 0.42);
    const QJsonObject tokens = client.jsonObjectValue(QStringLiteral("desktop.theme.tokens"));
    QCOMPARE(tokens.value(QStringLiteral("accent")).toString(), QStringLiteral("#2563eb"));
    QCOMPARE(tokens.value(QStringLiteral("radius")).toInt(), 8);

    const QVariantMap details =
        client.evaluateDetails(QStringLiteral("desktop.ai.copilot"), false);
    QCOMPARE(details.value(QStringLiteral("reason")).toString(), QStringLiteral("TARGETING_MATCH"));
    QCOMPARE(details.value(QStringLiteral("variant")).toString(), QStringLiteral("enabled"));

    // clearSession() on an injected mock client updates isAuthenticated() consistently,
    // and subsequent SimulateLogout() -> SimulateLogin() supersedes the override cleanly.
    QSignalSpy mockAuthSpy(&client, &Client::authenticatedChanged);
    client.clearSession(false);
    QVERIFY(mockAuthSpy.wait(1000) || mockAuthSpy.count() >= 1);
    QVERIFY(!client.isAuthenticated());

    mock->SimulateLogout();
    QVERIFY(!client.isAuthenticated());
    QCOMPARE(client.boolValue(QStringLiteral("desktop.ai.copilot"), false), false);

    mock->SimulateLogin();
    mock->SetAuthenticatedBool("desktop.ai.copilot", true, "enabled");
    QVERIFY(client.isAuthenticated());
    QCOMPARE(client.boolValue(QStringLiteral("desktop.ai.copilot"), false), true);
    mock->SimulateLogout();
    QVERIFY(!client.isAuthenticated());
  }

  void testWorkerThreadSignalsMarshalToMainThreadAndAuthLifecycle() {
    std::mutex reqMu;
    std::vector<LoopbackHttpServer::IncomingRequest> requests;
    std::atomic<bool> revokeSeen{false};
    std::atomic<bool> sawSourceHeader{false};

    LoopbackHttpServer server([&](const LoopbackHttpServer::IncomingRequest& req) {
      {
        std::lock_guard<std::mutex> lock(reqMu);
        requests.push_back(req);
      }
      if (req.headers.count("x-toggle-source-name") > 0 &&
          req.headers.at("x-toggle-source-name") == "qt-agent-workspace" &&
          req.headers.count("x-toggle-service") > 0 &&
          req.headers.at("x-toggle-service") == "qt-agent-workspace") {
        sawSourceHeader.store(true);
      }
      LoopbackHttpServer::OutgoingResponse resp;
      if (req.path == "/ofrep/v1/desktop/revoke") {
        revokeSeen.store(true);
        resp.status_code = 200;
        resp.headers["Content-Type"] = "application/json";
        resp.body = R"({"revoked":true})";
        return resp;
      }
      if (req.path == "/ofrep/v1/evaluate/flags") {
        resp.status_code = 200;
        resp.headers["Content-Type"] = "application/json";
        const bool hasCtxToken = req.headers.count("x-toggle-context-token") > 0;
        const bool hasBearer = req.headers.count("authorization") > 0;
        if (hasCtxToken) {
          resp.headers["ETag"] = "\"auth-mode-b\"";
          resp.body = R"({"flags":[
            {"key":"global.banner","value":"welcome","variant":"v1","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},
            {"key":"agent.copilot","value":true,"variant":"on","reason":"TARGETING_MATCH","metadata":{"toggle.clientVisibility":"client_authenticated"}},
            {"key":"agent.layout","value":{"pane":"split","width":420},"variant":"split","reason":"TARGETING_MATCH","metadata":{"toggle.clientVisibility":"client_authenticated"}}
          ]})";
        } else if (hasBearer) {
          resp.headers["ETag"] = "\"auth-mode-a\"";
          resp.body = R"({"flags":[
            {"key":"global.banner","value":"welcome","variant":"v1","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}},
            {"key":"agent.copilot","value":false,"variant":"off","reason":"TARGETING_MATCH","metadata":{"toggle.clientVisibility":"client_authenticated"}}
          ]})";
        } else {
          resp.headers["ETag"] = "\"pre-login\"";
          resp.body = R"({"flags":[
            {"key":"global.banner","value":"welcome","variant":"v1","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}}
          ]})";
        }
        return resp;
      }
      resp.status_code = 404;
      return resp;
    });

    ToggleDesktopConfig cfg;
    cfg.endpoint = server.BaseUrl();
    cfg.client_key = "tgl_client_dev_qtclienttest12345678";
    cfg.source_name = "qt-agent-workspace";
    cfg.watcher_enabled = false;
    cfg.poll_interval = std::chrono::milliseconds(60000);
    cfg.device_attributes = {{"appVersion", "2.4.0"}, {"os", "linux"}};

    auto created = Client::create(cfg);
    QVERIFY(created.Ok());
    Client& client = *created.value;
    QVERIFY(client.isValid());

    QThread* mainThread = QCoreApplication::instance()->thread();
    QVERIFY(client.thread() == mainThread);

    std::atomic<bool> allSlotsOnMainThread{true};
    std::atomic<int> slotCalls{0};
    std::atomic<int> rawCallbackCount{0};
    auto rawSub = client.rawClient()->SubscribeSnapshotUpdated(
        [&](const toggle::SnapshotUpdatedEvent&) {
          rawCallbackCount.fetch_add(1);
          if (QThread::currentThread() != mainThread) {
            allSlotsOnMainThread.store(false);
          }
        });
    QObject::connect(&client, &Client::flagsUpdated, &client, [&]() {
      slotCalls.fetch_add(1);
      if (QThread::currentThread() != mainThread) {
        allSlotsOnMainThread.store(false);
      }
    });
    QObject::connect(&client, &Client::flagChanged, &client, [&](const QString&) {
      if (QThread::currentThread() != mainThread) {
        allSlotsOnMainThread.store(false);
      }
    });

    QSignalSpy updatedSpy(&client, &Client::flagsUpdated);
    QSignalSpy authSpy(&client, &Client::authenticatedChanged);

    // 1. Pre-login poll executed from a background worker thread.
    std::atomic<bool> syncOk{false};
    ScopedThread bg1(std::thread([&]() { syncOk.store(client.refreshSync()); }));
    QVERIFY(updatedSpy.wait(3000));
    bg1.join();
    QCoreApplication::processEvents();
    QVERIFY(sawSourceHeader.load());

    QVERIFY(syncOk.load());
    QVERIFY(allSlotsOnMainThread.load());
    QVERIFY(slotCalls.load() >= 1);
    QVERIFY(rawCallbackCount.load() >= 1);
    QCOMPARE(client.stateString(), QStringLiteral("ready"));
    QCOMPARE(client.stringValue(QStringLiteral("global.banner"), QStringLiteral("none")),
             QStringLiteral("welcome"));
    QCOMPARE(client.boolValue(QStringLiteral("agent.copilot"), false), false);
    QVERIFY(!client.isAuthenticated());

    // 2. Mode B signed context token (auto-detected via typ == "toggle-desktop-ctx+jwt").
    const QString modeBToken = MakeFakeJwt(
        R"({"alg":"HS256","typ":"toggle-desktop-ctx+jwt","kid":"k1"})",
        R"({"sub":"u-1","tenant":"acme","exp":4102444800})");
    client.setAccessToken(modeBToken);
    QVERIFY(client.isAuthenticated());

    // Update non-identity context and ensure reserved keys are stripped.
    QVariantMap ctx;
    ctx.insert(QStringLiteral("locale"), QStringLiteral("en-US"));
    ctx.insert(QStringLiteral("releaseChannel"), QStringLiteral("beta"));
    ctx.insert(QStringLiteral("toggle.spoof"), QStringLiteral("denied"));
    client.setContext(ctx);
    QVERIFY(!client.context().contains(QStringLiteral("toggle.spoof")));
    QCOMPARE(client.context().value(QStringLiteral("locale")).toString(), QStringLiteral("en-US"));

    const int beforeModeB = updatedSpy.count();
    ScopedThread bg2(std::thread([&]() { syncOk.store(client.refreshSync()); }));
    QVERIFY(updatedSpy.wait(3000) || updatedSpy.count() > beforeModeB);
    bg2.join();
    QCoreApplication::processEvents();

    QVERIFY(syncOk.load());
    QVERIFY(allSlotsOnMainThread.load());
    QCOMPARE(client.boolValue(QStringLiteral("agent.copilot"), false), true);
    const QJsonObject layout = client.jsonObjectValue(QStringLiteral("agent.layout"));
    QCOMPARE(layout.value(QStringLiteral("pane")).toString(), QStringLiteral("split"));
    QCOMPARE(layout.value(QStringLiteral("width")).toInt(), 420);

    // 2b. Proactive token renewal for the SAME principal (rotated exp/jti only) MUST keep
    // live client_authenticated flags seamlessly active without flickering off.
    const QString renewedModeBToken = MakeFakeJwt(
        R"({"alg":"HS256","typ":"toggle-desktop-ctx+jwt","kid":"k1"})",
        R"({"sub":"u-1","tenant":"acme","jti":"jti-2","exp":4102448400})");
    client.setAccessToken(renewedModeBToken);
    QCOMPARE(client.boolValue(QStringLiteral("agent.copilot"), false), true);

    // 3. Mode A OIDC Bearer JWT (auto-detected via typ == "JWT").
    // Switching identity/mode immediately drops prior user's client_authenticated flags BEFORE polling!
    const QString modeAToken = MakeFakeJwt(
        R"({"alg":"RS256","typ":"JWT","kid":"idp-1"})",
        R"({"sub":"u-1","email":"agent@acme.com","exp":4102444800})");
    client.setAccessToken(modeAToken);
    QCOMPARE(client.boolValue(QStringLiteral("agent.copilot"), false), false);
    const int beforeModeA = updatedSpy.count();
    ScopedThread bg3(std::thread([&]() { syncOk.store(client.refreshSync()); }));
    QVERIFY(updatedSpy.wait(3000) || updatedSpy.count() > beforeModeA);
    bg3.join();
    QCoreApplication::processEvents();

    QVERIFY(syncOk.load());
    QCOMPARE(client.boolValue(QStringLiteral("agent.copilot"), true), false);

    // 4. Logout clears session, revokes asynchronously, wipes context on wire, and drops auth flags.
    const int beforeLogout = updatedSpy.count();
    client.clearSession(true);
    QCoreApplication::processEvents();
    if (updatedSpy.count() <= beforeLogout) {
      QVERIFY(updatedSpy.wait(2000));
    }
    QVERIFY(QTest::qWaitFor([&]() { return revokeSeen.load(); }, 3000));
    QVERIFY(!client.isAuthenticated());
    QVERIFY(client.context().isEmpty());
    QCOMPARE(client.stringValue(QStringLiteral("global.banner"), QStringLiteral("none")),
             QStringLiteral("welcome"));
    QCOMPARE(client.boolValue(QStringLiteral("agent.copilot"), false), false);
    QVERIFY(authSpy.count() >= 2);
    QCOMPARE(authSpy.last().at(0).toBool(), false);

    // Verify a post-logout poll does NOT send prior session's locale/releaseChannel attributes.
    ScopedThread bg4(std::thread([&]() { syncOk.store(client.refreshSync()); }));
    bg4.join();
    QCoreApplication::processEvents();
    {
      std::lock_guard<std::mutex> lock(reqMu);
      QVERIFY(!requests.empty());
      std::string lastEvalBody;
      for (auto it = requests.rbegin(); it != requests.rend(); ++it) {
        if (it->path == "/ofrep/v1/evaluate/flags") {
          lastEvalBody = it->body;
          break;
        }
      }
      QVERIFY(!lastEvalBody.empty());
      QVERIFY(lastEvalBody.find("en-US") == std::string::npos);
      QVERIFY(lastEvalBody.find("releaseChannel") == std::string::npos);
    }

    rawSub.Reset();
    server.Stop();
  }

  void testHttp401EmitsErrorOccurredAndRevertsToGlobal() {
    std::atomic<int> callCount{0};
    LoopbackHttpServer server([&](const LoopbackHttpServer::IncomingRequest& req) {
      LoopbackHttpServer::OutgoingResponse resp;
      if (req.path == "/ofrep/v1/evaluate/flags") {
        const int n = callCount.fetch_add(1);
        if (n == 0) {
          resp.status_code = 200;
          resp.headers["Content-Type"] = "application/json";
          resp.body = R"({"flags":[{"key":"global.ready","value":true,"variant":"on","reason":"STATIC","metadata":{"toggle.clientVisibility":"client_global"}}]})";
        } else {
          resp.status_code = 401;
          resp.headers["Content-Type"] = "application/json";
          resp.body = R"({"error":"token_expired"})";
        }
        return resp;
      }
      resp.status_code = 404;
      return resp;
    });

    ToggleDesktopConfig cfg;
    cfg.endpoint = server.BaseUrl();
    cfg.client_key = "tgl_client_dev_qt401test12345678901";
    cfg.watcher_enabled = false;

    Client client(cfg);
    QSignalSpy errSpy(&client, &Client::errorOccurred);
    QSignalSpy authSpy(&client, &Client::authenticatedChanged);

    QVERIFY(client.refreshSync());
    QCoreApplication::processEvents();
    QCOMPARE(client.boolValue(QStringLiteral("global.ready"), false), true);

    client.setContextToken(MakeFakeJwt(
        R"({"alg":"HS256","typ":"toggle-desktop-ctx+jwt"})",
        R"({"sub":"u-expired","exp":1700000000})"));
    QCoreApplication::processEvents();
    QVERIFY(client.isAuthenticated());

    QVERIFY(!client.refreshSync());
    QVERIFY(errSpy.wait(2000) || errSpy.count() >= 1);
    QCOMPARE(errSpy.at(0).at(0).toString(), QStringLiteral("UNAUTHORIZED"));
    QVERIFY(!client.isAuthenticated());
    QCOMPARE(client.stateString(), QStringLiteral("degraded"));
    QCOMPARE(client.boolValue(QStringLiteral("global.ready"), false), true);
    QVERIFY(authSpy.count() >= 2);
    QCOMPARE(authSpy.last().at(0).toBool(), false);

    server.Stop();
  }

#if defined(TOGGLE_QT_TEST_HAS_QML)
  void testQmlSingletonReactiveRevisionBinding() {
    if (!HasQmlSupport()) {
      QSKIP("Toggle::toggle_qt built without QML support or Qt < 5.14");
    }
    auto client = Client::createOfflineForTesting();
    QVERIFY(RegisterQmlSingleton("Toggle.Flags", 1, 0, "ToggleFlags", client.get()));
    qmlRegisterType<QObject>("Toggle.Test", 1, 0, "TestObject");

    QQmlEngine engine;
    QQmlComponent component(&engine);
    component.setData(
        R"(
          import Toggle.Test 1.0
          import Toggle.Flags 1.0
          TestObject {
            readonly property int rev: ToggleFlags.revision
            readonly property bool darkMode: ToggleFlags.revision >= 0 && ToggleFlags.boolValue("ui.dark_mode", false)
            readonly property string greeting: ToggleFlags.revision >= 0 ? ToggleFlags.stringValue("ui.greeting", "Hello") : ""
            readonly property string sdkVersion: ToggleFlags.version
          }
        )",
        QUrl(QStringLiteral("qrc:/test.qml")));

    QVERIFY2(!component.isError(), qPrintable(component.errorString()));
    std::unique_ptr<QObject> obj(component.create());
    QVERIFY(obj != nullptr);

    QCOMPARE(obj->property("darkMode").toBool(), false);
    QCOMPARE(obj->property("greeting").toString(), QStringLiteral("Hello"));
    QCOMPARE(obj->property("sdkVersion").toString(), client->version());

    // Flip flags in C++ and assert QML bindings reactively re-evaluate with zero polling!
    client->setOfflineFlag(QStringLiteral("ui.dark_mode"), true);
    client->setOfflineFlag(QStringLiteral("ui.greeting"), QStringLiteral("Welcome back"));

    QCOMPARE(obj->property("rev").toInt(), 2);
    QCOMPARE(obj->property("darkMode").toBool(), true);
    QCOMPARE(obj->property("greeting").toString(), QStringLiteral("Welcome back"));
  }
#endif
};

QTEST_MAIN(ToggleQtClientTest)
#include "test_qt_client.moc"
