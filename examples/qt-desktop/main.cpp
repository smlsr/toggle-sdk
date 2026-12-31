// SPDX-License-Identifier: MIT
#include <QApplication>
#include <QCoreApplication>
#include <QString>
#include <cstdlib>
#include <iostream>

#include "MainWindow.hpp"
#include "toggle/qt/client.hpp"

namespace {

std::string EnvOr(const char* name, const char* fallback = "") {
  const char* v = std::getenv(name);
  return (v && *v) ? std::string(v) : std::string(fallback);
}

}  // namespace

int main(int argc, char* argv[]) {
  QApplication app(argc, argv);

  bool smokeTest = false;
  for (int i = 1; i < argc; ++i) {
    if (QString::fromLocal8Bit(argv[i]) == QStringLiteral("--smoke-test")) {
      smokeTest = true;
    }
  }

  toggle::ToggleDesktopConfig cfg;
  cfg.endpoint = smokeTest ? "disabled" : EnvOr("TOGGLE_ENDPOINT", "disabled");
  cfg.client_key = EnvOr("TOGGLE_CLIENT_KEY", "");
  cfg.service_name = "toggle-qt-desktop-example";
  cfg.watcher_enabled = false;
  cfg.device_attributes = {
      {"appVersion", "1.0.0"},
      {"os", "desktop"},
      {"releaseChannel", "stable"},
  };

  auto* flags = new toggle::qt::Client(cfg, &app);
  if (!flags->isValid()) {
    std::cerr << "Failed to initialize Toggle Qt client: "
              << flags->lastError().toStdString() << "\n";
    return 1;
  }

  // Optional QML singleton registration when compiled with Qt6::Qml / Qt5::Qml.
  (void)toggle::qt::RegisterQmlSingleton("Toggle.Flags", 1, 0, "ToggleFlags", flags);

  MainWindow window(flags);

  if (smokeTest) {
    QVariantMap demoFlags;
    demoFlags.insert(QStringLiteral("agent.copilot.enabled"), true);
    demoFlags.insert(QStringLiteral("desktop.welcome.banner"),
                     QStringLiteral("Headless Qt Smoke Verified"));
    flags->setOfflineFlags(demoFlags);
    QCoreApplication::processEvents();

    if (!window.bannerText().contains(QStringLiteral("Headless Qt Smoke Verified")) ||
        !window.footerVersionText().contains(flags->version())) {
      std::cerr << "Smoke test UI assertion failed\n";
      return 2;
    }
    std::cout << "PASS: toggle_qt_desktop_example smoke test succeeded (Toggle Qt SDK v"
              << flags->version().toStdString() << ")\n";
    return 0;
  }

  const std::string token = EnvOr("TOGGLE_ACCESS_TOKEN", "");
  if (!token.empty()) {
    flags->setAccessToken(QString::fromStdString(token));
  }

  flags->start();
  window.show();
  const int rc = app.exec();
  flags->stop();
  return rc;
}
