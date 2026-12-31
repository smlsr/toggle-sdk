// SPDX-License-Identifier: MIT
#include "MainWindow.hpp"

#include <QJsonObject>
#include <QVBoxLayout>
#include <QWidget>

MainWindow::MainWindow(toggle::qt::Client* flags, QWidget* parent)
    : QMainWindow(parent), flags_(flags) {
  setWindowTitle(QStringLiteral("Toggle Qt Desktop Example"));
  resize(520, 300);

  auto* central = new QWidget(this);
  auto* layout = new QVBoxLayout(central);

  stateLabel_ = new QLabel(central);
  bannerLabel_ = new QLabel(central);
  copilotLabel_ = new QLabel(central);
  lastEventLabel_ = new QLabel(QStringLiteral("Last event: initialized"), central);

  refreshButton_ = new QPushButton(QStringLiteral("Refresh Flags Now"), central);
  signOutButton_ = new QPushButton(QStringLiteral("Sign Out (Clear Session RAM)"), central);

  versionFooterLabel_ = new QLabel(central);
  versionFooterLabel_->setObjectName(QStringLiteral("app-version-footer"));

  layout->addWidget(stateLabel_);
  layout->addWidget(bannerLabel_);
  layout->addWidget(copilotLabel_);
  layout->addWidget(lastEventLabel_);
  layout->addWidget(refreshButton_);
  layout->addWidget(signOutButton_);
  layout->addStretch(1);
  layout->addWidget(versionFooterLabel_);
  setCentralWidget(central);

  if (flags_) {
    QObject::connect(flags_, &toggle::qt::Client::flagsUpdated, this,
                     &MainWindow::refreshUiFromFlags);
    QObject::connect(flags_, &toggle::qt::Client::flagChanged, this, &MainWindow::onFlagChanged);
    QObject::connect(flags_, &toggle::qt::Client::stateChanged, this, &MainWindow::onStateChanged);
    QObject::connect(flags_, &toggle::qt::Client::authenticatedChanged, this,
                     [this](bool) { refreshUiFromFlags(); });
    QObject::connect(flags_, &toggle::qt::Client::errorOccurred, this,
                     &MainWindow::onErrorOccurred);
    QObject::connect(refreshButton_, &QPushButton::clicked, flags_,
                     &toggle::qt::Client::refreshNow);
    QObject::connect(signOutButton_, &QPushButton::clicked, flags_,
                     [this]() { flags_->clearSession(true); });
  }

  refreshUiFromFlags();
}

QString MainWindow::bannerText() const { return bannerLabel_->text(); }

QString MainWindow::footerVersionText() const { return versionFooterLabel_->text(); }

void MainWindow::refreshUiFromFlags() {
  if (!flags_) return;

  const bool copilot = flags_->boolValue(QStringLiteral("agent.copilot.enabled"), false);
  const QString banner = flags_->stringValue(
      QStringLiteral("desktop.welcome.banner"), QStringLiteral("Standard Desktop Mode"));
  const qint64 maxTabs = flags_->intValue(QStringLiteral("desktop.tabs.max"), 10);
  const QJsonObject theme = flags_->jsonObjectValue(QStringLiteral("desktop.theme.config"));
  const QString accent = theme.value(QStringLiteral("accent")).toString(QStringLiteral("#2563eb"));

  stateLabel_->setText(
      QStringLiteral("State: %1 | Authenticated: %2 | Revision: %3")
          .arg(flags_->stateString(),
               flags_->isAuthenticated() ? QStringLiteral("yes") : QStringLiteral("no"))
          .arg(flags_->revision()));
  bannerLabel_->setText(QStringLiteral("Banner: %1 (accent %2)").arg(banner, accent));
  copilotLabel_->setText(QStringLiteral("AI Copilot: %1 | Max Tabs: %2")
                             .arg(copilot ? QStringLiteral("ENABLED") : QStringLiteral("disabled"))
                             .arg(maxTabs));
  versionFooterLabel_->setText(QStringLiteral("Toggle Qt SDK v%1").arg(flags_->version()));
}

void MainWindow::onFlagChanged(const QString& flagKey) {
  lastEventLabel_->setText(QStringLiteral("Last flag change: %1").arg(flagKey));
}

void MainWindow::onStateChanged(const QString& state) {
  lastEventLabel_->setText(QStringLiteral("SDK state changed: %1").arg(state));
  refreshUiFromFlags();
}

void MainWindow::onErrorOccurred(const QString& errorCode, const QString& message) {
  lastEventLabel_->setText(QStringLiteral("SDK error [%1]: %2").arg(errorCode, message));
}
