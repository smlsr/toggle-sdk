// SPDX-License-Identifier: MIT
#pragma once

#include <QLabel>
#include <QMainWindow>
#include <QPushButton>

#include "toggle/qt/client.hpp"

class MainWindow final : public QMainWindow {
  Q_OBJECT

 public:
  explicit MainWindow(toggle::qt::Client* flags, QWidget* parent = nullptr);

  [[nodiscard]] QString bannerText() const;
  [[nodiscard]] QString footerVersionText() const;

 private slots:
  void refreshUiFromFlags();
  void onFlagChanged(const QString& flagKey);
  void onStateChanged(const QString& state);
  void onErrorOccurred(const QString& errorCode, const QString& message);

 private:
  toggle::qt::Client* flags_ = nullptr;
  QLabel* stateLabel_ = nullptr;
  QLabel* bannerLabel_ = nullptr;
  QLabel* copilotLabel_ = nullptr;
  QLabel* lastEventLabel_ = nullptr;
  QLabel* versionFooterLabel_ = nullptr;
  QPushButton* refreshButton_ = nullptr;
  QPushButton* signOutButton_ = nullptr;
};
