// SPDX-License-Identifier: MIT
#pragma once

#include <QMetaObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QVariant>
#include <functional>
#include <memory>

#include "toggle/client.hpp"
#include "toggle/config.hpp"
#include "toggle/transport.hpp"

namespace toggle::qt {

// Marshals Toggle SDK callbacks safely onto the thread owning `target` (typically the Qt GUI
// main thread) using Qt::QueuedConnection. Safely drops tasks if `target` was already destroyed.
class QtCallbackDispatcher final : public ICallbackDispatcher {
 public:
  explicit QtCallbackDispatcher(QObject* target) noexcept : target_(target) {}

  void Post(std::function<void()> task) override {
    if (!task) {
      return;
    }
    QPointer<QObject> guard = target_;
    if (guard.isNull()) {
      return;
    }
    QMetaObject::invokeMethod(
        guard.data(),
        [guard, fn = std::move(task)]() {
          if (!guard.isNull()) {
            fn();
          }
        },
        Qt::QueuedConnection);
  }

 private:
  QPointer<QObject> target_;
};

// QObject signal bridge that exposes ToggleDesktopClient events as native Qt signals
// (flagChanged, snapshotUpdated, stateChanged) for direct QObject::connect() / QML binding.
class QtSignalBridge : public QObject {
  Q_OBJECT

 public:
  explicit QtSignalBridge(ToggleDesktopClient& client, QObject* parent = nullptr);
  ~QtSignalBridge() override;

 signals:
  void flagChanged(const QString& key, const QVariant& newValue, const QString& variant,
                   const QString& reason);
  void snapshotUpdated(quint64 identityGeneration, bool authenticated, int flagCount,
                       const QString& etag);
  void stateChanged(int oldState, int newState);

 private:
  static QVariant ToQVariant(const FlagValue& value);

  SubscriptionHandle flag_sub_;
  SubscriptionHandle snapshot_sub_;
  SubscriptionHandle state_sub_;
};

// QtNetwork-backed implementation of IHttpTransport using QNetworkAccessManager.
// Creates a thread-local QNetworkAccessManager and QEventLoop per Send() call so it can
// run safely on Toggle's background worker thread without blocking the Qt GUI event loop.
class QtNetworkTransport final : public IHttpTransport {
 public:
  QtNetworkTransport() = default;
  ~QtNetworkTransport() override = default;

  HttpResponse Send(const HttpRequest& request) override;
};

}  // namespace toggle::qt
