// SPDX-License-Identifier: MIT
#include "toggle/qt_integration.hpp"

#include <QByteArray>
#include <QEventLoop>
#include <QJsonDocument>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrl>

#include <algorithm>
#include <cctype>

namespace toggle::qt {

QtSignalBridge::QtSignalBridge(ToggleDesktopClient& client, QObject* parent) : QObject(parent) {
  QPointer<QtSignalBridge> self(this);

  flag_sub_ = client.SubscribeAnyFlagChanged([self](const FlagChangeEvent& ev) {
    if (self.isNull()) return;
    const QString key = QString::fromStdString(ev.key);
    const QVariant val = ToQVariant(ev.new_value);
    const QString variant = QString::fromStdString(ev.new_variant);
    const QString reason = QString::fromStdString(ev.reason);
    QMetaObject::invokeMethod(
        self.data(),
        [self, key, val, variant, reason]() {
          if (!self.isNull()) {
            emit self->flagChanged(key, val, variant, reason);
          }
        },
        Qt::QueuedConnection);
  });

  snapshot_sub_ = client.SubscribeSnapshotUpdated([self](const SnapshotUpdatedEvent& ev) {
    if (self.isNull()) return;
    const quint64 gen = static_cast<quint64>(ev.identity_generation);
    const bool auth = ev.authenticated;
    const int count = static_cast<int>(ev.flag_count);
    const QString etag = QString::fromStdString(ev.etag);
    QMetaObject::invokeMethod(
        self.data(),
        [self, gen, auth, count, etag]() {
          if (!self.isNull()) {
            emit self->snapshotUpdated(gen, auth, count, etag);
          }
        },
        Qt::QueuedConnection);
  });

  state_sub_ = client.SubscribeStateChanged([self](State old_s, State new_s) {
    if (self.isNull()) return;
    const int o = static_cast<int>(old_s);
    const int n = static_cast<int>(new_s);
    QMetaObject::invokeMethod(
        self.data(),
        [self, o, n]() {
          if (!self.isNull()) {
            emit self->stateChanged(o, n);
          }
        },
        Qt::QueuedConnection);
  });
}

QtSignalBridge::~QtSignalBridge() {
  flag_sub_.Reset();
  snapshot_sub_.Reset();
  state_sub_.Reset();
}

QVariant QtSignalBridge::ToQVariant(const FlagValue& value) {
  if (value.IsBool()) return QVariant(value.AsBool());
  if (value.IsInt64()) return QVariant::fromValue<qint64>(value.AsInt64());
  if (value.IsDouble()) return QVariant(value.AsDouble());
  if (value.IsString()) return QVariant(QString::fromStdString(value.AsString()));
  if (value.IsJson()) {
    const QByteArray raw = QByteArray::fromStdString(value.AsJson().dump());
    const QJsonDocument doc = QJsonDocument::fromJson(raw);
    return doc.toVariant();
  }
  return QVariant();
}

HttpResponse QtNetworkTransport::Send(const HttpRequest& request) {
  HttpResponse out;

  // Create manager & local event loop on the calling worker thread so GUI threads stay non-blocking.
  QNetworkAccessManager nam;
  QNetworkRequest qreq(QUrl(QString::fromStdString(request.url)));
#if QT_VERSION >= QT_VERSION_CHECK(5, 15, 0)
  qreq.setTransferTimeout(static_cast<int>(request.timeout.count()));
#endif
  qreq.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                    QNetworkRequest::ManualRedirectPolicy);

  for (const auto& [k, v] : request.headers) {
    qreq.setRawHeader(QByteArray::fromStdString(k), QByteArray::fromStdString(v));
  }

  const QByteArray payload(request.body.data(), static_cast<int>(request.body.size()));
  QNetworkReply* reply = nullptr;
  if (request.method == "POST") {
    reply = nam.post(qreq, payload);
  } else if (request.method == "GET") {
    reply = nam.get(qreq);
  } else {
    reply = nam.sendCustomRequest(qreq, QByteArray::fromStdString(request.method), payload);
  }

  QEventLoop loop;
  QTimer timer;
  timer.setSingleShot(true);
  bool timed_out = false;

  QObject::connect(&timer, &QTimer::timeout, &loop, [&]() {
    timed_out = true;
    reply->abort();
    loop.quit();
  });
  QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);

  timer.start(static_cast<int>(request.timeout.count()));
  loop.exec();
  timer.stop();

  const QVariant status_attr = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute);
  if (status_attr.isValid()) {
    out.status_code = status_attr.toInt();
  }

  if (timed_out) {
    out.status_code = 0;
    out.transport_error = "QtNetworkTransport request timed out";
  } else if (out.status_code == 0 && reply->error() != QNetworkReply::NoError) {
    out.transport_error = reply->errorString().toStdString();
  } else {
    for (const auto& pair : reply->rawHeaderPairs()) {
      std::string k = pair.first.toStdString();
      std::transform(k.begin(), k.end(), k.begin(),
                     [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      out.headers[std::move(k)] = pair.second.toStdString();
    }
    const QByteArray body = reply->readAll();
    out.body.assign(body.constData(), static_cast<size_t>(body.size()));
  }

  reply->deleteLater();
  return out;
}

}  // namespace toggle::qt
