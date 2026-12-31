// SPDX-License-Identifier: MIT
#include "toggle/qt_client.hpp"

#include <QByteArray>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonValue>
#include <QMetaObject>
#include <QStringList>
#include <QThread>

#if defined(TOGGLE_QT_HAS_QML)
#include <QQmlEngine>
#endif

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace toggle::qt {
namespace {

constexpr uint8_t kMockAuthOverrideActive = 0x01;
constexpr uint8_t kMockAuthOverrideValue = 0x02;
constexpr uint8_t kMockAuthBaseViewValue = 0x04;

uint8_t PackMockAuthState(bool active, bool value, bool base_view) noexcept {
  uint8_t s = 0;
  if (active) s |= kMockAuthOverrideActive;
  if (value) s |= kMockAuthOverrideValue;
  if (base_view) s |= kMockAuthBaseViewValue;
  return s;
}

int VariantMetaTypeId(const QVariant& v) noexcept {
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
  return v.typeId();
#else
  return static_cast<int>(v.type());
#endif
}

QString FromStdStringView(std::string_view sv) {
  return QString::fromUtf8(sv.data(), static_cast<int>(sv.size()));
}

QVariant JsonToQVariant(const nlohmann::json& j) {
  if (j.is_null()) return QVariant();
  if (j.is_boolean()) return QVariant(j.get<bool>());
  if (j.is_number_integer()) return QVariant::fromValue<qint64>(j.get<int64_t>());
  if (j.is_number_unsigned()) {
    return QVariant::fromValue<qint64>(static_cast<int64_t>(j.get<uint64_t>()));
  }
  if (j.is_number_float()) return QVariant(j.get<double>());
  if (j.is_string()) return QVariant(QString::fromStdString(j.get<std::string>()));
  const std::string dumped = j.dump();
  const QJsonDocument doc =
      QJsonDocument::fromJson(QByteArray(dumped.data(), static_cast<int>(dumped.size())));
  return doc.toVariant();
}

QJsonObject JsonToQJsonObject(const nlohmann::json& j, const QJsonObject& fallback) {
  if (!j.is_object()) {
    return fallback;
  }
  const std::string dumped = j.dump();
  const QJsonDocument doc =
      QJsonDocument::fromJson(QByteArray(dumped.data(), static_cast<int>(dumped.size())));
  return doc.isObject() ? doc.object() : fallback;
}

QVariant FlagValueToQVariant(const FlagValue& value) {
  if (value.IsBool()) return QVariant(value.AsBool());
  if (value.IsInt64()) return QVariant::fromValue<qint64>(value.AsInt64());
  if (value.IsDouble()) return QVariant(value.AsDouble());
  if (value.IsString()) return QVariant(QString::fromStdString(value.AsString()));
  if (value.IsJson()) return JsonToQVariant(value.AsJson());
  return QVariant();
}

QVariantMap MetadataToQVariantMap(const std::map<std::string, std::string>& metadata) {
  QVariantMap out;
  for (const auto& [k, v] : metadata) {
    out.insert(QString::fromStdString(k), QString::fromStdString(v));
  }
  return out;
}

// Decodes a compact JWT protected header (segment 0) strictly to distinguish Mode B
// (`typ == "toggle-desktop-ctx+jwt"`) from Mode A OIDC Bearer JWTs. Never used for authz.
bool DetectSignedContextTokenHeader(std::string_view compact_jwt) noexcept {
  try {
    const size_t dot = compact_jwt.find('.');
    if (dot == std::string_view::npos || dot == 0 || dot > 4096) {
      return false;
    }
    QByteArray b64(compact_jwt.data(), static_cast<int>(dot));
    QByteArray decoded = QByteArray::fromBase64(b64, QByteArray::Base64UrlEncoding);
    const QJsonDocument doc = QJsonDocument::fromJson(decoded);
    bool is_ctx_token = false;
    if (doc.isObject()) {
      const QJsonObject obj = doc.object();
      is_ctx_token = (obj.value(QStringLiteral("typ")).toString() ==
                      QStringLiteral("toggle-desktop-ctx+jwt"));
    }
    if (!decoded.isEmpty()) {
      SecureZeroBytes(decoded.data(), static_cast<size_t>(decoded.size()));
    }
    if (!b64.isEmpty()) {
      SecureZeroBytes(b64.data(), static_cast<size_t>(b64.size()));
    }
    return is_ctx_token;
  } catch (...) {
    return false;
  }
}

SecureString ToSecureStringAndScrub(const QString& input) {
  // Trim in-place by index without allocating an unscrubbed temporary UTF-16 QString copy.
  // Match QString::size()'s exact signed integer type (qsizetype on Qt 6, int on Qt 5)
  // to avoid MSVC /W4 /WX C4244 narrowing warnings on 64-bit Qt 6 builds.
  using StrSize = decltype(input.size());
  StrSize start = 0;
  StrSize end = input.size();
  while (start < end && input.at(start).isSpace()) {
    ++start;
  }
  while (end > start && input.at(end - 1).isSpace()) {
    --end;
  }
  if (start >= end) {
    return SecureString{};
  }
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
  QByteArray utf8 = QStringView(input).sliced(start, end - start).toUtf8();
#else
  QByteArray utf8 = input.midRef(start, end - start).toUtf8();
#endif
  SecureString out;
  if (!utf8.isEmpty()) {
    out = SecureString(std::string_view(utf8.constData(), static_cast<size_t>(utf8.size())));
    SecureZeroBytes(utf8.data(), static_cast<size_t>(utf8.size()));
    utf8.clear();
  }
  return out;
}

std::map<std::string, std::string> VariantMapToStringAttributes(const QVariantMap& map) {
  std::map<std::string, std::string> raw;
  for (auto it = map.constBegin(); it != map.constEnd(); ++it) {
    const std::string key = it.key().toStdString();
    const QVariant& val = it.value();
    const int tid = VariantMetaTypeId(val);
    if (tid == QMetaType::Bool) {
      raw[key] = val.toBool() ? "true" : "false";
    } else if (tid == QMetaType::QStringList) {
      raw[key] = val.toStringList().join(QStringLiteral(",")).toStdString();
    } else if (tid == QMetaType::QVariantList) {
      QStringList parts;
      for (const QVariant& elem : val.toList()) {
        parts.append(elem.toString());
      }
      raw[key] = parts.join(QStringLiteral(",")).toStdString();
    } else if (tid == QMetaType::QJsonObject) {
      raw[key] = QJsonDocument(val.toJsonObject()).toJson(QJsonDocument::Compact).toStdString();
    } else if (tid == QMetaType::QVariantMap) {
      raw[key] = QJsonDocument(QJsonObject::fromVariantMap(val.toMap()))
                     .toJson(QJsonDocument::Compact)
                     .toStdString();
    } else if (!val.isNull()) {
      raw[key] = val.toString().toStdString();
    }
  }
  return SanitizeDeviceAttributes(raw);
}

QVariantMap AttributesToVariantMap(const std::map<std::string, std::string>& attrs) {
  QVariantMap out;
  for (const auto& [k, v] : attrs) {
    out.insert(QString::fromStdString(k), QString::fromStdString(v));
  }
  return out;
}

bool TryConvertVariantToBool(const QVariant& v, bool& out) {
  if (VariantMetaTypeId(v) == QMetaType::Bool) {
    out = v.toBool();
    return true;
  }
  return false;
}

bool TryConvertVariantToInt64(const QVariant& v, qint64& out) {
  const int tid = VariantMetaTypeId(v);
  if (tid == QMetaType::Int || tid == QMetaType::UInt || tid == QMetaType::LongLong ||
      tid == QMetaType::ULongLong || tid == QMetaType::Short || tid == QMetaType::UShort) {
    bool ok = false;
    const qint64 val = v.toLongLong(&ok);
    if (ok) {
      out = val;
      return true;
    }
  } else if (tid == QMetaType::Double || tid == QMetaType::Float) {
    bool ok = false;
    const double d = v.toDouble(&ok);
    // Guard against NaN, +/-inf, and values outside int64_t range before casting (avoids UB).
    // -2^63 and +2^63 are exact IEEE-754 doubles; valid values satisfy [-2^63, +2^63).
    constexpr double kMinInt64AsDouble = -9223372036854775808.0;
    constexpr double kMaxInt64ExclusiveAsDouble = 9223372036854775808.0;
    if (ok && std::isfinite(d) && d >= kMinInt64AsDouble && d < kMaxInt64ExclusiveAsDouble) {
      out = static_cast<qint64>(d);
      return true;
    }
  }
  return false;
}

bool TryConvertVariantToDouble(const QVariant& v, double& out) {
  const int tid = VariantMetaTypeId(v);
  if (tid == QMetaType::Double || tid == QMetaType::Float || tid == QMetaType::Int ||
      tid == QMetaType::UInt || tid == QMetaType::LongLong || tid == QMetaType::ULongLong) {
    bool ok = false;
    const double d = v.toDouble(&ok);
    if (ok) {
      out = d;
      return true;
    }
  }
  return false;
}

bool TryConvertVariantToString(const QVariant& v, QString& out) {
  if (VariantMetaTypeId(v) == QMetaType::QString) {
    out = v.toString();
    return true;
  }
  return false;
}

bool TryConvertVariantToJsonObject(const QVariant& v, QJsonObject& out) {
  const int tid = VariantMetaTypeId(v);
  if (tid == QMetaType::QJsonObject) {
    out = v.toJsonObject();
    return true;
  }
  if (tid == QMetaType::QVariantMap) {
    out = QJsonObject::fromVariantMap(v.toMap());
    return true;
  }
  return false;
}

}  // namespace

QVariantMap EvaluationResult::toVariantMap() const {
  QVariantMap out;
  out.insert(QStringLiteral("flagKey"), flagKey);
  out.insert(QStringLiteral("value"), value);
  out.insert(QStringLiteral("variant"), variant);
  out.insert(QStringLiteral("reason"), reason);
  out.insert(QStringLiteral("errorCode"), errorCode);
  out.insert(QStringLiteral("errorMessage"), errorMessage);
  out.insert(QStringLiteral("version"), version);
  out.insert(QStringLiteral("bigSegmentsStatus"), bigSegmentsStatus);
  out.insert(QStringLiteral("metadata"), metadata);
  return out;
}

Client::Client(ToggleDesktopConfig config, QObject* parent) : QObject(parent) {
  const bool disabled_endpoint = IsDisabledEndpoint(config.endpoint);
  offline_test_mode_ = disabled_endpoint;

  if (!config.callback_dispatcher) {
    config.callback_dispatcher = std::make_shared<QtCallbackDispatcher>(this);
  }
  const auto sanitized_initial = SanitizeDeviceAttributes(config.device_attributes);
  {
    std::lock_guard<std::mutex> lock(context_mu_);
    context_ = AttributesToVariantMap(sanitized_initial);
  }

  auto created = ToggleDesktopClient::Create(std::move(config));
  if (!created.Ok()) {
    valid_.store(false, std::memory_order_release);
    recordAndEmitError(created.code, QString::fromStdString(created.error_message));
    return;
  }

  owned_client_ = std::move(created.value);
  valid_.store(true, std::memory_order_release);
  attachSubscriptions();
}

Client::Client(std::shared_ptr<IToggleClient> injectedClient, QObject* parent)
    : QObject(parent), client_view_(std::move(injectedClient)), offline_test_mode_(true) {
  valid_.store(client_view_ != nullptr, std::memory_order_release);
  if (client_view_) {
    const bool auth = client_view_->IsAuthenticated();
    last_emitted_auth_.store(auth, std::memory_order_release);
    mock_auth_state_.store(PackMockAuthState(false, auth, auth), std::memory_order_release);
  }
}

Client::Client(QObject* parent, bool /*internalShellTag*/) : QObject(parent) {}

Client::~Client() {
  detachSubscriptions();
  if (owned_client_) {
    owned_client_->Stop();
  }
  {
    std::lock_guard<std::mutex> lock(context_mu_);
    context_.clear();
  }
  {
    std::lock_guard<std::mutex> lock(override_mu_);
    offline_overrides_.clear();
  }
}

Result<std::unique_ptr<Client>> Client::create(ToggleDesktopConfig config, QObject* parent) {
  Result<std::unique_ptr<Client>> res;
  const bool disabled_endpoint = IsDisabledEndpoint(config.endpoint);
  QVariantMap initial_context =
      AttributesToVariantMap(SanitizeDeviceAttributes(config.device_attributes));

  std::unique_ptr<Client> wrapper(new Client(parent, true));
  wrapper->offline_test_mode_ = disabled_endpoint;
  {
    std::lock_guard<std::mutex> lock(wrapper->context_mu_);
    wrapper->context_ = std::move(initial_context);
  }
  if (!config.callback_dispatcher) {
    config.callback_dispatcher = std::make_shared<QtCallbackDispatcher>(wrapper.get());
  }

  auto created = ToggleDesktopClient::Create(std::move(config));
  if (!created.Ok()) {
    res.code = created.code;
    res.error_message = std::move(created.error_message);
    return res;
  }

  wrapper->owned_client_ = std::move(created.value);
  wrapper->valid_.store(true, std::memory_order_release);
  wrapper->attachSubscriptions();
  res.value = std::move(wrapper);
  res.code = ErrorCode::Ok;
  return res;
}

std::unique_ptr<Client> Client::createOfflineForTesting(QObject* parent) {
  ToggleDesktopConfig cfg;
  cfg.endpoint = "disabled";
  cfg.watcher_enabled = false;
  return std::make_unique<Client>(std::move(cfg), parent);
}

void Client::postToAffinityThread(std::function<void()> task) {
  if (!task) return;
  if (QThread::currentThread() == this->thread()) {
    task();
    return;
  }
  QPointer<Client> self(this);
  QMetaObject::invokeMethod(
      self.data(),
      [self, fn = std::move(task)]() {
        if (!self.isNull()) {
          fn();
        }
      },
      Qt::QueuedConnection);
}

void Client::syncAuthOnAffinityThread() {
  QPointer<Client> self(this);
  if (self.isNull()) return;
  const bool now_auth = self->isAuthenticated();
  const bool prev_auth = self->last_emitted_auth_.exchange(now_auth, std::memory_order_acq_rel);
  if (prev_auth != now_auth) {
    emit self->authenticatedChanged(now_auth);
  }
}

void Client::attachSubscriptions() {
  if (!owned_client_) return;

  QPointer<Client> self(this);

  flag_sub_ = owned_client_->SubscribeAnyFlagChanged([self](const FlagChangeEvent& ev) {
    if (self.isNull()) return;
    const QString key = QString::fromStdString(ev.key);
    const QVariant val = FlagValueToQVariant(ev.new_value);
    const QString variant = QString::fromStdString(ev.new_variant);
    const QString reason = QString::fromStdString(ev.reason);
    self->postToAffinityThread([self, key, val, variant, reason]() {
      if (self.isNull()) return;
      emit self->flagChanged(key);
      if (self.isNull()) return;
      emit self->flagValueChanged(key, val, variant, reason);
    });
  });

  snapshot_sub_ = owned_client_->SubscribeSnapshotUpdated([self](const SnapshotUpdatedEvent& ev) {
    if (self.isNull()) return;
    self->has_auth_snapshot_.store(ev.authenticated, std::memory_order_release);
    self->postToAffinityThread([self]() {
      if (self.isNull()) return;
      self->syncAuthOnAffinityThread();
      if (self.isNull()) return;
      self->revision_.fetch_add(1, std::memory_order_acq_rel);
      emit self->flagsUpdated();
    });
  });

  state_sub_ = owned_client_->SubscribeStateChanged([self](State, State next) {
    if (self.isNull()) return;
    const QString next_str = FromStdStringView(StateToString(next));
    self->postToAffinityThread([self, next_str]() {
      if (self.isNull()) return;
      emit self->stateChanged(next_str);
    });
  });

  error_sub_ = owned_client_->SubscribeError([self](ErrorCode code, std::string_view msg) {
    if (self.isNull()) return;
    const QString code_str = FromStdStringView(ErrorCodeToString(code));
    const QString msg_str = FromStdStringView(msg);
    self->last_error_code_.store(code, std::memory_order_release);
    {
      std::lock_guard<std::mutex> lock(self->error_mu_);
      self->last_error_ = msg_str;
    }
    self->postToAffinityThread([self, code_str, msg_str]() {
      if (self.isNull()) return;
      self->syncAuthOnAffinityThread();
      if (self.isNull()) return;
      emit self->errorOccurred(code_str, msg_str);
    });
  });
}

void Client::detachSubscriptions() noexcept {
  flag_sub_.Reset();
  snapshot_sub_.Reset();
  state_sub_.Reset();
  error_sub_.Reset();
}

void Client::recordAndEmitError(ErrorCode code, const QString& message) {
  last_error_code_.store(code, std::memory_order_release);
  {
    std::lock_guard<std::mutex> lock(error_mu_);
    last_error_ = message;
  }
  const QString code_str = FromStdStringView(ErrorCodeToString(code));
  QPointer<Client> self(this);
  QMetaObject::invokeMethod(
      self.data(),
      [self, code_str, message]() {
        if (!self.isNull()) {
          emit self->errorOccurred(code_str, message);
        }
      },
      Qt::QueuedConnection);
}

void Client::notifyAuthIfChanged() {
  QPointer<Client> self(this);
  QMetaObject::invokeMethod(
      self.data(),
      [self]() {
        if (self.isNull()) return;
        self->syncAuthOnAffinityThread();
      },
      Qt::QueuedConnection);
}

void Client::notifyFlagsUpdatedQueued() {
  QPointer<Client> self(this);
  QMetaObject::invokeMethod(
      self.data(),
      [self]() {
        if (self.isNull()) return;
        self->revision_.fetch_add(1, std::memory_order_acq_rel);
        emit self->flagsUpdated();
      },
      Qt::QueuedConnection);
}

bool Client::isValid() const noexcept { return valid_.load(std::memory_order_acquire); }

ErrorCode Client::lastErrorCode() const noexcept {
  return last_error_code_.load(std::memory_order_acquire);
}

QString Client::lastError() const {
  std::lock_guard<std::mutex> lock(error_mu_);
  return last_error_;
}

int Client::revision() const noexcept { return revision_.load(std::memory_order_acquire); }

bool Client::isAuthenticated() const noexcept {
  if (owned_client_) {
    return owned_client_->IsAuthenticated();
  }
  uint8_t packed = mock_auth_state_.load(std::memory_order_acquire);
  if (client_view_) {
    const bool view_auth = client_view_->IsAuthenticated();
    if ((packed & kMockAuthOverrideActive) != 0) {
      const bool base_auth = (packed & kMockAuthBaseViewValue) != 0;
      if (view_auth == base_auth) {
        return (packed & kMockAuthOverrideValue) != 0;
      }
      // Underlying mock changed after override was latched: clear override via CAS so it
      // never re-arms on a later toggle back to base_auth.
      const uint8_t cleared = PackMockAuthState(false, view_auth, view_auth);
      mock_auth_state_.compare_exchange_strong(
          packed, cleared, std::memory_order_acq_rel, std::memory_order_acquire);
    }
    return view_auth;
  }
  return (packed & kMockAuthOverrideValue) != 0;
}

bool Client::isReady() const noexcept {
  const State s = state();
  return s == State::Ready || (offline_test_mode_ && valid_.load(std::memory_order_acquire));
}

State Client::state() const noexcept {
  if (owned_client_) {
    return owned_client_->GetState();
  }
  if (client_view_) {
    return client_view_->GetState();
  }
  return State::Off;
}

QString Client::stateString() const { return FromStdStringView(StateToString(state())); }

QString Client::version() const { return FromStdStringView(Version()); }

ToggleDesktopClient* Client::rawClient() noexcept { return owned_client_.get(); }

const ToggleDesktopClient* Client::rawClient() const noexcept { return owned_client_.get(); }

bool Client::boolValue(const QString& flagKey, bool defaultValue) const {
  const std::string key = flagKey.toStdString();
  if (offline_test_mode_) {
    std::lock_guard<std::mutex> lock(override_mu_);
    const auto it = offline_overrides_.find(key);
    if (it != offline_overrides_.end()) {
      bool out = defaultValue;
      return TryConvertVariantToBool(it->second.value, out) ? out : defaultValue;
    }
  }
  const IToggleClient* c = owned_client_ ? static_cast<const IToggleClient*>(owned_client_.get())
                                         : client_view_.get();
  if (!c) return defaultValue;
  return c->GetBool(key, defaultValue);
}

QString Client::stringValue(const QString& flagKey, const QString& defaultValue) const {
  const std::string key = flagKey.toStdString();
  if (offline_test_mode_) {
    std::lock_guard<std::mutex> lock(override_mu_);
    const auto it = offline_overrides_.find(key);
    if (it != offline_overrides_.end()) {
      QString out = defaultValue;
      return TryConvertVariantToString(it->second.value, out) ? out : defaultValue;
    }
  }
  const IToggleClient* c = owned_client_ ? static_cast<const IToggleClient*>(owned_client_.get())
                                         : client_view_.get();
  if (!c) return defaultValue;
  const std::string fallback = defaultValue.toStdString();
  return QString::fromStdString(c->GetString(key, fallback));
}

qint64 Client::intValue(const QString& flagKey, qint64 defaultValue) const {
  const std::string key = flagKey.toStdString();
  if (offline_test_mode_) {
    std::lock_guard<std::mutex> lock(override_mu_);
    const auto it = offline_overrides_.find(key);
    if (it != offline_overrides_.end()) {
      qint64 out = defaultValue;
      return TryConvertVariantToInt64(it->second.value, out) ? out : defaultValue;
    }
  }
  const IToggleClient* c = owned_client_ ? static_cast<const IToggleClient*>(owned_client_.get())
                                         : client_view_.get();
  if (!c) return defaultValue;
  return static_cast<qint64>(c->GetInt64(key, static_cast<int64_t>(defaultValue)));
}

double Client::doubleValue(const QString& flagKey, double defaultValue) const {
  const std::string key = flagKey.toStdString();
  if (offline_test_mode_) {
    std::lock_guard<std::mutex> lock(override_mu_);
    const auto it = offline_overrides_.find(key);
    if (it != offline_overrides_.end()) {
      double out = defaultValue;
      return TryConvertVariantToDouble(it->second.value, out) ? out : defaultValue;
    }
  }
  const IToggleClient* c = owned_client_ ? static_cast<const IToggleClient*>(owned_client_.get())
                                         : client_view_.get();
  if (!c) return defaultValue;
  return c->GetDouble(key, defaultValue);
}

QJsonObject Client::jsonObjectValue(const QString& flagKey,
                                    const QJsonObject& defaultValue) const {
  const std::string key = flagKey.toStdString();
  if (offline_test_mode_) {
    std::lock_guard<std::mutex> lock(override_mu_);
    const auto it = offline_overrides_.find(key);
    if (it != offline_overrides_.end()) {
      QJsonObject out = defaultValue;
      return TryConvertVariantToJsonObject(it->second.value, out) ? out : defaultValue;
    }
  }
  const IToggleClient* c = owned_client_ ? static_cast<const IToggleClient*>(owned_client_.get())
                                         : client_view_.get();
  if (!c) return defaultValue;
  const auto details = c->EvaluateJsonDetails(key, nlohmann::json());
  if (details.error_code != ErrorCode::Ok || !details.value.is_object()) {
    return defaultValue;
  }
  return JsonToQJsonObject(details.value, defaultValue);
}

QVariant Client::variantValue(const QString& flagKey, const QVariant& defaultValue) const {
  return evaluate(flagKey, defaultValue).value;
}

QVariantMap Client::evaluateDetails(const QString& flagKey, const QVariant& defaultValue) const {
  return evaluate(flagKey, defaultValue).toVariantMap();
}

EvaluationResult Client::evaluate(const QString& flagKey, const QVariant& defaultValue) const {
  EvaluationResult out;
  out.flagKey = flagKey;
  out.value = defaultValue;

  const std::string key = flagKey.toStdString();
  if (offline_test_mode_) {
    std::lock_guard<std::mutex> lock(override_mu_);
    const auto it = offline_overrides_.find(key);
    if (it != offline_overrides_.end()) {
      const int expected_tid = VariantMetaTypeId(defaultValue);
      bool type_ok = true;
      QVariant converted = it->second.value;
      if (defaultValue.isValid()) {
        if (expected_tid == QMetaType::Bool) {
          bool b = false;
          type_ok = TryConvertVariantToBool(it->second.value, b);
          if (type_ok) converted = QVariant(b);
        } else if (expected_tid == QMetaType::QString) {
          QString s;
          type_ok = TryConvertVariantToString(it->second.value, s);
          if (type_ok) converted = QVariant(s);
        } else if (expected_tid == QMetaType::Int || expected_tid == QMetaType::UInt ||
                   expected_tid == QMetaType::LongLong || expected_tid == QMetaType::ULongLong ||
                   expected_tid == QMetaType::Short || expected_tid == QMetaType::UShort) {
          qint64 i = 0;
          type_ok = TryConvertVariantToInt64(it->second.value, i);
          if (type_ok) converted = QVariant::fromValue<qint64>(i);
        } else if (expected_tid == QMetaType::Double || expected_tid == QMetaType::Float) {
          double d = 0.0;
          type_ok = TryConvertVariantToDouble(it->second.value, d);
          if (type_ok) converted = QVariant(d);
        } else if (expected_tid == QMetaType::QJsonObject ||
                   expected_tid == QMetaType::QVariantMap) {
          QJsonObject obj;
          type_ok = TryConvertVariantToJsonObject(it->second.value, obj);
          if (type_ok) {
            converted = (expected_tid == QMetaType::QJsonObject) ? QVariant(obj)
                                                                 : QVariant(obj.toVariantMap());
          }
        }
      }
      if (!type_ok) {
        out.value = defaultValue;
        out.reason = QStringLiteral("ERROR");
        out.errorCode = QStringLiteral("TYPE_MISMATCH");
        out.errorMessage = QStringLiteral("Offline override type does not match requested default value");
        return out;
      }
      out.value = converted;
      out.variant = it->second.variant;
      out.reason = it->second.reason;
      out.errorCode = QStringLiteral("OK");
      return out;
    }
  }

  const IToggleClient* c = owned_client_ ? static_cast<const IToggleClient*>(owned_client_.get())
                                         : client_view_.get();
  if (!c) {
    out.errorCode = QStringLiteral("FLAG_NOT_FOUND");
    out.reason = QStringLiteral("DEFAULT");
    return out;
  }

  const int tid = VariantMetaTypeId(defaultValue);
  if (tid == QMetaType::Bool) {
    const auto d = c->EvaluateBoolDetails(key, defaultValue.toBool());
    out.value = QVariant(d.value);
    out.variant = QString::fromStdString(d.variant);
    out.reason = QString::fromStdString(d.reason);
    out.errorCode = FromStdStringView(ErrorCodeToString(d.error_code));
    out.errorMessage = QString::fromStdString(d.error_message);
    out.version = QString::fromStdString(d.version);
    out.bigSegmentsStatus = FromStdStringView(BigSegmentsStatusToString(d.big_segments_status));
    out.metadata = MetadataToQVariantMap(d.metadata);
    return out;
  }
  if (tid == QMetaType::QString) {
    const std::string fallback = defaultValue.toString().toStdString();
    const auto d = c->EvaluateStringDetails(key, fallback);
    out.value = QVariant(QString::fromStdString(d.value));
    out.variant = QString::fromStdString(d.variant);
    out.reason = QString::fromStdString(d.reason);
    out.errorCode = FromStdStringView(ErrorCodeToString(d.error_code));
    out.errorMessage = QString::fromStdString(d.error_message);
    out.version = QString::fromStdString(d.version);
    out.bigSegmentsStatus = FromStdStringView(BigSegmentsStatusToString(d.big_segments_status));
    out.metadata = MetadataToQVariantMap(d.metadata);
    return out;
  }
  if (tid == QMetaType::Int || tid == QMetaType::UInt || tid == QMetaType::LongLong ||
      tid == QMetaType::ULongLong || tid == QMetaType::Short || tid == QMetaType::UShort) {
    const auto d = c->EvaluateInt64Details(key, static_cast<int64_t>(defaultValue.toLongLong()));
    out.value = QVariant::fromValue<qint64>(static_cast<qint64>(d.value));
    out.variant = QString::fromStdString(d.variant);
    out.reason = QString::fromStdString(d.reason);
    out.errorCode = FromStdStringView(ErrorCodeToString(d.error_code));
    out.errorMessage = QString::fromStdString(d.error_message);
    out.version = QString::fromStdString(d.version);
    out.bigSegmentsStatus = FromStdStringView(BigSegmentsStatusToString(d.big_segments_status));
    out.metadata = MetadataToQVariantMap(d.metadata);
    return out;
  }
  if (tid == QMetaType::Double || tid == QMetaType::Float) {
    const auto d = c->EvaluateDoubleDetails(key, defaultValue.toDouble());
    out.value = QVariant(d.value);
    out.variant = QString::fromStdString(d.variant);
    out.reason = QString::fromStdString(d.reason);
    out.errorCode = FromStdStringView(ErrorCodeToString(d.error_code));
    out.errorMessage = QString::fromStdString(d.error_message);
    out.version = QString::fromStdString(d.version);
    out.bigSegmentsStatus = FromStdStringView(BigSegmentsStatusToString(d.big_segments_status));
    out.metadata = MetadataToQVariantMap(d.metadata);
    return out;
  }

  // Generic / QJsonObject / QVariantMap / null defaultValue: evaluate via JSON details.
  const auto d = c->EvaluateJsonDetails(key, nlohmann::json());
  out.variant = QString::fromStdString(d.variant);
  out.reason = QString::fromStdString(d.reason);
  out.errorCode = FromStdStringView(ErrorCodeToString(d.error_code));
  out.errorMessage = QString::fromStdString(d.error_message);
  out.version = QString::fromStdString(d.version);
  out.bigSegmentsStatus = FromStdStringView(BigSegmentsStatusToString(d.big_segments_status));
  out.metadata = MetadataToQVariantMap(d.metadata);
  if (d.error_code == ErrorCode::Ok) {
    if (tid == QMetaType::QJsonObject) {
      out.value = QVariant(JsonToQJsonObject(d.value, defaultValue.toJsonObject()));
    } else {
      out.value = JsonToQVariant(d.value);
    }
  } else {
    out.value = defaultValue;
  }
  return out;
}

QVariantMap Client::context() const {
  std::lock_guard<std::mutex> lock(context_mu_);
  return context_;
}

void Client::start() {
  if (owned_client_) {
    owned_client_->Start();
  }
}

void Client::stop() {
  if (owned_client_) {
    has_auth_snapshot_.store(false, std::memory_order_release);
    owned_client_->Stop();
    notifyAuthIfChanged();
  }
}

void Client::refreshNow() {
  if (owned_client_) {
    owned_client_->RefreshNow();
  }
}

bool Client::refreshSync() {
  if (!owned_client_) {
    return offline_test_mode_ && valid_.load(std::memory_order_acquire);
  }
  const ErrorCode rc = owned_client_->RefreshSync();
  return rc == ErrorCode::Ok;
}

void Client::flushTelemetry() {
  if (owned_client_) {
    owned_client_->FlushTelemetry();
  }
}

void Client::setAccessToken(const QString& jwt) {
  SecureString tok = ToSecureStringAndScrub(jwt);
  if (tok.Empty()) {
    clearSession(false);
    return;
  }
  const bool is_ctx = DetectSignedContextTokenHeader(tok.View());
  if (is_ctx) {
    setAuthenticatedIdentity(AuthIdentity::FromSignedContextToken(std::move(tok)));
  } else {
    setAuthenticatedIdentity(AuthIdentity::FromOidcBearer(std::move(tok)));
  }
}

void Client::setOidcToken(const QString& oidcJwt) { setOidcToken(oidcJwt, nullptr); }

void Client::setOidcToken(const QString& oidcJwt, TokenRefreshCallback refreshCallback) {
  SecureString tok = ToSecureStringAndScrub(oidcJwt);
  if (tok.Empty()) {
    clearSession(false);
    return;
  }
  setAuthenticatedIdentity(
      AuthIdentity::FromOidcBearer(std::move(tok), std::move(refreshCallback)));
}

void Client::setContextToken(const QString& contextToken) {
  setContextToken(contextToken, nullptr);
}

void Client::setContextToken(const QString& contextToken, TokenRefreshCallback refreshCallback) {
  SecureString tok = ToSecureStringAndScrub(contextToken);
  if (tok.Empty()) {
    clearSession(false);
    return;
  }
  setAuthenticatedIdentity(
      AuthIdentity::FromSignedContextToken(std::move(tok), std::move(refreshCallback)));
}

void Client::setAuthenticatedIdentity(AuthIdentity identity) {
  if (!identity.IsAuthenticated()) {
    clearSession(false);
    return;
  }
  if (owned_client_) {
    owned_client_->SetAuthenticatedIdentity(std::move(identity));
    notifyAuthIfChanged();
    return;
  }
  if (offline_test_mode_) {
    const bool was_auth = isAuthenticated();
    const bool view_auth = client_view_ ? client_view_->IsAuthenticated() : false;
    identity.Clear();
    mock_auth_state_.store(PackMockAuthState(true, true, view_auth), std::memory_order_release);
    if (!was_auth) {
      last_emitted_auth_.store(false, std::memory_order_release);
      notifyAuthIfChanged();
    }
    notifyFlagsUpdatedQueued();
  }
}

void Client::setContext(const QVariantMap& context) {
  const auto sanitized = VariantMapToStringAttributes(context);
  {
    std::lock_guard<std::mutex> lock(context_mu_);
    context_ = AttributesToVariantMap(sanitized);
  }
  if (owned_client_) {
    owned_client_->UpdateDeviceAttributes(sanitized);
  }
}

void Client::clearSession(bool revokeRemotely) {
  {
    std::lock_guard<std::mutex> lock(context_mu_);
    context_.clear();
  }
  if (owned_client_) {
    const bool was_auth = owned_client_->IsAuthenticated();
    const bool had_auth_snapshot = has_auth_snapshot_.exchange(false, std::memory_order_acq_rel);
    owned_client_->ClearIdentityAsync(revokeRemotely, /*clear_device_attributes=*/true);
    if (was_auth && !had_auth_snapshot) {
      notifyAuthIfChanged();
    }
    return;
  }
  if (offline_test_mode_) {
    const bool was_auth = isAuthenticated();
    const bool view_auth = client_view_ ? client_view_->IsAuthenticated() : false;
    mock_auth_state_.store(PackMockAuthState(true, false, view_auth), std::memory_order_release);
    if (was_auth) {
      last_emitted_auth_.store(true, std::memory_order_release);
      notifyAuthIfChanged();
      notifyFlagsUpdatedQueued();
    }
  }
}

void Client::setOfflineFlag(const QString& flagKey,
                            const QVariant& value,
                            const QString& variant,
                            const QString& reason) {
  if (!offline_test_mode_ || flagKey.isEmpty()) {
    return;
  }
  {
    std::lock_guard<std::mutex> lock(override_mu_);
    offline_overrides_[flagKey.toStdString()] = OfflineOverrideEntry{value, variant, reason};
  }

  QPointer<Client> self(this);
  postToAffinityThread([self, flagKey, value, variant, reason]() {
    if (self.isNull()) return;
    emit self->flagChanged(flagKey);
    if (self.isNull()) return;
    emit self->flagValueChanged(flagKey, value, variant, reason);
    if (self.isNull()) return;
    self->revision_.fetch_add(1, std::memory_order_acq_rel);
    emit self->flagsUpdated();
  });
}

void Client::setOfflineFlags(const QVariantMap& flags) {
  if (!offline_test_mode_ || flags.isEmpty()) {
    return;
  }
  std::vector<std::pair<QString, QVariant>> changed;
  changed.reserve(static_cast<size_t>(flags.size()));
  {
    std::lock_guard<std::mutex> lock(override_mu_);
    for (auto it = flags.constBegin(); it != flags.constEnd(); ++it) {
      offline_overrides_[it.key().toStdString()] =
          OfflineOverrideEntry{it.value(), QStringLiteral("override"), QStringLiteral("STATIC")};
      changed.emplace_back(it.key(), it.value());
    }
  }

  QPointer<Client> self(this);
  postToAffinityThread([self, changed = std::move(changed)]() {
    for (const auto& [k, v] : changed) {
      if (self.isNull()) return;
      emit self->flagChanged(k);
      if (self.isNull()) return;
      emit self->flagValueChanged(k, v, QStringLiteral("override"), QStringLiteral("STATIC"));
    }
    if (self.isNull()) return;
    self->revision_.fetch_add(1, std::memory_order_acq_rel);
    emit self->flagsUpdated();
  });
}

void Client::clearOfflineFlags() {
  if (!offline_test_mode_) {
    return;
  }
  std::vector<QString> cleared_keys;
  {
    std::lock_guard<std::mutex> lock(override_mu_);
    if (offline_overrides_.empty()) {
      return;
    }
    cleared_keys.reserve(offline_overrides_.size());
    for (const auto& [k, _] : offline_overrides_) {
      cleared_keys.push_back(QString::fromStdString(k));
    }
    offline_overrides_.clear();
  }

  QPointer<Client> self(this);
  postToAffinityThread([self, keys = std::move(cleared_keys)]() {
    for (const QString& k : keys) {
      if (self.isNull()) return;
      emit self->flagChanged(k);
      if (self.isNull()) return;
      emit self->flagValueChanged(k, QVariant(), QString(), QStringLiteral("DEFAULT"));
    }
    if (self.isNull()) return;
    self->revision_.fetch_add(1, std::memory_order_acq_rel);
    emit self->flagsUpdated();
  });
}

bool HasQmlSupport() noexcept {
#if defined(TOGGLE_QT_HAS_QML) && (QT_VERSION >= QT_VERSION_CHECK(5, 14, 0))
  return true;
#else
  return false;
#endif
}

bool RegisterQmlSingleton(const char* uri,
                          int versionMajor,
                          int versionMinor,
                          const char* qmlName,
                          Client* instance) {
#if defined(TOGGLE_QT_HAS_QML) && (QT_VERSION >= QT_VERSION_CHECK(5, 14, 0))
  if (!uri || !qmlName || !instance) {
    return false;
  }
  QQmlEngine::setObjectOwnership(instance, QQmlEngine::CppOwnership);
  const int typeId =
      qmlRegisterSingletonInstance(uri, versionMajor, versionMinor, qmlName, instance);
  return typeId >= 0;
#else
  (void)uri;
  (void)versionMajor;
  (void)versionMinor;
  (void)qmlName;
  (void)instance;
  return false;
#endif
}

}  // namespace toggle::qt
