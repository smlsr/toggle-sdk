// SPDX-License-Identifier: MIT
#pragma once

#include <QJsonObject>
#include <QMetaType>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QVariant>
#include <QVariantMap>
#include <atomic>
#include <memory>
#include <mutex>
#include <unordered_map>

#include "toggle/auth.hpp"
#include "toggle/client.hpp"
#include "toggle/config.hpp"
#include "toggle/qt_integration.hpp"
#include "toggle/types.hpp"
#include "toggle/version.hpp"

namespace toggle::qt {

// Detailed flag evaluation result using idiomatic Qt value types.
struct EvaluationResult {
  QString flagKey;
  QVariant value;
  QString variant;
  QString reason = QStringLiteral("DEFAULT");
  QString errorCode = QStringLiteral("OK");
  QString errorMessage;
  QString version;
  QString bigSegmentsStatus = QStringLiteral("NOT_APPLICABLE");
  QVariantMap metadata;

  [[nodiscard]] QVariantMap toVariantMap() const;
};

// First-class QObject wrapper around ToggleDesktopClient supporting Qt 6 and Qt 5
// (Qt Widgets and Qt Quick / QML).
//
// Zero-Disk Guarantee:
//   All flag snapshots, context attributes, and session tokens live strictly in
//   volatile process RAM. This class NEVER reads or writes QSettings, QStandardPaths,
//   SQLite databases, temporary files, or OS credential vaults.
//
// Thread-Safety Guarantee:
//   Background polling and callback updates from ToggleDesktopClient always marshal
//   onto this QObject's affinity thread via QMetaObject::invokeMethod(..., Qt::QueuedConnection)
//   before emitting signals, ensuring Qt Widgets and QML slots never execute on worker threads.
class Client : public QObject {
  Q_OBJECT

  // Monotonically incremented whenever flags, auth state, or offline overrides change.
  // Bind to `ToggleFlags.revision` in QML to trigger automatic reactive re-evaluation.
  Q_PROPERTY(int revision READ revision NOTIFY flagsUpdated)
  Q_PROPERTY(bool authenticated READ isAuthenticated NOTIFY authenticatedChanged)
  Q_PROPERTY(bool ready READ isReady NOTIFY stateChanged)
  Q_PROPERTY(QString state READ stateString NOTIFY stateChanged)
  Q_PROPERTY(QString version READ version NOTIFY versionChanged)
  Q_PROPERTY(QString lastError READ lastError NOTIFY errorOccurred)

 public:
  // Creates a Qt client backed by an owned ToggleDesktopClient.
  // If `config.callback_dispatcher` is null, installs a QtCallbackDispatcher targeting `this`.
  // If configuration validation fails (e.g., forbidden tgl_sdk_* server key), the object
  // stays fail-safe (isValid() == false), returns safe defaults on all reads, makes zero
  // network calls, and queues errorOccurred().
  explicit Client(ToggleDesktopConfig config, QObject* parent = nullptr);

  // Creates a Qt client wrapping an externally owned IToggleClient (for example,
  // toggle::testing::InMemoryMockClient in deterministic unit tests).
  explicit Client(std::shared_ptr<IToggleClient> injectedClient, QObject* parent = nullptr);

  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;
  ~Client() override;

  // Factory returning an explicit Result<std::unique_ptr<Client>> for C++ callers that want
  // synchronous error handling on configuration validation failures.
  [[nodiscard]] static Result<std::unique_ptr<Client>> create(ToggleDesktopConfig config,
                                                              QObject* parent = nullptr);

  // Creates an offline, zero-socket, zero-disk Client pre-configured for deterministic
  // QTest + QSignalSpy unit tests via setOfflineFlag() / setOfflineFlags().
  [[nodiscard]] static std::unique_ptr<Client> createOfflineForTesting(QObject* parent = nullptr);

  // Status & property accessors.
  [[nodiscard]] bool isValid() const noexcept;
  [[nodiscard]] ErrorCode lastErrorCode() const noexcept;
  [[nodiscard]] QString lastError() const;
  [[nodiscard]] int revision() const noexcept;
  [[nodiscard]] bool isAuthenticated() const noexcept;
  [[nodiscard]] bool isReady() const noexcept;
  [[nodiscard]] State state() const noexcept;
  [[nodiscard]] QString stateString() const;
  [[nodiscard]] QString version() const;

  // Direct access to the underlying C++17 client (nullptr when invalid or injected-only).
  [[nodiscard]] ToggleDesktopClient* rawClient() noexcept;
  [[nodiscard]] const ToggleDesktopClient* rawClient() const noexcept;

  // Typed Q_INVOKABLE flag evaluations (non-blocking, sub-50us in-memory RAM reads).
  [[nodiscard]] Q_INVOKABLE bool boolValue(const QString& flagKey,
                                           bool defaultValue = false) const;
  [[nodiscard]] Q_INVOKABLE QString stringValue(const QString& flagKey,
                                                const QString& defaultValue = QString()) const;
  [[nodiscard]] Q_INVOKABLE qint64 intValue(const QString& flagKey,
                                            qint64 defaultValue = 0) const;
  [[nodiscard]] Q_INVOKABLE double doubleValue(const QString& flagKey,
                                               double defaultValue = 0.0) const;
  [[nodiscard]] Q_INVOKABLE QJsonObject jsonObjectValue(
      const QString& flagKey,
      const QJsonObject& defaultValue = QJsonObject()) const;
  [[nodiscard]] Q_INVOKABLE QVariant variantValue(const QString& flagKey,
                                                  const QVariant& defaultValue = QVariant()) const;

  // Detailed evaluation result as QVariantMap (for QML & Qt Widgets):
  // keys: flagKey, value, variant, reason, errorCode, errorMessage, version,
  //       bigSegmentsStatus, metadata.
  [[nodiscard]] Q_INVOKABLE QVariantMap evaluateDetails(
      const QString& flagKey,
      const QVariant& defaultValue = QVariant()) const;

  // Strongly-typed C++ detailed evaluation result.
  [[nodiscard]] EvaluationResult evaluate(const QString& flagKey,
                                          const QVariant& defaultValue = QVariant()) const;

  // Context access & updates (non-identity device/session attributes stored in volatile RAM).
  // Note: Per ADR-0031, Toggle server derives authoritative identity & tenancy claims
  // (targetingKey, userId, email, tenant, subtenant, project, lob, roles, groups) strictly
  // from the verified Mode A OIDC JWT or Mode B HOS context token passed to setAccessToken().
  [[nodiscard]] Q_INVOKABLE QVariantMap context() const;

  // Full C++ identity installation (supports Mode A & Mode B plus proactive 80% TTL refresh).
  void setAuthenticatedIdentity(AuthIdentity identity);
  void setOidcToken(const QString& oidcJwt, TokenRefreshCallback refreshCallback);
  void setContextToken(const QString& contextToken, TokenRefreshCallback refreshCallback);

 public slots:
  // Lifecycle controls.
  void start();
  void stop();
  void refreshNow();
  bool refreshSync();
  void flushTelemetry();

  // Authentication lifecycle:
  // - setAccessToken(jwt): auto-detects Mode B (`typ == "toggle-desktop-ctx+jwt"`) vs Mode A OIDC JWT.
  // - setOidcToken(oidcJwt): explicit Mode A (`Authorization: Bearer <OIDC-JWT>`).
  // - setContextToken(contextToken): explicit Mode B (`X-Toggle-Context-Token: <HS256-JWS>`).
  // - clearSession(revokeRemotely): wipes token RAM, drops authenticated flags to global snapshot,
  //   clears volatile context, and emits authenticatedChanged(false) + flagsUpdated().
  void setAccessToken(const QString& jwt);
  void setOidcToken(const QString& oidcJwt);
  void setContextToken(const QString& contextToken);
  void setContext(const QVariantMap& context);
  void clearSession(bool revokeRemotely = true);

  // Deterministic in-memory flag overrides for QTest / QSignalSpy offline testing.
  // Active only in offline/test mode (createOfflineForTesting, disabled/empty endpoint,
  // or injected IToggleClient); ignored when connected to a live Toggle endpoint.
  void setOfflineFlag(const QString& flagKey,
                      const QVariant& value,
                      const QString& variant = QStringLiteral("override"),
                      const QString& reason = QStringLiteral("STATIC"));
  void setOfflineFlags(const QVariantMap& flags);
  void clearOfflineFlags();

 signals:
  void flagsUpdated();
  void flagChanged(const QString& flagKey);
  void flagValueChanged(const QString& flagKey,
                        const QVariant& newValue,
                        const QString& variant,
                        const QString& reason);
  void versionChanged(const QString& version);
  void stateChanged(const QString& state);
  void authenticatedChanged(bool authenticated);
  void errorOccurred(const QString& errorCode, const QString& message);

 private:
  struct OfflineOverrideEntry {
    QVariant value;
    QString variant;
    QString reason;
  };

  explicit Client(QObject* parent, bool internalShellTag);

  void attachSubscriptions();
  void detachSubscriptions() noexcept;
  void recordAndEmitError(ErrorCode code, const QString& message);
  void postToAffinityThread(std::function<void()> task);
  void syncAuthOnAffinityThread();
  void notifyAuthIfChanged();
  void notifyFlagsUpdatedQueued();

  std::unique_ptr<ToggleDesktopClient> owned_client_;
  std::shared_ptr<IToggleClient> client_view_;
  bool offline_test_mode_ = false;

  std::atomic<bool> valid_{false};
  std::atomic<ErrorCode> last_error_code_{ErrorCode::Ok};
  std::atomic<int> revision_{0};
  std::atomic<bool> last_emitted_auth_{false};
  std::atomic<bool> has_auth_snapshot_{false};
  // Packed atomic for offline/injected-mock auth state so readers never see torn bits:
  // bit 0 = override active, bit 1 = override value, bit 2 = view auth when override latched.
  // Note: direct InMemoryMockClient::SimulateLogin()/SimulateLogout() calls bypass Client
  // and therefore do not emit authenticatedChanged(); CAS clears any latched override once
  // the underlying IToggleClient::IsAuthenticated() value changes.
  mutable std::atomic<uint8_t> mock_auth_state_{0};

  mutable std::mutex error_mu_;
  QString last_error_;

  mutable std::mutex context_mu_;
  QVariantMap context_;

  mutable std::mutex override_mu_;
  std::unordered_map<std::string, OfflineOverrideEntry> offline_overrides_;

  SubscriptionHandle flag_sub_;
  SubscriptionHandle snapshot_sub_;
  SubscriptionHandle state_sub_;
  SubscriptionHandle error_sub_;
};

// Optional Qt QML integration helpers (compiled when Qt6::Qml or Qt5::Qml is linked).
[[nodiscard]] bool HasQmlSupport() noexcept;

// Marks `instance` with CppOwnership and registers it as a QML singleton under
// `import <uri> <versionMajor>.<versionMinor>` as `<qmlName>`.
// Returns false if built without Qt Qml support or if arguments are null.
bool RegisterQmlSingleton(const char* uri,
                          int versionMajor,
                          int versionMinor,
                          const char* qmlName,
                          Client* instance);

using ToggleQtClient = Client;

}  // namespace toggle::qt

using ToggleQtClient = toggle::qt::Client;

Q_DECLARE_METATYPE(toggle::qt::EvaluationResult)
