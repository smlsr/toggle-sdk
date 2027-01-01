# Toggle Qt 6 / Qt 5 Desktop SDK (`Toggle::toggle_qt`)

Zero-trust, 100% in-memory Qt 6 and Qt 5 feature-flag SDK wrapping Toggle's C++17 Desktop SDK (`Toggle::toggle_cpp`) for **Qt Widgets** and **Qt Quick / QML** desktop applications.

- **License**: MIT (wrapper-only — see `LICENSE` and `NOTICE`).
- **Qt Support**: Qt 6 (`Qt6::Core`, `Qt6::Network`, optional `Qt6::Qml`) and Qt 5 (`Qt5::Core`, `Qt5::Network`, optional `Qt5::Qml`).
- **Zero-Disk Guarantee**: Never touches `QSettings`, `QStandardPaths`, SQLite, temp files, or OS credential vaults. All flag snapshots, context attributes, and session tokens live strictly in volatile process RAM and are scrubbed on `clearSession()` and destructor teardown.
- **Thread-Safe Signal Marshaling**: Every background polling update marshals onto the `QObject`'s affinity thread via `QMetaObject::invokeMethod(..., Qt::QueuedConnection)` before emitting `flagsUpdated()`, `flagChanged(const QString&)`, `stateChanged(const QString&)`, `authenticatedChanged(bool)`, or `errorOccurred(...)`.

## Quick Start (CMake `FetchContent`)

```cmake
include(FetchContent)
FetchContent_Declare(
  toggle_qt_sdk
  GIT_REPOSITORY https://github.com/smlsr/toggle-sdk.git
  GIT_TAG        v1.0.12
  SOURCE_SUBDIR  sdks/qt
)
FetchContent_MakeAvailable(toggle_qt_sdk)

target_link_libraries(my_qt_app PRIVATE Toggle::toggle_qt Qt6::Widgets)
```

Or use `sdks/cpp` directly with `-DTOGGLE_WITH_QT=ON` — both export `Toggle::toggle_qt` and `Toggle::toggle_cpp`.

For legacy `qmake` (`.pro`) projects, include `sdks/qt/toggle_qt.pri` from a repo checkout (or `toggle_qt.pri` from the root of an extracted `packages/toggle-qt-sdk-*.tar.gz` archive). `toggle::qt::RegisterQmlSingleton` requires Qt `5.14+` or Qt `6.2+` (on Qt `5.12`/`5.13`, use `engine.rootContext()->setContextProperty`).

## Core Usage (`toggle::qt::Client` / `ToggleQtClient`)

```cpp
#include <toggle/qt/client.hpp>

toggle::ToggleDesktopConfig cfg;
cfg.endpoint = "https://flags.humanify.com";
cfg.client_key = "tgl_client_prod_..."; // Publishable Client Key ONLY (never tgl_sdk_*)
cfg.source_name = "my-qt-desktop"; // Transmitted as X-Toggle-Source-Name + X-Toggle-Service (or set TOGGLE_SOURCE_NAME)
cfg.device_attributes = {{"appVersion", "2.4.0"}, {"os", "windows"}};

auto* flags = new toggle::qt::Client(cfg, &app);
QObject::connect(flags, &toggle::qt::Client::flagsUpdated, &mainWindow, [&]() {
  mainWindow.applyFlags(flags->boolValue("ui.dark_mode", false));
});
flags->start();

// After login (Mode A OIDC JWT or Mode B HOS POST /v1/app/flags/desktop-token):
flags->setAccessToken(desktopContextToken);

// On sign-out:
flags->clearSession(true);
```

## Reactive QML Bindings

```cpp
toggle::qt::RegisterQmlSingleton("Toggle.Flags", 1, 0, "ToggleFlags", flags);
```

```qml
import QtQuick
import Toggle.Flags 1.0

Rectangle {
    // Re-evaluates automatically whenever ToggleFlags.flagsUpdated fires
    readonly property bool darkMode: ToggleFlags.revision >= 0 && ToggleFlags.boolValue("ui.dark_mode", false)
    color: darkMode ? "#111827" : "#ffffff"

    Text {
        text: "Toggle SDK " + ToggleFlags.version
    }
}
```

## Building & Running Tests Locally

```bash
(
  cmake -S sdks/qt -B /tmp/toggle-qt-build -G Ninja -DTOGGLE_WARNINGS_AS_ERRORS=ON
  cmake --build /tmp/toggle-qt-build
  ctest --test-dir /tmp/toggle-qt-build --output-on-failure
)
```

For full documentation — including Mode A vs Mode B authentication with `QNetworkAccessManager`, Qt Widgets, Qt Quick / QML, `qmake`, `QTest` + `QSignalSpy`, and zero-disk `strace` verification — see `docs/DEVELOPER_NOTES.md` and `docs/HOS_DESKTOP_INTEGRATION_SPEC.md`.
