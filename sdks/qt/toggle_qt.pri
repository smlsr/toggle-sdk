# SPDX-License-Identifier: MIT
# qmake integration include for legacy Qt 5 / Qt 6 .pro projects.
#
# Usage in your application's .pro file:
#   TOGGLE_SDK_ROOT = $$PWD/third_party/toggle-sdk
#   include($$TOGGLE_SDK_ROOT/sdks/qt/toggle_qt.pri)
#
# Requirements:
#   - C++17 compiler (GCC 10+, Clang 13+, Apple Clang 14+, MSVC 2019+)
#   - nlohmann/json headers (e.g., /usr/include/nlohmann/json.hpp or vcpkg)
#   - libcurl (Linux/macOS) or WinHTTP (Windows)
#   - Qt 5.12+ or Qt 6.2+ (Qt 5.14+ / Qt 6.2+ for RegisterQmlSingleton)
#   - Optional TOGGLE_VERSION_INCLUDE override (falls back to bundled qmake/include/toggle/version.hpp)

CONFIG += c++17
QT += core network

isEmpty(TOGGLE_SDK_ROOT) {
    TOGGLE_SDK_ROOT = $$clean_path($$PWD/../..)
}

TOGGLE_CPP_DIR = $$TOGGLE_SDK_ROOT/sdks/cpp
!exists($$TOGGLE_CPP_DIR/include/toggle/client.hpp) {
    TOGGLE_CPP_DIR = $$PWD/vendor/cpp
}

INCLUDEPATH += \
    $$PWD/include \
    $$TOGGLE_CPP_DIR/include

!isEmpty(TOGGLE_VERSION_INCLUDE) {
    INCLUDEPATH += $$TOGGLE_VERSION_INCLUDE
} else {
    INCLUDEPATH += $$PWD/qmake/include
}

HEADERS += \
    $$PWD/include/toggle/qt/client.hpp \
    $$TOGGLE_CPP_DIR/include/toggle/auth.hpp \
    $$TOGGLE_CPP_DIR/include/toggle/client.hpp \
    $$TOGGLE_CPP_DIR/include/toggle/config.hpp \
    $$TOGGLE_CPP_DIR/include/toggle/openfeature_provider.hpp \
    $$TOGGLE_CPP_DIR/include/toggle/qt_client.hpp \
    $$TOGGLE_CPP_DIR/include/toggle/qt_integration.hpp \
    $$TOGGLE_CPP_DIR/include/toggle/transport.hpp \
    $$TOGGLE_CPP_DIR/include/toggle/types.hpp

SOURCES += \
    $$TOGGLE_CPP_DIR/src/client.cpp \
    $$TOGGLE_CPP_DIR/src/ofrep_protocol.cpp \
    $$TOGGLE_CPP_DIR/src/otel_metrics.cpp \
    $$TOGGLE_CPP_DIR/src/qt_client.cpp \
    $$TOGGLE_CPP_DIR/src/qt_integration.cpp \
    $$TOGGLE_CPP_DIR/src/sanitize.cpp \
    $$TOGGLE_CPP_DIR/src/secure_string.cpp \
    $$TOGGLE_CPP_DIR/src/snapshot.cpp \
    $$TOGGLE_CPP_DIR/src/watcher.cpp

win32 {
    SOURCES += $$TOGGLE_CPP_DIR/src/transport_winhttp.cpp
    DEFINES += TOGGLE_HAS_WINHTTP=1
    LIBS += -lwinhttp -lcrypt32 -lbcrypt
} else {
    SOURCES += $$TOGGLE_CPP_DIR/src/transport_curl.cpp
    DEFINES += TOGGLE_HAS_CURL=1
    LIBS += -lcurl
}

contains(QT, qml) {
    DEFINES += TOGGLE_QT_HAS_QML=1
}
