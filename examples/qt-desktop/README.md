# Toggle Qt Desktop Example (`examples/qt-desktop`)

Runnable Qt Widgets desktop example demonstrating `Toggle::toggle_qt` (`toggle::qt::Client`), thread-safe Qt signal updates (`flagsUpdated`, `flagChanged`, `stateChanged`, `errorOccurred`), Mode A / Mode B token handling (`setAccessToken`, `clearSession`), a reference Qt Quick / QML reactive view (`Main.qml`), and the 5-component Toggle version footer — with **zero disk footprint**.

## Build & Run (Headless Smoke Test)

```bash
(
  cmake -S examples/qt-desktop -B /tmp/toggle-qt-example-build -G Ninja
  cmake --build /tmp/toggle-qt-example-build
  QT_QPA_PLATFORM=offscreen /tmp/toggle-qt-example-build/toggle_qt_desktop_example --smoke-test
)
```

## Run Against a Live Toggle Endpoint

```bash
(
  TOGGLE_ENDPOINT="https://flags.humanify.com" \
  TOGGLE_CLIENT_KEY="tgl_client_dev_..." \
  /tmp/toggle-qt-example-build/toggle_qt_desktop_example
)
```
