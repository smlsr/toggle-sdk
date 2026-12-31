# Toggle C++17/C++20 Zero-Trust Desktop SDK (`sdks/cpp`)

Cross-platform, **100% in-memory** C++17 Desktop Feature Flag SDK for [Toggle](https://github.com/smlsr/toggle-sdk) supporting pre-login global settings (`client_global`) and post-login user/client settings (`client_authenticated`) beyond corporate VPN controls.

## Security & Architecture Highlights

- **100% In-Memory Only (Zero Disk Cache, Zero OS Vaults):** Neither authentication tokens (`toggle::SecureString`) nor evaluated flag snapshots are ever written to disk, registry, Windows Credential Manager, macOS Keychain, or Linux `libsecret`. App restarts always require re-authentication.
- **Immediate RAM Scrub on Logout / Exit:** `ClearIdentity()` and `~ToggleDesktopClient()` wipe token bytes with `SecureZeroMemory` (Windows), `memset_s` (macOS), or `explicit_bzero` (Linux), drop all `client_authenticated` flags atomically back to the `client_global` RAM snapshot, and optionally fire best-effort `POST /ofrep/v1/desktop/revoke`.
- **Fail-Closed Key Guardrail:** `ToggleDesktopClient::Create()` refuses to initialize with privileged keys (`tgl_sdk_*`, `tgl_rly_*`, `tgl_svc_*`, `tgl_ing_*`, `tgl_scim_*`). Only publishable `tgl_client_<env>_*` keys are permitted.
- **Dual Cryptographic Identity Binding:**
  - **Mode A (`AuthIdentity::FromOidcBearer`)**: Presents `Authorization: Bearer <OIDC-JWT>` alongside `X-Toggle-Client-Key`.
  - **Mode B (`AuthIdentity::FromSignedContextToken`)**: Presents backend-minted `X-Toggle-Context-Token` alongside `X-Toggle-Client-Key`.
- **Zero-Bloat Platform Transports + Opt-In Qt Integration:**
  - Native **WinHTTP** on Windows (zero external DLL dependencies) + **`libcurl`** on macOS/Linux.
  - Pluggable `toggle::IHttpTransport` and `toggle::ICallbackDispatcher` interfaces.
  - Optional Qt6/Qt5 target (`-DTOGGLE_WITH_QT=ON`, `OFF` by default) providing `toggle::qt::QtCallbackDispatcher`, `toggle::qt::QtSignalBridge`, and `toggle::qt::QtNetworkTransport`.
- **TLS 1.2+/1.3 + Optional SPKI Pinning (`>= 2` pins) & mTLS:** Blocks local MITM debugging proxies when enabled.

## Quickstart with CMake `FetchContent`

```cmake
include(FetchContent)
FetchContent_Declare(
  toggle_desktop_sdk
  GIT_REPOSITORY https://github.com/smlsr/toggle-sdk.git
  GIT_TAG        v1.0.8
  SOURCE_SUBDIR  sdks/cpp
)
set(TOGGLE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
# Optional for Qt apps: set(TOGGLE_WITH_QT ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(toggle_desktop_sdk)

target_link_libraries(my_desktop_app PRIVATE toggle::desktop_sdk)
# Optional Qt target: target_link_libraries(my_desktop_app PRIVATE toggle::qt_integration)
```

## Local Build & Test

```bash
(
  cmake -S sdks/cpp -B /tmp/toggle-cpp-build -G Ninja \
    -DTOGGLE_BUILD_TESTS=ON \
    -DTOGGLE_WARNINGS_AS_ERRORS=ON \
    -DTOGGLE_WITH_QT=OFF
  cmake --build /tmp/toggle-cpp-build
  ctest --test-dir /tmp/toggle-cpp-build --output-on-failure
)
```

To enable the optional Qt6/Qt5 integration tests:

```bash
(
  cmake -S sdks/cpp -B /tmp/toggle-cpp-qt-build -G Ninja \
    -DTOGGLE_BUILD_TESTS=ON \
    -DTOGGLE_WARNINGS_AS_ERRORS=ON \
    -DTOGGLE_WITH_QT=ON
  cmake --build /tmp/toggle-cpp-qt-build
  ctest --test-dir /tmp/toggle-cpp-qt-build --output-on-failure
)
```

## License

MIT — applies strictly to this client SDK wrapper (see `LICENSE` and `NOTICE`).
