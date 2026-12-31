# Toggle C++ Desktop Example (`examples/cpp-desktop`)

Demonstrates the complete 100% in-memory lifecycle of the Toggle C++ Desktop SDK (`sdks/cpp`):

1. Startup with publishable `tgl_client_<env>_*` key -> evaluates `client_global` pre-login flags immediately.
2. Reactive RAII `SubscribeFlagChanged` notifications.
3. Post-login identity binding via Mode A (`TOGGLE_OIDC_JWT`) or Mode B (`TOGGLE_CONTEXT_TOKEN`).
4. Clean logout via `ClearIdentity()` (wipes token bytes in RAM, reverts instantaneously to `client_global` flags, and revokes token JTI on Toggle).

## Build & Run

```bash
(
  cmake -S examples/cpp-desktop -B /tmp/cpp-desktop-demo-build -G Ninja
  cmake --build /tmp/cpp-desktop-demo-build
  TOGGLE_ENDPOINT="https://toggle.corp.internal" \
  TOGGLE_CLIENT_KEY="tgl_client_dev_..." \
  TOGGLE_CONTEXT_TOKEN="<optional-mode-b-jws>" \
  /tmp/cpp-desktop-demo-build/cpp_desktop_demo
)
```
