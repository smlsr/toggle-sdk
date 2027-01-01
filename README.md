# Toggle Public SDK & `flag-guard` Distribution (`smlsr/toggle-sdk`)

Automated public client-SDK and static-hygiene linter distribution mirror published from `TTEC-Digital-Humanify/toggle`.

- **Current Release:** `1.0.0.20.ff21ffd` (semver tag `v1.0.20`, Go SDK tag `sdks/go/v1.0.20`, floating major tag `v1`)
- **Zero Auth Required:** Works directly from external AI coding workers, GitHub Actions, Bitbucket Pipelines, and developer laptops with no `GOPRIVATE`, private git tokens, or registry logins.
- **Contents:** Thin client SDKs (`sdks/go`, `sdks/web`, `sdks/node`, `sdks/python`, `sdks/cpp` C++17/C++20 Zero-Trust 100% In-Memory Desktop SDK, and `sdks/qt` Qt 6 / Qt 5 Widgets & QML SDK) with Hybrid Standard + Big Segments support & ADR-0030/ADR-0031 anti-spoofing, shared golden conformance vectors (`sdks/conformance/`), runnable MIT-licensed multi-language cookbook (`examples/`), `tools/flag-guard` v2, reusable workflow `.github/workflows/flag-guard-reusable.yml`, and prebuilt verifiable artifacts under `packages/` (verified via `packages/SHA256SUMS`). Contains zero internal Toggle control-plane code, Terraform, or credentials.

## Runnable Examples Cookbook (`examples/`)

See [`examples/README.md`](./examples/README.md) for runnable end-to-end projects showing every Toggle flag type (`boolean`, `string`, `int`/`float`, structured JSON `object`), multi-dimensional evaluation context, A/B experiments + OpenTelemetry metrics, feature-graph prerequisites, Tier 1 Standard Segments & Tier 2 Big Segments (`ModeLocal` replica + `ModeOFREP` + `BIG_SEGMENT_STALE` fail-closed), BFF `/v1/flags` + SSE bridges, native C++17 & Qt 6/Qt 5 desktop pre-login + authenticated Mode A/B lifecycle, and `flag-guard` CI enforcement across:

- [`examples/go/`](./examples/go/)
- [`examples/node/`](./examples/node/)
- [`examples/web-react/`](./examples/web-react/)
- [`examples/python/`](./examples/python/)
- [`examples/cpp-desktop/`](./examples/cpp-desktop/)
- [`examples/qt-desktop/`](./examples/qt-desktop/)
- [`examples/flag-guard/`](./examples/flag-guard/)

## Quick Install

### Go Backend (`go 1.26+`)

```bash
(
  go get github.com/smlsr/toggle-sdk/sdks/go@v1.0.20
  go get github.com/open-feature/go-sdk@v1.21.0
  go mod edit -replace github.com/nikunjy/rules=github.com/go-feature-flag/rules@v0.0.0-20261213172105-a3e13064ce93
  go mod tidy
)
```

> **Mandatory `go.mod` replace directive:** Because Go does not propagate `replace` directives from dependencies, every Go module importing `github.com/smlsr/toggle-sdk/sdks/go` or `github.com/thomaspoignant/go-feature-flag` must declare `replace github.com/nikunjy/rules => github.com/go-feature-flag/rules v0.0.0-20261213172105-a3e13064ce93` (enforced by `flag-guard` rule `FG-08`).

### Web / React 19 UI (`@ttec/toggle-web`)

```bash
npm install https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.20/packages/ttec-toggle-web-1.0.20.tgz
# Or with pnpm:
# pnpm add https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.20/packages/ttec-toggle-web-1.0.20.tgz
```

### Node.js / BFF (`@ttec/toggle-node`)

```bash
npm install https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.20/packages/ttec-toggle-node-1.0.20.tgz
# Or with pnpm:
# pnpm add https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.20/packages/ttec-toggle-node-1.0.20.tgz
```

### Python Backend / ML (`ttec-toggle`)

```bash
pip install https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.20/packages/ttec_toggle-1.0.0.20-py3-none-any.whl
```

### C++17/C++20 Native Desktop (`Toggle::toggle_cpp` / `toggle::desktop_sdk`)

```cmake
include(FetchContent)
FetchContent_Declare(
  toggle_desktop_sdk
  URL https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.20/packages/toggle-cpp-sdk-1.0.20.tar.gz
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
FetchContent_MakeAvailable(toggle_desktop_sdk)
target_link_libraries(my_desktop_app PRIVATE Toggle::toggle_cpp)
```

### Qt 6 / Qt 5 Desktop Widgets & QML (`Toggle::toggle_qt`)

```cmake
include(FetchContent)
FetchContent_Declare(
  toggle_qt_sdk
  URL https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.20/packages/toggle-qt-sdk-1.0.20.tar.gz
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
FetchContent_MakeAvailable(toggle_qt_sdk)
target_link_libraries(my_qt_app PRIVATE Toggle::toggle_qt Qt6::Widgets)
```

### `flag-guard` v2 CLI & GitHub Actions Reusable Workflow

```bash
pip install https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.20/packages/ttec_toggle_flag_guard-1.0.0.20-py3-none-any.whl
flag-guard --version
```

```yaml
jobs:
  flag-guard:
    uses: smlsr/toggle-sdk/.github/workflows/flag-guard-reusable.yml@v1
    with:
      mode: pr
      config: .toggle.yaml
    secrets:
      TOGGLE_SERVICE_KEY: ${{ secrets.TOGGLE_SERVICE_KEY }}
```

## License

The Toggle client SDK wrappers (`sdks/go`, `sdks/web`, `sdks/node`, `sdks/python`, `sdks/cpp`, `sdks/qt`), runnable SDK examples (`examples/`), and `flag-guard` CLI (`tools/flag-guard`) distributed in this repository are licensed under the **MIT License** (see [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE)).

This MIT License applies strictly and exclusively to the Toggle client SDK and `flag-guard` CLI wrapper code (and runnable SDK examples) distributed in these SDK packages. It grants no license, right, or interest in the Toggle server, control plane, governance engine, console UI, specifications, trademarks, or any other TTEC Digital software or services.
