# Toggle Public SDK & `flag-guard` Distribution (`smlsr/toggle-sdk`)

Automated public client-SDK and static-hygiene linter distribution mirror published from `TTEC-Digital-Humanify/toggle`.

- **Current Release:** `1.0.0.3.4f4ea63` (semver tag `v1.0.3`, Go SDK tag `sdks/go/v1.0.3`, floating major tag `v1`)
- **Zero Auth Required:** Works directly from external AI coding workers, GitHub Actions, Bitbucket Pipelines, and developer laptops with no `GOPRIVATE`, private git tokens, or registry logins.
- **Contents:** Thin client SDKs (`sdks/go`, `sdks/web`, `sdks/node`, `sdks/python`), `tools/flag-guard` v2, reusable workflow `.github/workflows/flag-guard-reusable.yml`, and prebuilt verifiable artifacts under `packages/` (verified via `packages/SHA256SUMS`). Contains zero internal Toggle control-plane code, Terraform, or credentials.

## Quick Install

### Go Backend (`go 1.26+`)

```bash
(
  go get github.com/smlsr/toggle-sdk/sdks/go@v1.0.3
  go get github.com/open-feature/go-sdk@v1.21.0
  go mod edit -replace github.com/nikunjy/rules=github.com/go-feature-flag/rules@v0.0.0-20261213172105-a3e13064ce93
  go mod tidy
)
```

> **Mandatory `go.mod` replace directive:** Because Go does not propagate `replace` directives from dependencies, every Go module importing `github.com/smlsr/toggle-sdk/sdks/go` or `github.com/thomaspoignant/go-feature-flag` must declare `replace github.com/nikunjy/rules => github.com/go-feature-flag/rules v0.0.0-20261213172105-a3e13064ce93` (enforced by `flag-guard` rule `FG-08`).

### Web / React 19 UI (`@ttec/toggle-web`)

```bash
npm install https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.3/packages/ttec-toggle-web-1.0.3.tgz
# Or with pnpm:
# pnpm add https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.3/packages/ttec-toggle-web-1.0.3.tgz
```

### Node.js / BFF (`@ttec/toggle-node`)

```bash
npm install https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.3/packages/ttec-toggle-node-1.0.3.tgz
# Or with pnpm:
# pnpm add https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.3/packages/ttec-toggle-node-1.0.3.tgz
```

### Python Backend / ML (`ttec-toggle`)

```bash
pip install https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.3/packages/ttec_toggle-1.0.0.3-py3-none-any.whl
```

### `flag-guard` v2 CLI & GitHub Actions Reusable Workflow

```bash
pip install https://raw.githubusercontent.com/smlsr/toggle-sdk/v1.0.3/packages/ttec_toggle_flag_guard-1.0.0.3-py3-none-any.whl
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

The Toggle client SDK wrappers (`sdks/go`, `sdks/web`, `sdks/node`, `sdks/python`) and `flag-guard` CLI (`tools/flag-guard`) distributed in this repository are licensed under the **MIT License** (see [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE)).

This MIT License applies strictly and exclusively to the Toggle client SDK and `flag-guard` CLI wrapper code distributed in these SDK packages. It grants no license, right, or interest in the Toggle server, control plane, governance engine, console UI, specifications, trademarks, or any other TTEC Digital software or services.
