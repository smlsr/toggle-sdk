# Toggle `flag-guard` v2

Static feature-flag policy, lifecycle, and consumer `go.mod` hygiene checker for TTEC Toggle.

## Capabilities

- **100% backward compatible** with the original `flag-guard` sample CLI (`pr`, `audit`, exit codes `0`/`1`/`2`, `GITHUB_STEP_SUMMARY`) and test contract.
- **Multi-language AST/regex scanner**: Go (`r.Context()` / nested args), Python (`ast` + regex fallback), TypeScript/React (`useFlag`, `useSuspenseFlag`, `use*FlagValue`, `get*Value`), and YAML/Helm values & templates, plus browser allow-list extraction and literal default drift detection.
- **Policy checks**: undeclared flags, stale/expired flags, permanent flags misclassified as release flags, orphaned flags with zero code references, missing enablement/removal Jira or GitHub/Bitbucket PR links, flag-set membership (`.toggle.yaml`), and browser-visible boolean rules.
- **Consumer `go.mod` hygiene**: fails any Go module importing `github.com/thomaspoignant/go-feature-flag` without `replace github.com/nikunjy/rules => github.com/go-feature-flag/rules v0.0.0-20261213172105-a3e13064ce93`.
- **Sources**: live Toggle API (`/api/v1/projects/{p}/flags` + `/api/v1/projects/{p}/flag-guard/report`), local YAML/JSON manifest (`--manifest`), Jira REST v3 (with retry/backoff), and legacy `flags/registry.yaml`.
- **Output formats**: `text`, `markdown`, `json`, `sarif` (SARIF 2.1.0), `github` (GitHub Actions annotations), and `bitbucket` (Bitbucket Code Insights JSON).
- **Observability & versioning**: OpenTelemetry OTLP/HTTP metrics export (`toggle.flag_guard.findings`, `toggle.flag_guard.scanned_files`, `service.version = 1.0.0.1.<hash>`) and `flag-guard --version`.

## Usage

```bash
pip install -e tools/flag-guard
flag-guard --version
flag-guard pr --base origin/main --source toggle --project hos --format markdown --upload-report
flag-guard audit --root . --manifest flags/manifest.yaml --format sarif --output flag-guard.sarif
```
