# Toggle `flag-guard` CI Example

This directory demonstrates how to configure `tools/flag-guard` for a Toggle-enabled repository to enforce:

1. **Manifest & lifecycle hygiene**: every evaluated flag key (`HOS-4101`, `HOS-4102`, `ops-kill-legacy-ivr`) is declared in `flags.yaml` and checked against stale-flag age limits (`stale_flag_days: 90`).
2. **Segment declaration validation**: every segment referenced by a flag in `flags.yaml` must exist, be `active` (not `archived`), and be allowed by `.toggle.yaml` `segments:`.
3. **ADR-0030 Anti-Spoofing (`reserved-context-key`)**: blocks PRs or repositories that write reserved context keys (`toggle`, `toggle.*`, `gofeatureflag.currentDateTime`) in Go, TypeScript/JavaScript, or Python source code.

## Running Locally or in CI

```bash
# Audit mode (scans the entire repository):
flag-guard audit --root examples/flag-guard --today 2026-12-30

# Pull-request diff mode (scans changed files + lines against origin/main):
flag-guard pr --root . --base origin/main --format sarif
```
