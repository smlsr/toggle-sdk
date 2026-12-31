# Toggle SDK Runnable Examples Cookbook

Complete, runnable, MIT-licensed examples demonstrating every Toggle feature-flag type, multi-dimensional targeting context, A/B experiment telemetry, prerequisite feature graphs, **Hybrid Standard + Big Segments** (`ModeLocal` zero-RTT replica & `ModeOFREP`), **ADR-0013 Browser BFF `/v1/flags` + SSE**, and **`flag-guard` static policy enforcement**.

## Pattern & Flag-Type Matrix

| Capability / Flag Type | Go (`examples/go`) | Node / TypeScript (`examples/node`) | React / Web (`examples/web-react`) | Python (`examples/python`) | `flag-guard` (`examples/flag-guard`) |
| --- | --- | --- | --- | --- | --- |
| **Boolean Flags** (`HOS-4101` release gate, `ops-kill-legacy-ivr` kill-switch, offline fallback) | `main.go`, `flags_demo.go` (`BooleanValueDetails`, `BooleanValue`) | `src/demo.ts` (`runDemo`, `getBooleanDetails`, `getBooleanValue`) | `src/App.tsx` (`useBooleanFlag("HOS-4101", false)`) | `demo.py` (`run_demo`, `get_boolean_details`, `get_boolean_value`) | `flags.yaml` (`HOS-4101`, `ops-kill-legacy-ivr`) |
| **String Flags** (`HOS-4102` AI model routing: `claude-opus-5-5`/`gpt-5.4`/`gemini-4-neon`; `HOS-4105` queue routing) | `main.go`, `flags_demo.go` (`StringValue`) | `src/demo.ts` (`getStringValue`) | `src/App.tsx` (`useStringFlag("HOS-4102", ...)`) | `demo.py` (`get_string_value`) | `flags.yaml` (`HOS-4102`) |
| **Number Flags (`Int` & `Float`)** (`HOS-4103` rate limits, `HOS-4106` confidence threshold `0.82`/`0.90`) | `main.go`, `flags_demo.go` (`IntValue`, `FloatValue`) | `src/demo.ts` (`getNumberValue`) | `src/App.tsx` (`useNumberFlag("HOS-4103", 600)`) | `demo.py` (`get_integer_value`, `get_float_value`) | `flags.yaml` |
| **Structured JSON / Object Flags** (`HOS-4104` typed SLA & UI theme payload with safe fallback) | `flags_demo.go` (`EvaluateSLAConfig` -> `SLAConfig`) | `src/demo.ts` (`evaluateSLAConfig` -> `SLAConfig`) | `src/App.tsx` (`useObjectFlag<SLAConfig>("HOS-4104", ...)`) | `demo.py` (`evaluate_sla_config` -> `SLAConfig`) | `flags.yaml` |
| **Multi-Dimensional Evaluation Context** (`tenantId`, `lobId`, `userId`, `role`, `siteId`, `queueId`, `channel`, `emailHash`) | `flags_demo.go` (`BuildRichEvalContext`) | `src/demo.ts` (`buildRichEvalContext`) | BFF-evaluated (zero PII/cohorts in browser) | `demo.py` (`build_rich_eval_context`) | `src/checkout.py` |
| **A/B Multivariate Experiments & Sticky Bucketing + OTel Metrics** (`HOS-4107`) | `flags_demo.go` (`EvaluateExperimentWithTelemetry`) | `src/demo.ts` (`evaluateExperimentWithTelemetry`) | `src/App.tsx` (`useStringFlag("HOS-4107", ...)`) | `demo.py` (`evaluate_experiment_with_telemetry`) | `flags.yaml` |
| **Feature-Graph Prerequisite Flags** (`HOS-4108` depends on `HOS-4101`, `PREREQUISITE_FAILED` safe fallback) | `main.go`, `examples_test.go` (`HOS-4108`) | `src/demo.ts`, `tests/examples.test.ts` (`HOS-4108`) | BFF-evaluated | `demo.py`, `test_examples.py` (`HOS-4108`) | `flags.yaml` |
| **Tier 1 Standard Segments & Tier 2 Big Segments** (`ModeLocal`, `ModeOFREP`, `BIG_SEGMENT_STALE`) | `flags_demo.go` (`DemoSegmentReplica`) + `examples_test.go` | `src/demo.ts` (`demoSegmentReplica`) + `tests/examples.test.ts` | `src/App.tsx` (`useBigSegmentsStatus()`) | `demo.py` (`demo_segment_replica`) + `test_examples.py` | `.toggle.yaml` `segments:` |
| **Ingress Anti-Spoofing (`ADR-0030`)** (stripping `toggle.*` / `gofeatureflag.currentDateTime`) | Automatic in SDK + verified in `examples_test.go` | Automatic in SDK + verified in `tests/examples.test.ts` | Automatic in `ofrep` mode | Automatic in SDK + verified in `test_examples.py` | `flag-guard audit` (`reserved-context-key`) |
| **Browser BFF `/v1/flags` + Live SSE Updates** | `flags_demo.go` (`NewBFFMux`, `SSEBroadcaster`) | `src/demo.ts` (`evaluateBFFSnapshot`, `createDemoExpressBFFHandler`, `createDemoFetchBFFHandler`) | `src/App.tsx` (`ToggleProvider` + SSE) | `demo.py` (`fastapi_bff_flags_handler`, `create_demo_wsgi_bff_app`) | Browser allow-list check |

## Running All Examples Locally

### 1. Go (`examples/go`)

```bash
cd examples/go
go run .
go test -race -v ./...
```

### 2. Node.js / TypeScript (`examples/node`)

```bash
cd examples/node
npm install
npm run typecheck
npm test
npm run demo
```

### 3. React 19 / Web (`examples/web-react`)

```bash
cd examples/web-react
npm install
npm run typecheck
npm test
```

### 4. Python (`examples/python`)

```bash
cd examples/python
PYTHONPATH=../../sdks/python/src python3 demo.py
PYTHONPATH=../../sdks/python/src:. pytest -v
```

### 5. Native C++17 Desktop (`examples/cpp-desktop`)

```bash
(
  cmake -S examples/cpp-desktop -B /tmp/toggle-cpp-example
  cmake --build /tmp/toggle-cpp-example --parallel
  /tmp/toggle-cpp-example/cpp_desktop_demo
)
```

Demonstrates the full 100% in-memory lifecycle (ADR-0031): pre-login `client_global` evaluation over a publishable `tgl_client_*` key, authenticated `SetAuthenticatedIdentity(...)` (Mode A OIDC Bearer JWT or Mode B `X-Toggle-Context-Token`), `ClearIdentity()` zero-byte RAM scrubbing on logout, OpenFeature C++ adapter, and Watcher telemetry.

### 6. Qt 6 / Qt 5 Widgets & QML Desktop (`examples/qt-desktop`)

```bash
(
  cmake -S examples/qt-desktop -B /tmp/toggle-qt-example -G Ninja
  cmake --build /tmp/toggle-qt-example --parallel
  QT_QPA_PLATFORM=offscreen /tmp/toggle-qt-example/toggle_qt_desktop_example --smoke-test
)
```

Demonstrates `Toggle::toggle_qt` (`toggle::qt::Client`), GUI-thread signal marshaling (`Qt::QueuedConnection`), Qt Widgets (`MainWindow`), reactive QML bindings (`ToggleFlags.revision` in `Main.qml`), Mode A/B auth (`setAccessToken`, `setContext`, `clearSession`), and strict zero-disk-footprint operation (zero `QSettings` / `QStandardPaths`).

### 7. `flag-guard` Static Verification (`examples/flag-guard`)

```bash
(
  PYTHONPATH=tools/flag-guard python3 -m flag_guard.cli audit \
    --root examples/flag-guard \
    --today 2026-12-30
)
```

## Security Reminder (`ADR-0030`)

Never supply `toggle`, `toggle.*`, or `gofeatureflag.currentDateTime` in application evaluation contexts. All Toggle SDKs strip those reserved keys at ingress (emitting `toggle.segments.spoof.stripped{entry="sdk"}`), and `flag-guard` rejects them statically at PR and audit time. Always pass normal business attributes (`tenantId`, `lobId`, `userId`, `emailHash`, etc.) and let Toggle resolve Standard and Big Segments automatically.
