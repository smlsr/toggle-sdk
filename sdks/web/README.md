# `@ttec/toggle-web` — Toggle Browser & React 19 SDK

Dormant-safe browser feature-flag client and React 19 hooks (`ToggleProvider`, `ToggleWebClient`, `useBooleanFlag`, `useToggleState`, and `@ttec/toggle-web/testing`) with ETag/304 conditional polling, optional SSE live refresh, and OpenTelemetry metrics.

Browsers never receive server SDK keys (`tgl_sdk_*`); point `ToggleWebClient` at your backend/BFF keyless `GET /v1/flags` snapshot endpoint or SSR bootstrap payload.
