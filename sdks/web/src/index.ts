// SPDX-License-Identifier: MIT
export {
  ToggleWebClient,
  getDefaultWebClient,
  initFlags,
  refreshFlags,
  resolveFlagsEnabled,
} from "./client.js";
export {
  DEFAULT_OTEL_FLUSH_INTERVAL_MS,
  METRIC_EVALUATION_DURATION,
  METRIC_EVALUATIONS,
  METRIC_FLAG_MISSES,
  METRIC_FLAG_QUERIES,
  METRIC_PROVIDER_STATE,
  METRIC_SEGMENTS_SPOOF_STRIPPED,
  ToggleWebMetrics,
  resolveOtelFlushIntervalMs,
  type RecordedWebMetricEvent,
} from "./otel.js";
export {
  RESERVED_CURRENT_DATETIME,
  RESERVED_TOGGLE_KEY,
  RESERVED_TOGGLE_PREFIX,
  isReservedContextKey,
  sanitizeEvaluationContext,
  type SanitizeResult,
} from "./sanitize.js";
export {
  DEFAULT_MAX_WATCHER_UNKNOWN_KEYS,
  DEFAULT_WATCHER_FLUSH_INTERVAL_MS,
  WATCHER_OVERFLOW_FLAG_KEY,
  WatcherTelemetry,
  classifyWatcherOutcome,
  deriveWatcherEndpoint,
  type WatcherBatchPayload,
  type WatcherEvent,
  type WatcherOutcome,
  type WatcherTelemetryOptions,
  type WatcherValueKind,
} from "./watcher.js";
export {
  ToggleFlagsProvider,
  ToggleProvider,
  useBigSegmentsStatus,
  useBooleanFlag,
  useNumberFlag,
  useObjectFlag,
  useStringFlag,
  useToggleRefresh,
  useToggleState,
  useToggleVersion,
  type ToggleProviderProps,
} from "./react.js";
export {
  assertNever,
  parseBigSegmentsStatus,
  type BigSegmentsStatus,
  type EvaluationReason,
  type EvaluationResult,
  type EventSourceLike,
  type FlagEntry,
  type FlagSnapshot,
  type FlagValue,
  type RefreshMode,
  type ToggleAppConfig,
  type ToggleProviderState,
  type ToggleWebClientOptions,
} from "./types.js";
export {
  INSTRUMENTATION_SCOPE_NAME,
  VERSION,
  VERSION_HEADER,
  validateVersion,
} from "./version.js";
