// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

export {
  CANONICAL_SERVICE_NAMESPACE,
  classifyError,
  DEFAULT_SERVICE_NAME,
  parseLogLevel,
  redactSensitiveText,
  SEVERITY_NUMBERS,
  StructuredLogger,
  type CanonicalLogRecord,
  type ErrorClass,
  type LogSeverityText,
  type StructuredLoggerOptions,
} from "./logger.js";
export {
  BOT_DURATION_BUCKETS,
  MetricsRegistry,
  OPERATION_DURATION_BUCKETS,
  PROMETHEUS_CONTENT_TYPE,
  type BotOutcomeLabel,
  type BotRouteLabel,
  type EshuOperationLabel,
  type EshuOutcomeLabel,
  type EshuTransportLabel,
  type MetricsRegistryOptions,
  type SlashCommandLabel,
  type SlashModeLabel,
  type SlashOutcomeLabel,
  type StatusClassLabel,
} from "./metrics.js";
export {
  buildOutboundTraceHeaders,
  formatTraceparent,
  generateSpanId,
  generateTraceId,
  getActiveTraceContext,
  parseTraceparent,
  runWithTraceContext,
  sanitizeTracestate,
  startChildSpanContext,
  startRootTraceContext,
  type TraceContext,
} from "./trace.js";
