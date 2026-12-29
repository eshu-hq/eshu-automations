// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import { getActiveTraceContext, type TraceContext } from "./trace.js";

export type LogSeverityText = "DEBUG" | "INFO" | "WARN" | "ERROR";

export const SEVERITY_NUMBERS: Readonly<Record<LogSeverityText, number>> = {
  DEBUG: 5,
  INFO: 9,
  WARN: 13,
  ERROR: 17,
};

export const CANONICAL_SERVICE_NAMESPACE = "eshu";
export const DEFAULT_SERVICE_NAME = "eshu-automations";

export type ErrorClass =
  | "upstream_http_4xx"
  | "upstream_http_5xx"
  | "timeout"
  | "network_error"
  | "invalid_input"
  | "not_configured"
  | "mcp_error"
  | "internal_error";

export interface CanonicalLogRecord {
  timestamp: string;
  severity_text: LogSeverityText;
  severity_number: number;
  body: string;
  service_name: string;
  service_namespace: "eshu";
  component: string;
  runtime_role: string;
  trace_id?: string;
  span_id?: string;
  [key: string]: unknown;
}

export interface StructuredLoggerOptions {
  serviceName?: string;
  component: string;
  runtimeRole: string;
  minLevel?: LogSeverityText;
  writer?: (line: string, severity: LogSeverityText) => void;
  redactSecrets?: ReadonlyArray<string | null | undefined>;
}

const FORBIDDEN_KEY_TOKENS = new Set([
  "text",
  "payload",
  "token",
  "secret",
  "password",
  "passwd",
  "credential",
  "credentials",
  "authorization",
  "signature",
  "cookie",
  "cookies",
]);

const FORBIDDEN_KEY_STEMS_PATTERN =
  /(?:rawtext|commandtext|usertext|slashtext|rawbody|payload|token|apikey|secret|password|passwd|credential|authorization|authheader|signature|cookie|responseurl|webhookurl)/;

const SAFE_TEXT_COMPOUND_KEYS = new Set(["context", "tracecontext"]);

export function isForbiddenLogKey(key: string): boolean {
  const split = key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
  const tokens = split.split(/[^a-z0-9]+/).filter(Boolean);
  for (const token of tokens) {
    if (FORBIDDEN_KEY_TOKENS.has(token)) {
      return true;
    }
  }
  const compact = tokens.join("");
  if (FORBIDDEN_KEY_STEMS_PATTERN.test(compact)) {
    return true;
  }
  return compact.includes("text") && !SAFE_TEXT_COMPOUND_KEYS.has(compact);
}

const SECRET_VALUE_PATTERNS: ReadonlyArray<{ pattern: RegExp; replacement: string }> = [
  { pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, replacement: "Bearer [REDACTED]" },
  { pattern: /\bBasic\s+[A-Za-z0-9+/=]+/gi, replacement: "Basic [REDACTED]" },
  { pattern: /\bxox[a-zA-Z]-[A-Za-z0-9-]{8,}\b/g, replacement: "[REDACTED]" },
  {
    pattern: /https?:\/\/hooks\.slack\.com\/(?:services|commands|actions)\/[^\s"'`]+/gi,
    replacement: "[REDACTED_SLACK_URL]",
  },
  {
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})\b/g,
    replacement: "[REDACTED]",
  },
  {
    pattern: /\b(?:eshu_[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{12,})\b/gi,
    replacement: "[REDACTED]",
  },
  { pattern: /\bv0=[0-9a-f]{16,}\b/gi, replacement: "v0=[REDACTED]" },
  {
    pattern: /([?&](?:token|api_?key|secret|signature|auth|password)=)[^&\s"'`]+/gi,
    replacement: "$1[REDACTED]",
  },
  {
    pattern: /(https?:\/\/)([^:@/\s]+:[^@/\s]+)@/gi,
    replacement: "$1[REDACTED]@",
  },
];

const LEVEL_ORDER: Readonly<Record<LogSeverityText, number>> = {
  DEBUG: 0,
  INFO: 1,
  WARN: 2,
  ERROR: 3,
};

export function parseLogLevel(raw: string | undefined, fallback: LogSeverityText = "INFO"): LogSeverityText {
  const normalized = (raw ?? "").trim().toUpperCase();
  if (normalized === "DEBUG" || normalized === "INFO" || normalized === "WARN" || normalized === "ERROR") {
    return normalized;
  }
  return fallback;
}

export function redactSensitiveText(
  input: string,
  extraSecrets?: ReadonlyArray<string>,
): string {
  let out = input;
  if (extraSecrets) {
    for (const secret of extraSecrets) {
      if (secret && secret.length >= 4 && out.includes(secret)) {
        out = out.split(secret).join("[REDACTED]");
      }
    }
  }
  for (const { pattern, replacement } of SECRET_VALUE_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

function sanitizeAttributeValue(
  value: unknown,
  extraSecrets: ReadonlyArray<string>,
  depth = 0,
): unknown {
  if (depth > 4) return "[TRUNCATED]";
  if (value === null || value === undefined) return undefined;
  if (typeof value === "string") {
    return redactSensitiveText(value, extraSecrets);
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeAttributeValue(item, extraSecrets, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (isForbiddenLogKey(k)) {
        out[k] = "[REDACTED]";
        continue;
      }
      const sanitized = sanitizeAttributeValue(v, extraSecrets, depth + 1);
      if (sanitized !== undefined) {
        out[k] = sanitized;
      }
    }
    return out;
  }
  return redactSensitiveText(String(value), extraSecrets);
}

export function classifyError(err: unknown): { errorClass: ErrorClass; httpStatus?: number } {
  if (err && typeof err === "object") {
    const rec = err as { name?: unknown; status?: unknown; message?: unknown };
    if (typeof rec.status === "number" && Number.isInteger(rec.status)) {
      if (rec.status >= 500) {
        return { errorClass: "upstream_http_5xx", httpStatus: rec.status };
      }
      if (rec.status >= 400) {
        return { errorClass: "upstream_http_4xx", httpStatus: rec.status };
      }
    }
    if (rec.name === "AbortError") {
      return { errorClass: "timeout" };
    }
    const msg = typeof rec.message === "string" ? rec.message : "";
    const httpMatch = /\bHTTP\s+(\d{3})\b/.exec(msg);
    if (httpMatch) {
      const status = Number(httpMatch[1]);
      if (status >= 500) return { errorClass: "upstream_http_5xx", httpStatus: status };
      if (status >= 400) return { errorClass: "upstream_http_4xx", httpStatus: status };
    }
    if (/ESHU_URL is not configured/i.test(msg)) {
      return { errorClass: "not_configured" };
    }
    if (/Invalid CVE identifier/i.test(msg)) {
      return { errorClass: "invalid_input" };
    }
    if (/\bMCP\b|Eshu tool error/i.test(msg)) {
      return { errorClass: "mcp_error" };
    }
    if (/abort|timed?\s*out/i.test(msg)) {
      return { errorClass: "timeout" };
    }
    if (/ECONNREFUSED|ENOTFOUND|ECONNRESET|fetch failed|network/i.test(msg)) {
      return { errorClass: "network_error" };
    }
  }
  return { errorClass: "internal_error" };
}

const RESERVED_TOP_LEVEL_KEYS = new Set([
  "timestamp",
  "severity_text",
  "severity_number",
  "body",
  "service_name",
  "service_namespace",
  "component",
  "runtime_role",
  "trace_id",
  "span_id",
]);

export class StructuredLogger {
  private readonly serviceName: string;
  private readonly component: string;
  private readonly runtimeRole: string;
  private readonly minLevel: LogSeverityText;
  private readonly writer: (line: string, severity: LogSeverityText) => void;
  private readonly redactSecrets: string[];

  constructor(options: StructuredLoggerOptions) {
    this.serviceName =
      options.serviceName?.trim() ||
      process.env.ESHU_SERVICE_NAME?.trim() ||
      process.env.OTEL_SERVICE_NAME?.trim() ||
      DEFAULT_SERVICE_NAME;
    this.component = options.component;
    this.runtimeRole = options.runtimeRole;
    this.minLevel =
      options.minLevel ??
      parseLogLevel(process.env.ESHU_LOG_LEVEL ?? process.env.LOG_LEVEL, "INFO");
    this.writer = options.writer ?? ((line) => process.stderr.write(line + "\n"));
    this.redactSecrets = Array.from(
      new Set(
        (options.redactSecrets ?? [])
          .filter((s): s is string => typeof s === "string" && s.trim().length >= 4)
          .map((s) => s.trim()),
      ),
    );
  }

  public child(overrides: {
    component?: string;
    runtimeRole?: string;
    redactSecrets?: ReadonlyArray<string | null | undefined>;
  }): StructuredLogger {
    return new StructuredLogger({
      serviceName: this.serviceName,
      component: overrides.component ?? this.component,
      runtimeRole: overrides.runtimeRole ?? this.runtimeRole,
      minLevel: this.minLevel,
      writer: this.writer,
      redactSecrets: [...this.redactSecrets, ...(overrides.redactSecrets ?? [])],
    });
  }

  public emit(
    severity: LogSeverityText,
    body: string,
    attrs?: Record<string, unknown>,
    traceCtx?: TraceContext,
  ): void {
    if (LEVEL_ORDER[severity] < LEVEL_ORDER[this.minLevel]) {
      return;
    }

    const activeTrace = traceCtx ?? getActiveTraceContext();
    const record: CanonicalLogRecord = {
      timestamp: new Date().toISOString(),
      severity_text: severity,
      severity_number: SEVERITY_NUMBERS[severity],
      body: redactSensitiveText(body, this.redactSecrets),
      service_name: this.serviceName,
      service_namespace: CANONICAL_SERVICE_NAMESPACE,
      component: this.component,
      runtime_role: this.runtimeRole,
    };

    if (activeTrace) {
      record.trace_id = activeTrace.traceId;
      record.span_id = activeTrace.spanId;
    }

    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (RESERVED_TOP_LEVEL_KEYS.has(key)) continue;
        if (isForbiddenLogKey(key)) continue;
        const sanitized = sanitizeAttributeValue(value, this.redactSecrets);
        if (sanitized !== undefined) {
          record[key] = sanitized;
        }
      }
    }

    this.writer(JSON.stringify(record), severity);
  }

  public debug(body: string, attrs?: Record<string, unknown>, traceCtx?: TraceContext): void {
    this.emit("DEBUG", body, attrs, traceCtx);
  }

  public info(body: string, attrs?: Record<string, unknown>, traceCtx?: TraceContext): void {
    this.emit("INFO", body, attrs, traceCtx);
  }

  public warn(body: string, attrs?: Record<string, unknown>, traceCtx?: TraceContext): void {
    this.emit("WARN", body, attrs, traceCtx);
  }

  public error(body: string, attrs?: Record<string, unknown>, traceCtx?: TraceContext): void {
    this.emit("ERROR", body, attrs, traceCtx);
  }
}
