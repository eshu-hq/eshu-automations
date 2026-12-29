// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";

export interface TraceContext {
  traceId: string;
  spanId: string;
  traceFlags: string;
  tracestate?: string;
}

const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i;
const ALL_ZERO_TRACE_ID = "00000000000000000000000000000000";
const ALL_ZERO_SPAN_ID = "0000000000000000";
const MAX_TRACESTATE_LEN = 512;

const traceStorage = new AsyncLocalStorage<TraceContext>();

export function generateTraceId(): string {
  for (;;) {
    const id = crypto.randomBytes(16).toString("hex");
    if (id !== ALL_ZERO_TRACE_ID) return id;
  }
}

export function generateSpanId(): string {
  for (;;) {
    const id = crypto.randomBytes(8).toString("hex");
    if (id !== ALL_ZERO_SPAN_ID) return id;
  }
}

export function sanitizeTracestate(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.replace(/[\r\n]+/g, "").trim();
  if (!cleaned || cleaned.length > MAX_TRACESTATE_LEN) return undefined;
  return cleaned;
}

export function parseTraceparent(header: string | undefined): TraceContext | null {
  if (!header) return null;
  const match = TRACEPARENT_RE.exec(header.trim());
  if (!match) return null;
  const traceId = match[1].toLowerCase();
  const spanId = match[2].toLowerCase();
  const traceFlags = match[3].toLowerCase();
  if (traceId === ALL_ZERO_TRACE_ID || spanId === ALL_ZERO_SPAN_ID) {
    return null;
  }
  return { traceId, spanId, traceFlags };
}

export function formatTraceparent(ctx: TraceContext): string {
  return `00-${ctx.traceId}-${ctx.spanId}-${ctx.traceFlags}`;
}

export function getActiveTraceContext(): TraceContext | undefined {
  return traceStorage.getStore();
}

export function runWithTraceContext<T>(ctx: TraceContext, fn: () => T): T {
  return traceStorage.run(ctx, fn);
}

/**
 * Starts a server/request trace context. If a valid inbound W3C `traceparent`
 * header is supplied, preserves its `traceId`, `traceFlags`, and optional
 * `tracestate` while minting a fresh local `spanId`. Otherwise generates a new
 * root trace context.
 */
export function startRootTraceContext(incoming?: {
  traceparent?: string;
  tracestate?: string;
}): TraceContext {
  const parsed = parseTraceparent(incoming?.traceparent);
  if (parsed) {
    const tracestate = sanitizeTracestate(incoming?.tracestate);
    return {
      traceId: parsed.traceId,
      spanId: generateSpanId(),
      traceFlags: parsed.traceFlags,
      ...(tracestate ? { tracestate } : {}),
    };
  }
  return {
    traceId: generateTraceId(),
    spanId: generateSpanId(),
    traceFlags: "01",
  };
}

/**
 * Starts a child span context for an outbound call, inheriting `traceId`,
 * `traceFlags`, and `tracestate` from `parent` or the active AsyncLocalStorage
 * context, or minting a fresh root context if none is active.
 */
export function startChildSpanContext(parent?: TraceContext): TraceContext {
  const base = parent ?? getActiveTraceContext();
  if (!base) {
    return startRootTraceContext();
  }
  return {
    traceId: base.traceId,
    spanId: generateSpanId(),
    traceFlags: base.traceFlags,
    ...(base.tracestate ? { tracestate: base.tracestate } : {}),
  };
}

export function buildOutboundTraceHeaders(ctx?: TraceContext): Record<string, string> {
  const active = ctx ?? getActiveTraceContext() ?? startRootTraceContext();
  const headers: Record<string, string> = {
    traceparent: formatTraceparent(active),
  };
  if (active.tracestate) {
    headers.tracestate = active.tracestate;
  }
  return headers;
}
