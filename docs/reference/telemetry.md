# Telemetry Reference

`eshu-automations` ships with zero-runtime-dependency observability implemented in [`src/telemetry/`](../../src/telemetry/):

- **Prometheus metrics** served at `GET /metrics` by the interactive Slack bot server (`eshu-automations bot slack`)
- **W3C Trace Context** (`traceparent` and `tracestate`) extraction and outbound propagation across `EshuClient` (REST `/api/v0/...` and MCP `POST /mcp`)
- **Redacted canonical JSON logs** emitted to `stderr` matching Eshu's cross-service log schema

## Endpoints

When running `eshu-automations bot slack`, the HTTP server exposes:

| Endpoint | Method | Content-Type | Purpose |
| --- | --- | --- | --- |
| `/metrics` | `GET` | `text/plain; version=0.0.4; charset=utf-8` | Prometheus text exposition of bot, slash-command, and outbound Eshu API metrics |
| `/healthz` | `GET` | `application/json` | Liveness probe (`200` when the process is up) |
| `/readyz` | `GET` | `application/json` | Readiness probe (`200` when `ESHU_URL` is configured, `503` otherwise) |
| `/slack/commands` | `POST` | `application/json` | HMAC-SHA256-verified Slack slash-command receiver |

All metric families emit `# HELP` and `# TYPE` headers even on an idle process so scrapes always return a valid exposition document.

## Metrics Catalog

All metrics live in the `eshu_automations_` namespace and attach resource labels `service_name` (default `eshu-automations`) and `service_namespace="eshu"`. Every dynamic label is restricted to a closed vocabulary so user input can never explode series cardinality.

| Metric | Type | Labels (beyond `service_name`, `service_namespace`) | Buckets (seconds) | Description |
| --- | --- | --- | --- | --- |
| `eshu_automations_info` | Gauge | `runtime_role` (`bot` \| `automation` \| `cli`) | — | Static process identity metadata (`1`) |
| `eshu_automations_bot_requests_total` | Counter | `route`, `status_class`, `outcome` | — | HTTP requests handled by the Slack bot server |
| `eshu_automations_bot_request_duration_seconds` | Histogram | `route` | `0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10` | HTTP request handling latency for the Slack bot server |
| `eshu_automations_slash_commands_total` | Counter | `command`, `mode`, `outcome` | — | Slack slash commands processed |
| `eshu_automations_slash_command_duration_seconds` | Histogram | `command` | `0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30` | End-to-end slash-command execution latency |
| `eshu_automations_eshu_api_requests_total` | Counter | `transport`, `operation`, `outcome` | — | Outbound requests to Eshu REST and MCP endpoints |
| `eshu_automations_eshu_api_request_duration_seconds` | Histogram | `transport`, `operation` | `0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30` | Outbound Eshu REST and MCP request latency |

### Closed-Vocabulary Label Values

- `route`: `healthz`, `readyz`, `metrics`, `slack_commands`, `other`
- `status_class`: `2xx`, `4xx`, `5xx`
- `outcome` (bot HTTP): `accepted`, `rejected`, `failed`
- `command`: `help`, `cve`, `digest`, `actions`, `posture`, `unknown`
- `mode`: `sync`, `async`
- `outcome` (slash command): `succeeded`, `failed`, `callback_failed`
- `transport`: `rest`, `mcp`
- `operation`: `get_security_posture`, `list_security_findings`, `list_supply_chain_impact_findings`, `correlate_cve_end_to_end`, `rank_remediation_actions`, `get_security_remediation_progress`, `resolve_resource_owners`, `search_file_content`, `other`
- `outcome` (Eshu API): `succeeded`, `failed`

User-supplied slash-command text, CVE identifiers, resource ARNs, account IDs, and URLs are never placed in metric labels.

## W3C Trace Context Propagation

`eshu-automations` propagates W3C Trace Context (`traceparent` version `00` and optional `tracestate`) using Node.js `AsyncLocalStorage` ([`src/telemetry/trace.ts`](../../src/telemetry/trace.ts)):

1. **Inbound HTTP (`POST /slack/commands`):**
   - If the request carries a valid non-zero `traceparent` header (`00-<32-hex-trace-id>-<16-hex-span-id>-<2-hex-flags>`), the server preserves `trace_id`, `trace_flags`, and sanitized `tracestate`, and mints a fresh server `span_id`.
   - If `traceparent` is missing, malformed, or all-zero, the server generates a new root `trace_id` and `span_id` with flags `01`.
   - The `AsyncLocalStorage` context spans both synchronous responses and asynchronous `response_url` background work.
2. **CLI workflows (`eshu-automations security ...`):**
   - Each CLI run starts a single root trace context so every outbound `EshuClient` call in that invocation shares one `trace_id`.
3. **Outbound Eshu API calls (`src/eshu-client.ts`):**
   - Every REST request (`/api/v0/...`) and MCP fallback request (`POST /mcp`) mints a fresh child `span_id` under the active `trace_id` (or creates a root trace if called standalone) and sends `traceparent` (plus `tracestate` when present).
   - If REST fails and falls back to MCP, both attempts share the same `trace_id` with distinct child `span_id` values.
   - Internal `traceparent` headers are sent only to Eshu endpoints, never to third-party Slack callback URLs.

## Canonical JSON Log Schema

All structured logs are emitted as single-line JSON records to `stderr` so CLI `--json` and `--slack-payload` output on `stdout` stays machine-parseable.

### Required Fields

| Field | Type | Description |
| --- | --- | --- |
| `timestamp` | string | UTC RFC3339 / ISO-8601 timestamp |
| `severity_text` | string | `DEBUG`, `INFO`, `WARN`, or `ERROR` |
| `severity_number` | number | OpenTelemetry severity number (`DEBUG=5`, `INFO=9`, `WARN=13`, `ERROR=17`) |
| `body` | string | Redacted human-readable event message |
| `service_name` | string | Service name (default `eshu-automations`) |
| `service_namespace` | string | Constant `"eshu"` |
| `component` | string | Subsystem emitting the record (`slack-bot`, `eshu-client`, `cli`) |
| `runtime_role` | string | Runtime role (`bot`, `automation`, `cli`) |
| `trace_id` | string | 32-hex W3C trace ID (present on all traced requests and API calls; omitted outside a trace) |
| `span_id` | string | 16-hex W3C span ID (present on all traced requests and API calls; omitted outside a trace) |

### Example Log Record

```json
{"timestamp":"2026-12-29T18:55:00.123Z","severity_text":"ERROR","severity_number":17,"body":"Slack slash command execution failed","service_name":"eshu-automations","service_namespace":"eshu","component":"slack-bot","runtime_role":"bot","trace_id":"0af7651916cd43dd8448eb211c80319c","span_id":"a1b2c3d4e5f60708","event_name":"slack.command.failed","command":"cve","delivery_mode":"async","duration_ms":412,"error_class":"upstream_http_5xx","http_status":503}
```

## Redaction Invariants

`eshu-automations` enforces multi-layer log redaction ([`src/telemetry/logger.ts`](../../src/telemetry/logger.ts)):

1. **Zero raw user slash-command text:** `slack-server.ts` classifies slash-command input into the closed `command` enum (`help | cve | digest | actions | posture | unknown`) and never interpolates raw `text` or `rawBody` into log bodies or attributes. Failures log only bounded `error_class` and numeric `http_status`.
2. **Forbidden attribute keys:** Keys matching `raw_text`, `command_text`, `user_text`, `slash_text`, `text`, `raw_body`, `payload`, `token`, `secret`, `password`, `credential`, `authorization`, `auth_header`, `signature`, `cookie`, `response_url`, or `webhook_url` are dropped at top level and replaced with `"[REDACTED]"` in nested objects.
3. **Value pattern scrubbing:** String bodies and attributes are scrubbed for `Bearer` / `Basic` credentials, Slack `xox*-` tokens, `hooks.slack.com` callback/webhook URLs, GitHub tokens, `eshu_*` / `sk-*` API keys, Slack `v0=` HMAC signatures, secret query parameters, and embedded URL credentials.
4. **Registered runtime secrets:** Configured `SLACK_SIGNING_SECRET`, `ESHU_API_TOKEN` / `ESHU_TOKEN`, and sink secrets are registered with the logger so arbitrary-format secret values are scrubbed even if echoed by an upstream error.

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `ESHU_SERVICE_NAME` | `OTEL_SERVICE_NAME` or `eshu-automations` | Overrides `service_name` in JSON logs and Prometheus resource labels |
| `OTEL_SERVICE_NAME` | `eshu-automations` | Fallback service name if `ESHU_SERVICE_NAME` is unset |
| `ESHU_LOG_LEVEL` | `LOG_LEVEL` or `INFO` | Minimum structured log severity (`DEBUG`, `INFO`, `WARN`, `ERROR`) |
| `LOG_LEVEL` | `INFO` | Fallback log level if `ESHU_LOG_LEVEL` is unset |
| `ESHU_URL` / `ESHU_API_URL` | — | Eshu REST API base URL (determines `/readyz` readiness) |
| `ESHU_MCP_URL` | `ESHU_URL` | Optional separate Eshu MCP base URL (`POST /mcp` fallback) |
| `ESHU_API_TOKEN` / `ESHU_TOKEN` | — | Read-only Eshu Bearer token (automatically registered for log redaction) |
| `SLACK_SIGNING_SECRET` | — | Slack app HMAC-SHA256 signing secret (automatically registered for log redaction) |
| `PORT` | `3000` | HTTP listen port for `eshu-automations bot slack` |
