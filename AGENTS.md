# eshu-automations — Agent Notes

Standalone, zero-runtime-dependency Node.js/TypeScript CLI and interactive Slack bot server for read-only Eshu security automations (`ghcr.io/eshu-hq/eshu-automations`).

## Architecture & Module Boundaries

- `src/eshu-client.ts` — Shared read-only Eshu REST (`/api/v0/...`) + MCP (`POST /mcp`) client with outbound W3C `traceparent`/`tracestate` propagation, Prometheus metrics recording, and redacted structured logging.
- `src/telemetry/` — Zero-dependency observability primitives:
  - `trace.ts` — W3C `traceparent`/`tracestate` parsing, generation, and `AsyncLocalStorage` propagation.
  - `logger.ts` — Redacted canonical JSON logger (`timestamp`, `severity_text`, `severity_number`, `body`, `service_name`, `service_namespace: "eshu"`, `component`, `runtime_role`, `trace_id`, `span_id`).
  - `metrics.ts` — Bounded closed-vocabulary Prometheus text exposition 0.0.4 registry (`eshu_automations_*`).
- `src/bots/slack-server.ts` — HMAC-SHA256-verified `/slack/commands` HTTP server plus `/healthz`, `/readyz`, and `/metrics`.
- `src/automations/` — Sink-agnostic automation logic (daily vulnerability digest, exposure watch, CVE bulletin filter).
- `src/sinks/` — Delivery sinks (Slack Block Kit / Webhooks / Bot API and generic JSON webhooks).
- `src/cli.ts` — Unified CLI entrypoint.

## Verification Gates (Run Before Handing Back)

```bash
npm ci
npm run typecheck
npm test
npm run build
git diff --check
```

If `Dockerfile` or packaging changes, also verify:

```bash
docker build -t eshu-automations:ci-test .
docker run --rm eshu-automations:ci-test --help
```

## Non-Negotiable Invariants

- **Zero runtime dependencies:** keep `dependencies` absent/empty in `package.json`; rely on Node.js 22+ built-ins (`fetch`, `node:http`, `node:crypto`, `node:async_hooks`, `node:test`, `node:assert/strict`).
- **Strict TypeScript & SPDX headers:** every `.ts` file under `src/` and `test/` must pass `tsc -p tsconfig.json --noEmit` (`strict: true`) and begin with:
  ```ts
  // SPDX-License-Identifier: MIT
  // Copyright (c) 2026 eshu-hq
  ```
- **Canonical logging & redaction:** never use `console.log`/`console.error` in runtime code. Emit logs through `StructuredLogger` to `stderr`, never log raw Slack slash-command user text, Slack signing secrets, `response_url` / webhook URLs, or API/Bearer tokens.
- **Closed-vocabulary metrics:** every Prometheus label in `src/telemetry/metrics.ts` must belong to a small closed set—never put user input, CVE IDs, ARNs, account IDs, or URLs into metric labels.
- **W3C trace propagation:** every outbound `EshuClient` REST and MCP request must carry a valid `traceparent` header (and `tracestate` when present). Do not forward internal `traceparent` headers to third-party Slack callbacks.
- **Pinned GitHub Actions:** pin every third-party `uses:` in `.github/workflows/*.yml` to an immutable 40-hex commit SHA with a `# vX.Y.Z` comment.
- **Telemetry docs parity:** update [`docs/reference/telemetry.md`](docs/reference/telemetry.md) whenever metrics, log fields, redaction rules, trace behavior, or observability env vars change.

## Shared Dependencies & Anti-Duplication (eshu-sdk & eshu-parser)

- **Current shared contracts:** TypeScript/Node.js repo (no `go.mod`); currently maintains hand-written TypeScript envelope and DTO mirrors (`EshuTruthMeta`, `EshuApiEnvelope<T>`) in `src/eshu-client.ts` with no pinned schema version, generated types, or automated contract check yet.
- **Align with canonical upstream contracts — never invent incompatible shapes:** treat `eshu-sdk/wirecontract` JSON Schemas and `eshu-mcp` `contracts/tool-registry/v1` as the upstream reference for REST/MCP envelopes and tool shapes; any future Go utilities in this repo follow the `eshu-sdk/*` lookup matrix (import only as needed — never add unused deps, never reinvent):
  - OpenTelemetry, Prometheus, W3C trace propagation, canonical stderr JSON logs (sanitized OTEL SDK errors): `github.com/eshu-hq/eshu-sdk/otel` (`BootstrapService`, `BootstrapCollector`)
  - Collector stdio protocol, `cli`, `result`, paging, streaming, scope cursors, SSRF HTTP transport, URL/value redaction, conformance: `github.com/eshu-hq/eshu-sdk/collector` (and `eshu-sdk/collectorpack` for declarative HTTP packs)
  - Typed fact payloads, JSON Schemas, `StableID`, `docfacts`, fixtures: `github.com/eshu-hq/eshu-sdk/factschema`
  - Shared runtime/auth, truth, scope, query contracts, telemetry constants, `redact`, `exactdeadcode`: `github.com/eshu-hq/eshu-sdk/runtimecontract`
  - `{data, truth, error}` wire envelopes, `httpwire.EnvelopeMIME`, `resultshape`, `codegraph` DTOs: `github.com/eshu-hq/eshu-sdk/wirecontract` (never deprecated `eshu-sdk/apicontract`)
  - Pure-Go analysis engines (`cfg`, `taint`, `summary`, `valueflow`), fingerprints, TOML/manifest/Terraform classifiers & provider schemas: `github.com/eshu-hq/eshu-sdk/parsercontract`, `github.com/eshu-hq/eshu-sdk/terraformschema`
  - Full tree-sitter/HCL/IaC/Dockerfile/lockfile/SCIP parsing (requires CGO): `github.com/eshu-hq/eshu-parser`
  - Rule packs, extension registry index, alpha reducer plugins, `workflow.v1` protocol, local SQLite MCP stdio: `eshu-sdk/rulepack`, `eshu-sdk/registry`, `eshu-sdk/reducer`, `eshu-sdk/workflowv1`, `github.com/eshu-hq/eshu-mcp/localmcp`
- **Repo boundaries:** Pure TypeScript/Node.js runtime today (no Go module or Go AST boundary test); keep `src/eshu-client.ts` aligned with upstream `eshu-sdk/wirecontract` and `eshu-mcp` shapes rather than adding ad-hoc envelope fields.
