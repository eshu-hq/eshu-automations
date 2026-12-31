# eshu-automations

`eshu-automations` turns security findings from [Eshu](https://github.com/eshu-hq/eshu) into alerts and summaries inside the tools engineering and security teams already check. Instead of watching dashboards or sorting through vendor advisories that do not apply to your systems, your team gets a daily summary, alerts only when a new risk affects your code or cloud resources, and quick answers inside Slack. Every workflow only reads data from Eshu and sends its results to Slack or other connected tools.

`eshu-automations` ships as a deterministic, zero-runtime-dependency Node.js CLI and HTTP server. Each workflow calls Eshu's read-only REST API (`/api/v0/...`), falls back automatically to Eshu MCP (`POST /mcp`, Streamable HTTP) when a REST route is unavailable, produces structured JSON, and delivers output to Slack (Block Kit via Incoming Webhooks, Bot `chat.postMessage`, or `/eshu` slash commands) or generic JSON webhooks for tools such as n8n, Zapier, Microsoft Teams, or PagerDuty.

```mermaid
flowchart LR
  eshu["Eshu REST (/api/v0) or MCP (/mcp)"]

  subgraph automations["eshu-automations"]
    digest["Daily digest"]
    watch["Exposure watcher"]
    filter["Bulletin filter"]
    bot["Slack bot (/eshu)"]
  end

  slack["Slack (Webhook, Bot API, or /eshu)"]
  webhook["Generic JSON webhook"]

  eshu --> digest
  eshu --> watch
  eshu --> filter
  eshu --> bot

  digest --> slack
  digest --> webhook
  watch --> slack
  watch --> webhook
  filter --> slack
  filter --> webhook
  bot --> slack
```

## Architecture

```text
src/
├── eshu-client.ts          # Shared read-only Eshu REST + MCP client (W3C traceparent + metrics)
├── config.ts               # Org-agnostic config (account aliases, GitHub org, labels)
├── telemetry/
│   ├── trace.ts            # W3C traceparent/tracestate propagation via AsyncLocalStorage
│   ├── logger.ts           # Redacted canonical JSON logger (Eshu schema)
│   └── metrics.ts          # Zero-dependency Prometheus text exposition registry
├── core/
│   ├── rss.ts              # RSS 2.0, Atom, and CISA KEV JSON feed parser + CVE extractor
│   └── state.ts            # Deduplication state file helper
├── automations/
│   └── security/           # Daily vulnerability digest, exposure watch & CVE bulletin filter
├── sinks/
│   ├── slack.ts            # Slack Block Kit formatters, Incoming Webhooks, Bot chat.postMessage
│   └── webhook.ts          # Generic JSON HTTP webhook sink (n8n, Zapier, Teams, PagerDuty)
├── bots/
│   └── slack-server.ts     # Interactive `/eshu` Slack slash-command server + /metrics
└── cli.ts                  # Unified CLI entrypoint
```

## Quickstart

Requires Node.js 22+ (for local builds) or Docker (for prebuilt GHCR images).

Build and test locally:

```bash
npm ci
npm run typecheck
npm run build
npm test
```

All commands below use the locally built CLI (`node dist/src/cli.js`). To run via the published container image instead, replace `node dist/src/cli.js` with `docker run --rm -e ESHU_URL -e ESHU_API_TOKEN ghcr.io/eshu-hq/eshu-automations:v0.1.0` (passing any extra env vars with `-e` and mounting state files with `-v`).

### 1. Daily Vulnerability Digest

Collects newly observed Critical cloud CVEs (with batched `resolve_resource_owners` name lookups), active CISA KEV supply-chain findings, top ranked remediation actions, and unticketed exposures:

```bash
export ESHU_URL="https://eshu.example.com"
export ESHU_API_TOKEN="<read-only-scoped-token>"
export ESHU_ACCOUNT_MAP_JSON='{"111122223333":"prod","444455556666":"staging"}'

# Preview Slack Block Kit JSON without posting
node dist/src/cli.js security digest --window-hours 24 --dry-run --slack-payload

# Or run the same preview via Docker
docker run --rm \
  -e ESHU_URL -e ESHU_API_TOKEN -e ESHU_ACCOUNT_MAP_JSON \
  ghcr.io/eshu-hq/eshu-automations:v0.1.0 \
  security digest --window-hours 24 --dry-run --slack-payload

# Deliver to Slack Incoming Webhook (or use --slack-bot-token + --slack-channel)
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
node dist/src/cli.js security digest --window-hours 24 --state-file ./state.json

# Or deliver structured JSON to any downstream tool (n8n, Zapier, Teams, custom receiver)
node dist/src/cli.js security digest --webhook-url https://hooks.example.com/eshu
```

### 2. Eshu-Native Exposure Watcher (Recommended — Zero External RSS)

Polls Eshu directly on a schedule (for example, every 1–2 hours) for net-new Critical cloud CVEs, active CISA KEV code findings, and reachable Critical supply-chain exposures. It writes alerted exposure keys to `--state-file` only after delivery succeeds, so repeat runs do not resend earlier alerts and stay quiet when nothing changed:

```bash
# Seed baseline state on first rollout without posting historical findings
node dist/src/cli.js security watch \
  --window-hours 24 \
  --state-file ./watch-state.json \
  --seed-state

# Run on a schedule (alerts Slack ONLY on net-new exposures)
node dist/src/cli.js security watch \
  --window-hours 24 \
  --state-file ./watch-state.json
```

### 3. External Bulletin Filter (Optional — Bring Your Own RSS/Atom/JSON Feed)

If you also follow a custom vendor RSS, Atom, or JSON security feed outside Eshu's built-in NVD, OSV, GHSA, and KEV collectors, `filter-feed` checks every mentioned CVE against Eshu (`GET /api/v0/security/cve/{cve_id}/correlation`), drops bulletins with zero impact, and alerts only when your repositories, images, or cloud resources are affected:

```bash
node dist/src/cli.js security filter-feed \
  --feed-url https://advisories.example.com/security.rss \
  --state-file ./state.json
```

### 4. On-Demand CVE Correlation

Checks a single CVE across code, container images, cloud findings, and toxic hosts:

```bash
node dist/src/cli.js security correlate CVE-2026-111497 --json
```

### 5. Interactive Slack Bot (`/eshu`)

Runs an HTTP server (`POST /slack/commands`, `GET /metrics`, `GET /healthz`, `GET /readyz`) that verifies Slack HMAC-SHA256 request signatures, emits redacted canonical JSON logs, propagates W3C `traceparent` headers to Eshu, and posts results asynchronously to Slack's `response_url`:

```bash
export ESHU_URL="https://eshu.example.com"
export ESHU_API_TOKEN="<read-only-scoped-token>"
export SLACK_SIGNING_SECRET="<slack-app-signing-secret>"

node dist/src/cli.js bot slack --port 3000

# Or run the Slack bot server in Docker
docker run --rm -p 3000:3000 \
  -e ESHU_URL -e ESHU_API_TOKEN -e SLACK_SIGNING_SECRET \
  ghcr.io/eshu-hq/eshu-automations:v0.1.0 \
  bot slack --port 3000
```

Supported slash commands in Slack:
- `/eshu cve CVE-2026-111497` — correlate a CVE across code, images, cloud findings, and toxic hosts
- `/eshu digest` — run the 24-hour vulnerability digest on demand
- `/eshu actions` — show the top 5 ranked remediation actions
- `/eshu posture` — show cloud posture, toxic hosts, and collector health

## Observability & Telemetry

`eshu-automations` exposes Prometheus metrics (`GET /metrics` on the Slack bot server), propagates W3C `traceparent`/`tracestate` headers on all outbound `EshuClient` REST and MCP calls, and emits redacted canonical JSON logs to `stderr`. See [`docs/reference/telemetry.md`](docs/reference/telemetry.md) for the full metric catalog, log schema, redaction invariants, and environment variables.

## Kubernetes Deployment

Generic manifests live in [`deploy/k8s/`](deploy/k8s/):
- [`deploy/k8s/cronjob-security-alerts.yaml`](deploy/k8s/cronjob-security-alerts.yaml) — daily digest and 2-hour exposure watch `CronJob`s with an `account-map.json` `ConfigMap` (defaults to ClusterIP port `8080`; Docker Compose exposes `eshu-mcp` on `8081`)
- [`deploy/k8s/deployment-slack-bot.yaml`](deploy/k8s/deployment-slack-bot.yaml) — interactive `/eshu` Slack bot `Deployment` and `Service`

## Adding a New Automation or Sink

1. **New automation:** add a module under `src/automations/<domain>/` that uses `EshuClient` and returns typed, sink-agnostic JSON.
2. **New integration sink:** add a formatter/sender under `src/sinks/<tool>.ts` (for example, Jira, PagerDuty, Microsoft Teams, Linear, or Discord) and wire its flags in `src/cli.ts`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, TypeScript/test commands, and pull request guidelines.

## Security

Report vulnerabilities privately through [GitHub Private Vulnerability Reporting](https://github.com/eshu-hq/eshu/security/advisories/new). See the organization security policy in [SECURITY.md](https://github.com/eshu-hq/.github/blob/main/SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
