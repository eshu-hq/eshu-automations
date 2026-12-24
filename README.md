# eshu-automations

Simple, deterministic, zero-runtime-dependency automations and integrations built on top of [Eshu](https://github.com/eshu-hq/eshu).

Each automation calls Eshu's read-only REST API (`/api/v0/...`, with automatic fallback to Eshu MCP `/mcp/message`), produces clean structured JSON, and delivers formatted output to pluggable sinks (Slack Block Kit, generic JSON webhooks for n8n/Zapier/Teams/PagerDuty, or an interactive Slack slash-command bot).

## Architecture

```text
src/
├── eshu-client.ts          # Shared read-only Eshu REST + MCP client
├── config.ts               # Org-agnostic config (account aliases, GitHub org, labels)
├── core/
│   ├── rss.ts              # RSS 2.0, Atom, and CISA KEV JSON feed parser + CVE extractor
│   └── state.ts            # Deduplication state file helper
├── automations/
│   └── security/           # Daily vulnerability digest, exposure watch & CVE bulletin filter
├── sinks/
│   ├── slack.ts            # Slack Block Kit formatters, Incoming Webhooks, Bot chat.postMessage
│   └── webhook.ts          # Generic JSON HTTP webhook sink (n8n, Zapier, Teams, PagerDuty)
├── bots/
│   └── slack-server.ts     # Interactive `/eshu` Slack slash-command server (HMAC-SHA256 verified)
└── cli.ts                  # Unified CLI entrypoint
```

## Quickstart

Requires **Node.js 22+**.

```bash
npm install
npm run build
npm test
```

### 1. Daily Vulnerability Digest

Pulls newly observed Critical cloud CVEs (with batched `resolve_resource_owners` name hydration), active CISA KEV supply-chain findings, top ranked remediation actions, and unticketed exposures:

```bash
export ESHU_URL="https://eshu.example.com"
export ESHU_API_TOKEN="<read-only-scoped-token>"
export ESHU_ACCOUNT_MAP_JSON='{"111122223333":"prod","444455556666":"staging"}'

# Preview Slack Block Kit JSON without posting
npx eshu-automations security digest --window-hours 24 --dry-run --slack-payload

# Deliver to Slack Incoming Webhook (or use --slack-bot-token + --slack-channel)
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
npx eshu-automations security digest --window-hours 24 --state-file ./state.json

# Or deliver structured JSON to any downstream tool (n8n, Zapier, Teams, custom receiver)
npx eshu-automations security digest --webhook-url https://hooks.example.com/eshu
```

### 2. Eshu-Native Exposure Watcher (Recommended — Zero External RSS)

Polls Eshu directly every 1–2 hours for net-new Critical cloud CVEs, active CISA KEV code findings, and reachable Critical supply-chain exposures. Persists alerted exposure keys in `--state-file` **only after** delivery succeeds, so repeat runs never re-send the previous Slack message and stay silent when nothing is new:

```bash
# Seed baseline state on first rollout without posting historical findings
npx eshu-automations security watch \
  --window-hours 24 \
  --state-file ./watch-state.json \
  --seed-state

# Run on a schedule (alerts Slack ONLY on net-new exposures)
npx eshu-automations security watch \
  --window-hours 24 \
  --state-file ./watch-state.json
```

### 3. Smart External Bulletin Filter (Optional — Bring Your Own RSS/Atom/JSON Feed)

If you still subscribe to a custom vendor security RSS/Atom/JSON feed outside Eshu's native NVD/OSV/GHSA/KEV collectors, `filter-feed` correlates every mentioned CVE against Eshu (`GET /api/v0/security/cve/{cve_id}/correlation`), silently drops zero-impact bulletins, and alerts only when your repositories, images, or cloud resources are affected:

```bash
npx eshu-automations security filter-feed \
  --feed-url https://advisories.example.com/security.rss \
  --state-file ./state.json
```

### 4. On-Demand CVE Correlation

```bash
npx eshu-automations security correlate CVE-2026-111497 --json
```

### 5. Interactive Slack Bot (`/eshu`)

Runs a lightweight HTTP server (`POST /slack/commands`, `GET /healthz`, `GET /readyz`) with Slack HMAC-SHA256 request signature verification and async `response_url` delivery:

```bash
export ESHU_URL="https://eshu.example.com"
export ESHU_API_TOKEN="<read-only-scoped-token>"
export SLACK_SIGNING_SECRET="<slack-app-signing-secret>"

npx eshu-automations bot slack --port 3000
```

Supported slash commands in Slack:
- `/eshu cve CVE-2026-111497` — end-to-end CVE correlation across code, images, cloud, and toxic hosts
- `/eshu digest` — on-demand 24h vulnerability digest
- `/eshu actions` — top 5 ranked remediation actions
- `/eshu posture` — cloud posture, toxic hosts, and collector health

## Kubernetes Deployment

Generic manifests live in [`deploy/k8s/`](deploy/k8s/):
- [`deploy/k8s/cronjob-security-alerts.yaml`](deploy/k8s/cronjob-security-alerts.yaml) — daily digest + 2-hour exposure watch `CronJob`s with an `account-map.json` `ConfigMap`
- [`deploy/k8s/deployment-slack-bot.yaml`](deploy/k8s/deployment-slack-bot.yaml) — interactive `/eshu` Slack bot `Deployment` + `Service`

## Adding a New Automation or Sink

1. **New automation:** add a module under `src/automations/<domain>/` that uses `EshuClient` and returns typed, sink-agnostic JSON.
2. **New integration sink:** add a formatter/sender under `src/sinks/<tool>.ts` (e.g., Jira, PagerDuty, Microsoft Teams, Linear, Discord) and wire its flags in `src/cli.ts`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, TypeScript/test commands, and pull request guidelines.

## Security

Report vulnerabilities privately through [GitHub Private Vulnerability Reporting](https://github.com/eshu-hq/eshu/security/advisories/new). See the organization security policy in [SECURITY.md](https://github.com/eshu-hq/.github/blob/main/SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
