#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import path from "node:path";
import {
  buildDailyVulnerabilityDigest,
  commitWatchState,
  filterBulletinFeed,
  hasObservedImpact,
  watchNewExposures,
} from "./automations/security/alerts.js";
import { createSlackBotServer } from "./bots/slack-server.js";
import { loadAccountMap, type AutomationConfig } from "./config.js";
import { EshuClient } from "./eshu-client.js";
import {
  formatCveCorrelationSlack,
  formatDailyDigestSlack,
  formatFilterFeedSlackBatch,
  formatSecurityWatchSlack,
  postSlackBotMessage,
  postSlackWebhook,
  type SlackMessagePayload,
} from "./sinks/slack.js";
import { postJsonWebhook } from "./sinks/webhook.js";
import {
  classifyError,
  MetricsRegistry,
  runWithTraceContext,
  startRootTraceContext,
  StructuredLogger,
} from "./telemetry/index.js";

export interface CliIo {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (s) => process.stdout.write(s),
  stderr: (s) => process.stderr.write(s),
};

function requireFlagValue(args: string[], idx: number, flag: string): string {
  const val = args[idx + 1];
  if (!val || val.startsWith("-")) {
    throw new Error(`${flag} requires a value`);
  }
  return val;
}

const ROOT_HELP = `Usage: eshu-automations <domain> <subcommand> [options]

Deterministic Eshu-backed operational & security automations for Slack, webhooks, and CI/Kubernetes jobs.

Domains:
  security <digest|watch|filter-feed|correlate>  Vulnerability digests, Eshu-native watch, RSS filters, CVE correlation
  bot slack                                      Run the interactive Slack slash-command HTTP server (/eshu ...)

Run "eshu-automations <domain> --help" for subcommand options.`;

const SECURITY_HELP = `Usage: eshu-automations security <digest|watch|filter-feed|correlate> [options]

Subcommands:
  digest                      Build daily vulnerability digest (new Critical cloud CVEs with
                              hydrated resource names, active CISA KEV code findings, top
                              remediation actions, unticketed exposures)
  watch                       Eshu-native deduplicated exposure watcher (no external RSS):
                              alerts Slack/webhook ONLY when net-new Critical cloud CVEs,
                              CISA KEV, or reachable Critical code findings appear
  filter-feed                 Poll an RSS/Atom/CISA-KEV feed, correlate CVEs via Eshu,
                              drop zero-impact bulletins, and emit ONLY hits affecting your fleet
  correlate <CVE-ID>          Correlate a single CVE end-to-end across code, images,
                              cloud findings, and toxic hosts

Eshu & config options:
  --eshu-url <url>            Eshu base URL (default: ESHU_URL / ESHU_API_URL)
  --eshu-mcp-url <url>        Eshu MCP fallback base URL (default: ESHU_MCP_URL, else --eshu-url)
  --eshu-token <token>        Eshu Bearer token (default: ESHU_API_TOKEN / ESHU_TOKEN)
  --timeout-ms <ms>           HTTP timeout per Eshu call in ms (default: 45000)
  --account-map <file.json>   JSON map of account ID -> alias (or ESHU_ACCOUNT_MAP_JSON)
  --github-org <org>          Default GitHub org for repo links (default: ESHU_GITHUB_ORG)
  --org-label <label>         Display label for Slack headers (default: ESHU_ORG_LABEL)

Output & sink options:
  --slack-webhook <url>       Slack Incoming Webhook URL (default: SLACK_WEBHOOK_URL)
  --slack-bot-token <token>   Slack Bot Token xoxb-... (default: SLACK_BOT_TOKEN)
  --slack-channel <id>        Slack channel ID for bot token (default: SLACK_CHANNEL)
  --webhook-url <url>         Generic JSON HTTP webhook sink (default: ESHU_WEBHOOK_URL)
  --webhook-token <token>     Optional Bearer token for --webhook-url (default: ESHU_WEBHOOK_TOKEN)
  --dry-run                   Do not send to sinks or mutate --state-file
  --slack-payload             Print Slack Block Kit JSON payload(s) to stdout
  --json                      Print structured JSON output to stdout

Digest options:
  --window-hours <n>          Lookback window for newly seen cloud CVEs (default: 24)
  --top-actions <n>           Number of ranked remediation actions (default: 4)
  --account-id <id|alias>     Filter to one account (ID or alias from --account-map)
  --accounts <csv>            Comma-separated account IDs or aliases
  --environment <env>         Filter to one deployment environment
  --exclude-repos <csv>       Comma-separated repo names to exclude
  --exclude-repo-prefix <csv> Comma-separated repo prefixes to exclude
  --no-hydrate-names          Skip batch resolve_resource_owners name hydration
  --state-file <path>         JSON file tracking already-notified finding IDs
  --only-new                  Only include findings not present in --state-file

Watch options:
  --window-hours <n>          Lookback window for cloud CVEs (default: 24)
  --state-file <path>         JSON file tracking already-alerted exposures (required for dedup)
  --seed-state                Record current exposures in --state-file without posting alerts
  --no-reachable              Alert only on Critical cloud CVEs + CISA KEV code findings
  --account-id / --accounts / --environment / --exclude-repos / --exclude-repo-prefix

Filter-feed options:
  --feed-url <url>            RSS/Atom/JSON feed URL (required unless --feed-file is set)
  --feed-file <path>          Read bulletin feed from a local file
  --max-items <n>             Maximum feed items to inspect (default: 30)
  --state-file <path>         JSON file tracking already-processed bulletin IDs`;

const BOT_HELP = `Usage: eshu-automations bot slack [options]

Starts an HTTP server handling Slack slash commands (/eshu cve|digest|actions|posture)
with HMAC-SHA256 signature verification and async response_url delivery.

Endpoints:
  POST /slack/commands        Slack slash-command receiver (HMAC-SHA256 verified)
  GET  /metrics               Prometheus metrics exposition (text/plain; version=0.0.4)
  GET  /healthz               Liveness probe (200 when process is up)
  GET  /readyz                Readiness probe (200 when Eshu client is configured, 503 otherwise)

Options:
  --port <n>                  Listen port 1..65535 (default: PORT or 3000)
  --host <addr>               Bind address (default: 0.0.0.0)
  --signing-secret <secret>   Slack Signing Secret (default: SLACK_SIGNING_SECRET)
  --eshu-url <url>            Eshu base URL (default: ESHU_URL / ESHU_API_URL)
  --eshu-mcp-url <url>        Eshu MCP fallback base URL (default: ESHU_MCP_URL, else --eshu-url)
  --eshu-token <token>        Eshu Bearer token (default: ESHU_API_TOKEN / ESHU_TOKEN)
  --timeout-ms <ms>           HTTP timeout per Eshu call in ms >= 500 (default: 20000)
  --account-map <file.json>   JSON map of account ID -> alias (or ESHU_ACCOUNT_MAP_JSON)
  --github-org <org>          Default GitHub org for repo links (default: ESHU_GITHUB_ORG)
  --org-label <label>         Display label for Slack headers (default: ESHU_ORG_LABEL)`;

async function handleSecurity(argv: string[], io: CliIo): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help") {
    io.stdout(SECURITY_HELP + "\n");
    return 0;
  }
  const rest = argv.slice(1);
  if (rest.includes("-h") || rest.includes("--help")) {
    io.stdout(SECURITY_HELP + "\n");
    return 0;
  }

  let eshuUrl: string | undefined;
  let eshuMcpUrl: string | undefined;
  let eshuToken: string | undefined;
  let timeoutMs = 45_000;
  let accountMapFile: string | undefined;
  let githubOrg = process.env.ESHU_GITHUB_ORG?.trim() || undefined;
  let orgLabel = process.env.ESHU_ORG_LABEL?.trim() || undefined;
  let slackWebhook = process.env.SLACK_WEBHOOK_URL?.trim() || undefined;
  let slackBotToken = process.env.SLACK_BOT_TOKEN?.trim() || undefined;
  let slackChannel = process.env.SLACK_CHANNEL?.trim() || undefined;
  let genericWebhookUrl = process.env.ESHU_WEBHOOK_URL?.trim() || undefined;
  let genericWebhookToken = process.env.ESHU_WEBHOOK_TOKEN?.trim() || undefined;
  let dryRun = false;
  let slackPayloadOut = false;
  let jsonOut = false;
  let windowHours = 24;
  let topActions = 4;
  let accountId: string | undefined;
  const accounts: string[] = [];
  let environment: string | undefined;
  const excludeRepos: string[] = [];
  const excludeRepoPrefixes: string[] = [];
  let hydrateResourceNames = true;
  let stateFile: string | undefined;
  let onlyNew = false;
  let seedState = false;
  let includeReachable = true;
  let feedUrl: string | undefined;
  let feedFile: string | undefined;
  let maxItems = 30;
  const positionals: string[] = [];

  try {
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === "--eshu-url") {
        eshuUrl = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--eshu-mcp-url") {
        eshuMcpUrl = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--eshu-token") {
        eshuToken = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--timeout-ms") {
        timeoutMs = Number(requireFlagValue(rest, i, arg));
        i++;
        if (!Number.isFinite(timeoutMs) || timeoutMs < 500) {
          throw new Error("--timeout-ms must be >= 500");
        }
      } else if (arg === "--account-map") {
        accountMapFile = path.resolve(requireFlagValue(rest, i, arg));
        i++;
      } else if (arg === "--github-org") {
        githubOrg = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--org-label") {
        orgLabel = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--slack-webhook") {
        slackWebhook = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--slack-bot-token") {
        slackBotToken = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--slack-channel") {
        slackChannel = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--webhook-url") {
        genericWebhookUrl = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--webhook-token") {
        genericWebhookToken = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--dry-run") {
        dryRun = true;
      } else if (arg === "--slack-payload") {
        slackPayloadOut = true;
      } else if (arg === "--json") {
        jsonOut = true;
      } else if (arg === "--window-hours") {
        windowHours = Number(requireFlagValue(rest, i, arg));
        i++;
        if (!Number.isFinite(windowHours) || windowHours < 1) {
          throw new Error("--window-hours must be >= 1");
        }
      } else if (arg === "--top-actions") {
        topActions = Number(requireFlagValue(rest, i, arg));
        i++;
        if (!Number.isFinite(topActions) || topActions < 1) {
          throw new Error("--top-actions must be >= 1");
        }
      } else if (arg === "--account-id") {
        accountId = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--accounts") {
        accounts.push(
          ...requireFlagValue(rest, i, arg)
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        );
        i++;
      } else if (arg === "--environment") {
        environment = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--exclude-repos") {
        excludeRepos.push(
          ...requireFlagValue(rest, i, arg)
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        );
        i++;
      } else if (arg === "--exclude-repo-prefix") {
        excludeRepoPrefixes.push(
          ...requireFlagValue(rest, i, arg)
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        );
        i++;
      } else if (arg === "--no-hydrate-names") {
        hydrateResourceNames = false;
      } else if (arg === "--state-file") {
        stateFile = path.resolve(requireFlagValue(rest, i, arg));
        i++;
      } else if (arg === "--only-new") {
        onlyNew = true;
      } else if (arg === "--seed-state") {
        seedState = true;
      } else if (arg === "--no-reachable") {
        includeReachable = false;
      } else if (arg === "--feed-url") {
        feedUrl = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--feed-file") {
        feedFile = path.resolve(requireFlagValue(rest, i, arg));
        i++;
      } else if (arg === "--max-items") {
        maxItems = Number(requireFlagValue(rest, i, arg));
        i++;
        if (!Number.isFinite(maxItems) || maxItems < 1) {
          throw new Error("--max-items must be >= 1");
        }
      } else if (!arg.startsWith("-")) {
        positionals.push(arg);
      } else {
        throw new Error(`Unknown option "${arg}"`);
      }
    }
  } catch (err) {
    io.stderr(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  let config: AutomationConfig;
  try {
    config = {
      accountNames: loadAccountMap({ accountMapFile }),
      githubOrg,
      orgLabel,
    };
  } catch (err) {
    io.stderr(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  const client = new EshuClient({ baseUrl: eshuUrl, mcpUrl: eshuMcpUrl, token: eshuToken, timeoutMs });
  if (!client.isConfigured()) {
    io.stderr("Error: ESHU_URL is not configured. Set ESHU_URL or pass --eshu-url <url>.\n");
    return 2;
  }

  const deliverSlack = async (payload: SlackMessagePayload): Promise<boolean> => {
    if (dryRun) return false;
    if (slackWebhook) {
      await postSlackWebhook(slackWebhook, payload);
      return true;
    }
    if (slackBotToken && slackChannel) {
      await postSlackBotMessage(slackBotToken, slackChannel, payload);
      return true;
    }
    return false;
  };

  const deliverWebhook = async (payload: unknown): Promise<boolean> => {
    if (dryRun || !genericWebhookUrl) return false;
    await postJsonWebhook(genericWebhookUrl, payload, { bearerToken: genericWebhookToken });
    return true;
  };

  if (sub === "digest") {
    const digest = await buildDailyVulnerabilityDigest(client, {
      config,
      windowHours,
      accountId,
      accounts: accounts.length > 0 ? accounts : undefined,
      environment,
      excludeRepos: excludeRepos.length > 0 ? excludeRepos : undefined,
      excludeRepoPrefixes: excludeRepoPrefixes.length > 0 ? excludeRepoPrefixes : undefined,
      topActionsLimit: topActions,
      hydrateResourceNames,
      onlyNew,
      stateFile,
      updateState: !dryRun,
    });
    const slackPayload = formatDailyDigestSlack(digest, config);
    const postedSlack = await deliverSlack(slackPayload);
    const postedWebhook = await deliverWebhook({ event: "eshu.security.digest", digest });

    if (slackPayloadOut) {
      io.stdout(JSON.stringify(slackPayload, null, 2) + "\n");
    } else if (jsonOut) {
      io.stdout(
        JSON.stringify(
          { digest, slack_payload: slackPayload, posted_slack: postedSlack, posted_webhook: postedWebhook, dry_run: dryRun },
          null,
          2,
        ) + "\n",
      );
    } else {
      io.stdout(`${slackPayload.text}\n`);
      if (postedSlack) io.stdout("Delivered digest to Slack.\n");
      if (postedWebhook) io.stdout("Delivered digest to JSON webhook.\n");
      if (dryRun) io.stdout("Dry-run: skipped sink delivery.\n");
    }
    return 0;
  }

  if (sub === "watch") {
    const isPreviewOnly = dryRun || slackPayloadOut || jsonOut;
    if (seedState && !stateFile) {
      io.stderr("Error: --seed-state requires --state-file <path>\n");
      return 2;
    }
    if (!seedState && !isPreviewOnly && !stateFile) {
      io.stderr(
        "Error: security watch requires --state-file <path> for deduplication (pass --dry-run to preview without state)\n",
      );
      return 2;
    }
    const hasSink = Boolean(slackWebhook || (slackBotToken && slackChannel) || genericWebhookUrl);
    if (!seedState && !isPreviewOnly && !hasSink) {
      io.stderr(
        "Error: no alert sink configured (set SLACK_WEBHOOK_URL, SLACK_BOT_TOKEN+SLACK_CHANNEL, or ESHU_WEBHOOK_URL; or pass --dry-run / --slack-payload / --json)\n",
      );
      return 2;
    }

    const run = await watchNewExposures(client, {
      config,
      windowHours,
      accountId,
      accounts: accounts.length > 0 ? accounts : undefined,
      environment,
      excludeRepos: excludeRepos.length > 0 ? excludeRepos : undefined,
      excludeRepoPrefixes: excludeRepoPrefixes.length > 0 ? excludeRepoPrefixes : undefined,
      includeReachable,
      hydrateResourceNames,
      stateFile,
    });
    const { result, pending_seen_ids: pendingSeenIds } = run;
    if (result.source === "none" && result.warnings.length > 0) {
      io.stderr(
        `Error: all Eshu security watch queries failed (${result.warnings.join("; ")})\n`,
      );
      return 1;
    }
    const slackPayload = formatSecurityWatchSlack(result, config);

    let postedSlack = false;
    let postedWebhook = false;
    let seeded = false;

    if (seedState) {
      if (!dryRun && stateFile) {
        commitWatchState(stateFile, pendingSeenIds);
        seeded = true;
      }
    } else if (slackPayload) {
      postedSlack = await deliverSlack(slackPayload);
      postedWebhook = await deliverWebhook({ event: "eshu.security.watch", watch: result });
      // Commit seen exposure IDs ONLY after at least one sink actually delivered
      // (never on --dry-run and never when no sink was configured).
      if (!dryRun && stateFile && (postedSlack || postedWebhook)) {
        commitWatchState(stateFile, pendingSeenIds);
      }
    }

    if (slackPayloadOut) {
      io.stdout(JSON.stringify(slackPayload, null, 2) + "\n");
    } else if (jsonOut) {
      io.stdout(
        JSON.stringify(
          {
            watch: result,
            slack_payload: slackPayload,
            posted_slack: postedSlack,
            posted_webhook: postedWebhook,
            seeded,
            dry_run: dryRun,
          },
          null,
          2,
        ) + "\n",
      );
    } else if (seedState) {
      io.stdout(
        `Seeded watch baseline: ${pendingSeenIds.length} exposure key(s) recorded${seeded ? ` in ${stateFile}` : " (dry-run)"}.\n`,
      );
      if (result.warnings.length > 0) {
        io.stderr(`Warnings: ${result.warnings.join("; ")}\n`);
      }
    } else if (!slackPayload) {
      const totalSuppressed =
        result.suppressed_seen_cloud_count + result.suppressed_seen_code_count;
      io.stdout(
        `No new exposures since last check (${totalSuppressed} previously alerted exposure(s) suppressed).\n`,
      );
      if (result.warnings.length > 0) {
        io.stderr(`Warnings: ${result.warnings.join("; ")}\n`);
      }
    } else {
      io.stdout(`${slackPayload.text}\n`);
      if (postedSlack) io.stdout("Delivered security watch alert to Slack.\n");
      if (postedWebhook) io.stdout("Delivered security watch alert to JSON webhook.\n");
      if (dryRun) io.stdout("Dry-run: skipped sink delivery and state update.\n");
      if (result.warnings.length > 0) {
        io.stderr(`Warnings: ${result.warnings.join("; ")}\n`);
      }
    }
    return 0;
  }

  if (sub === "filter-feed") {
    if (!feedUrl && !feedFile) {
      io.stderr("Error: filter-feed requires --feed-url <url> or --feed-file <path>\n");
      return 2;
    }
    const result = await filterBulletinFeed(client, {
      feedUrl,
      feedFile,
      maxItems,
      timeoutMs,
      stateFile,
      updateState: !dryRun,
    });
    const payloads = formatFilterFeedSlackBatch(result, config);
    let postedSlack = 0;
    for (const p of payloads) {
      if (await deliverSlack(p)) postedSlack += 1;
    }
    const postedWebhook =
      result.matched.length > 0
        ? await deliverWebhook({ event: "eshu.security.bulletins", result })
        : false;

    if (slackPayloadOut) {
      io.stdout(JSON.stringify(payloads, null, 2) + "\n");
    } else if (jsonOut) {
      io.stdout(
        JSON.stringify(
          {
            result,
            slack_payloads: payloads,
            posted_slack: postedSlack,
            posted_webhook: postedWebhook,
            dry_run: dryRun,
          },
          null,
          2,
        ) + "\n",
      );
    } else {
      io.stdout(
        `Feed ${result.feed_source}: ${result.total_items} item(s) inspected, ${result.matched.length} affect fleet, ${result.dropped_irrelevant} dropped (zero impact), ${result.skipped_seen} already seen.\n`,
      );
      if (postedSlack > 0) io.stdout(`Delivered ${postedSlack} bulletin alert(s) to Slack.\n`);
      if (postedWebhook) io.stdout("Delivered matched bulletins to JSON webhook.\n");
    }
    return 0;
  }

  if (sub === "correlate") {
    const cveId = positionals[0];
    if (!cveId) {
      io.stderr("Error: correlate requires a <CVE-ID> argument (e.g. CVE-2026-111497)\n");
      return 2;
    }
    if (!/^CVE-\d{4}-\d{4,}$/i.test(cveId.trim())) {
      io.stderr(`Error: invalid CVE identifier "${cveId}" (expected CVE-YYYY-NNNN+)\n`);
      return 2;
    }
    const env = await client.correlateCveEndToEnd(cveId);
    const slackPayload = formatCveCorrelationSlack(env.data, config);
    const affected = hasObservedImpact(env.data);
    const postedSlack = affected ? await deliverSlack(slackPayload) : false;
    const postedWebhook = affected
      ? await deliverWebhook({ event: "eshu.security.cve_correlation", correlation: env.data })
      : false;

    if (slackPayloadOut) {
      io.stdout(JSON.stringify(slackPayload, null, 2) + "\n");
    } else if (jsonOut) {
      io.stdout(
        JSON.stringify(
          {
            source: env.source,
            affected,
            correlation: env.data,
            truth: env.truth,
            slack_payload: slackPayload,
            posted_slack: postedSlack,
            posted_webhook: postedWebhook,
          },
          null,
          2,
        ) + "\n",
      );
    } else {
      io.stdout(`${slackPayload.text} (source: ${env.source})\n`);
    }
    return 0;
  }

  io.stderr(
    `Error: unknown security subcommand "${sub}". Expected: digest, watch, filter-feed, correlate\n`,
  );
  return 2;
}

async function handleBot(argv: string[], io: CliIo): Promise<number> {
  const sub = argv[0];
  if (!sub || sub === "-h" || sub === "--help") {
    io.stdout(BOT_HELP + "\n");
    return 0;
  }
  if (sub !== "slack") {
    io.stderr(`Error: unknown bot "${sub}". Expected: slack\n`);
    return 2;
  }

  const rest = argv.slice(1);
  if (rest.includes("-h") || rest.includes("--help")) {
    io.stdout(BOT_HELP + "\n");
    return 0;
  }

  let port = Number(process.env.PORT ?? 3000);
  let host = "0.0.0.0";
  let signingSecret = process.env.SLACK_SIGNING_SECRET?.trim() ?? "";
  let eshuUrl: string | undefined;
  let eshuMcpUrl: string | undefined;
  let eshuToken: string | undefined;
  let timeoutMs = 20_000;
  let accountMapFile: string | undefined;
  let githubOrg = process.env.ESHU_GITHUB_ORG?.trim() || undefined;
  let orgLabel = process.env.ESHU_ORG_LABEL?.trim() || undefined;

  try {
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === "--port") {
        port = Number(requireFlagValue(rest, i, arg));
        i++;
      } else if (arg === "--host") {
        host = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--signing-secret") {
        signingSecret = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--eshu-url") {
        eshuUrl = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--eshu-mcp-url") {
        eshuMcpUrl = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--eshu-token") {
        eshuToken = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--timeout-ms") {
        timeoutMs = Number(requireFlagValue(rest, i, arg));
        i++;
      } else if (arg === "--account-map") {
        accountMapFile = path.resolve(requireFlagValue(rest, i, arg));
        i++;
      } else if (arg === "--github-org") {
        githubOrg = requireFlagValue(rest, i, arg);
        i++;
      } else if (arg === "--org-label") {
        orgLabel = requireFlagValue(rest, i, arg);
        i++;
      } else {
        throw new Error(`Unknown option "${arg}"`);
      }
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("--port (or PORT) must be an integer between 1 and 65535");
    }
    if (!Number.isFinite(timeoutMs) || timeoutMs < 500) {
      throw new Error("--timeout-ms must be a number >= 500");
    }
  } catch (err) {
    io.stderr(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  const metrics = new MetricsRegistry({ runtimeRole: "bot" });
  const logger = new StructuredLogger({
    component: "slack-bot",
    runtimeRole: "bot",
    redactSecrets: [signingSecret, eshuToken],
  });

  const client = new EshuClient({
    baseUrl: eshuUrl,
    mcpUrl: eshuMcpUrl,
    token: eshuToken,
    timeoutMs,
    metrics,
    logger,
  });
  if (!client.isConfigured()) {
    io.stderr("Error: ESHU_URL is not configured.\n");
    return 2;
  }
  if (!signingSecret) {
    io.stderr("Error: SLACK_SIGNING_SECRET is required for the Slack bot server.\n");
    return 2;
  }

  const config: AutomationConfig = {
    accountNames: loadAccountMap({ accountMapFile }),
    githubOrg,
    orgLabel,
  };

  const server = createSlackBotServer({
    client,
    signingSecret,
    config,
    port,
    host,
    logger,
    metrics,
  });
  await new Promise<void>((resolve) => {
    server.listen(port, host, () => {
      logger.info("Eshu Slack bot server listening", {
        event_name: "slack.server.started",
        host,
        port,
      });
      resolve();
    });
  });

  await new Promise<void>((resolve) => {
    const shutdown = () => {
      logger.info("Eshu Slack bot server shutting down", {
        event_name: "slack.server.stopping",
      });
      server.close(() => resolve());
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  });
  return 0;
}

export async function run(argv: string[], io: CliIo = DEFAULT_IO): Promise<number> {
  const [domain, ...rest] = argv;
  if (!domain || domain === "-h" || domain === "--help" || domain === "help") {
    io.stdout(ROOT_HELP + "\n");
    return 0;
  }
  if (domain === "security") {
    return runWithTraceContext(startRootTraceContext(), () => handleSecurity(rest, io));
  }
  if (domain === "bot") {
    return handleBot(rest, io);
  }
  io.stderr(`Error: unknown domain "${domain}". Run "eshu-automations --help" for usage.\n`);
  return 2;
}

if (require.main === module) {
  run(process.argv.slice(2))
    .then((code) => process.exit(code))
    .catch((err) => {
      const cliLogger = new StructuredLogger({
        component: "cli",
        runtimeRole: "cli",
        redactSecrets: [
          process.env.ESHU_API_TOKEN,
          process.env.ESHU_TOKEN,
          process.env.SLACK_SIGNING_SECRET,
          process.env.SLACK_BOT_TOKEN,
          process.env.SLACK_WEBHOOK_URL,
          process.env.ESHU_WEBHOOK_TOKEN,
        ],
      });
      const { errorClass, httpStatus } = classifyError(err);
      cliLogger.error("CLI invocation failed", {
        event_name: "cli.invocation.failed",
        error_class: errorClass,
        ...(httpStatus !== undefined ? { http_status: httpStatus } : {}),
      });
      process.exit(1);
    });
}
