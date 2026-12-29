// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import crypto from "node:crypto";
import http from "node:http";
import type { AutomationConfig } from "../config.js";
import { buildDailyVulnerabilityDigest } from "../automations/security/alerts.js";
import { EshuClient } from "../eshu-client.js";
import {
  formatCveCorrelationSlack,
  formatDailyDigestSlack,
  type SlackMessagePayload,
} from "../sinks/slack.js";
import {
  classifyError,
  MetricsRegistry,
  PROMETHEUS_CONTENT_TYPE,
  redactSensitiveText,
  runWithTraceContext,
  startRootTraceContext,
  StructuredLogger,
  type BotOutcomeLabel,
  type BotRouteLabel,
  type LogSeverityText,
  type SlashCommandLabel,
  type StatusClassLabel,
} from "../telemetry/index.js";

const MAX_BODY_BYTES = 128 * 1024;
const MAX_TIMESTAMP_DRIFT_SECONDS = 300;

export type LegacyLoggerSink = Pick<Console, "info" | "error">;

export interface SlackBotServerOptions {
  client: EshuClient;
  signingSecret: string;
  config?: AutomationConfig;
  port?: number;
  host?: string;
  fetchFn?: typeof fetch;
  logger?: StructuredLogger | LegacyLoggerSink;
  logWriter?: (line: string, severity: LogSeverityText) => void;
  metrics?: MetricsRegistry;
}

/**
 * Verifies Slack's v0 HMAC-SHA256 request signature with replay protection.
 * https://api.slack.com/authentication/verifying-requests-from-slack
 */
export function verifySlackSignature(params: {
  signingSecret: string;
  timestampHeader: string | undefined;
  signatureHeader: string | undefined;
  rawBody: string;
  nowEpochSeconds?: number;
}): boolean {
  const { signingSecret, timestampHeader, signatureHeader, rawBody } = params;
  if (!signingSecret || !timestampHeader || !signatureHeader) return false;

  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts)) return false;
  const now = params.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - ts) > MAX_TIMESTAMP_DRIFT_SECONDS) return false;

  const base = `v0:${timestampHeader}:${rawBody}`;
  const expected = `v0=${crypto.createHmac("sha256", signingSecret).update(base).digest("hex")}`;
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(signatureHeader, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

const SLASH_HELP_TEXT = [
  "*Eshu Slack Commands*",
  "• `/eshu cve CVE-2026-111497` — Correlate a CVE across code, images, cloud findings, and toxic hosts",
  "• `/eshu digest` — Run the 24h vulnerability digest on demand",
  "• `/eshu actions` — Show the top 5 highest-leverage remediation actions",
  "• `/eshu posture` — Show current cloud posture, toxic hosts, and collector health",
].join("\n");

export async function executeSlashCommand(
  rawText: string,
  client: EshuClient,
  config: AutomationConfig = { accountNames: {} },
): Promise<SlackMessagePayload> {
  const tokens = rawText.trim().split(/\s+/).filter(Boolean);
  const cmd = (tokens[0] ?? "help").toLowerCase();

  if (cmd === "help" || cmd === "-h" || cmd === "--help") {
    return {
      text: SLASH_HELP_TEXT,
      blocks: [{ type: "section", text: { type: "mrkdwn", text: SLASH_HELP_TEXT } }],
    };
  }

  if (cmd === "cve" || /^cve-\d{4}-\d{4,}$/i.test(cmd)) {
    const cveId = (cmd === "cve" ? tokens[1] : cmd) ?? "";
    if (!/^cve-\d{4}-\d{4,}$/i.test(cveId)) {
      return {
        text: "Usage: `/eshu cve CVE-YYYY-NNNN`",
        blocks: [
          {
            type: "section",
            text: { type: "mrkdwn", text: "Usage: `/eshu cve CVE-YYYY-NNNN`" },
          },
        ],
      };
    }
    const env = await client.correlateCveEndToEnd(cveId);
    return formatCveCorrelationSlack(env.data, config);
  }

  if (cmd === "digest") {
    const hours = tokens[1] ? Number(tokens[1]) : 24;
    const digest = await buildDailyVulnerabilityDigest(client, {
      config,
      windowHours: Number.isFinite(hours) && hours >= 1 ? hours : 24,
      topActionsLimit: 4,
    });
    return formatDailyDigestSlack(digest, config);
  }

  if (cmd === "actions") {
    const env = await client.rankRemediationActions({ limit: 5 });
    const actions = env.data.actions ?? [];
    if (actions.length === 0) {
      return { text: "No ranked remediation actions returned by Eshu." };
    }
    const lines = actions.map((a) => {
      const parts: string[] = [];
      if (a.affected_code_repos > 0) parts.push(`${a.affected_code_repos} repo(s)`);
      if (a.affected_cloud_findings > 0) parts.push(`${a.affected_cloud_findings} cloud`);
      if (a.affected_toxic_hosts > 0) parts.push(`${a.affected_toxic_hosts} toxic host(s)`);
      return `${a.rank}. *${a.title}* (\`${a.category}\` · score ${a.score})${parts.length ? ` — ${parts.join(", ")}` : ""}`;
    });
    return {
      text: `Top ${actions.length} Eshu remediation actions`,
      attachments: [
        {
          color: "#F79009",
          blocks: [
            {
              type: "header",
              text: { type: "plain_text", text: "Top Eshu Remediation Actions", emoji: true },
            },
            {
              type: "section",
              text: { type: "mrkdwn", text: lines.join("\n") },
            },
          ],
        },
      ],
    };
  }

  if (cmd === "posture") {
    const env = await client.getSecurityPosture();
    const p = env.data;
    const lines = [
      `*Cloud Findings:* ${(p.cloud_findings?.total_findings ?? 0).toLocaleString()} (${(p.cloud_findings?.by_severity?.CRITICAL ?? 0).toLocaleString()} CRIT · ${(p.cloud_findings?.by_severity?.HIGH ?? 0).toLocaleString()} HIGH · ${(p.cloud_findings?.exploit_available ?? 0).toLocaleString()} exploit-avail)`,
      `*Toxic Hosts:* ${p.toxic_hosts?.unique_hosts ?? 0} unique (${p.toxic_hosts?.by_severity?.critical ?? 0} critical)`,
      `*Collectors:* ${p.collector_readiness?.live ?? 0}/${p.collector_readiness?.total ?? 0} live (${p.collector_readiness?.degraded ?? 0} degraded)`,
    ];
    return {
      text: "Eshu Security Posture",
      attachments: [
        {
          color: (p.toxic_hosts?.by_severity?.critical ?? 0) > 0 ? "#D92D20" : "#12B76A",
          blocks: [
            {
              type: "header",
              text: { type: "plain_text", text: "Eshu Security Posture", emoji: true },
            },
            {
              type: "section",
              text: { type: "mrkdwn", text: lines.join("\n") },
            },
          ],
        },
      ],
    };
  }

  return {
    text: `Unknown command "${cmd}".\n${SLASH_HELP_TEXT}`,
    blocks: [
      {
        type: "section",
        text: { type: "mrkdwn", text: `Unknown command \`${cmd}\`.\n\n${SLASH_HELP_TEXT}` },
      },
    ],
  };
}

function readRequestBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

export function classifySlashCommand(rawText: string): SlashCommandLabel {
  const tokens = rawText.trim().split(/\s+/).filter(Boolean);
  const cmd = (tokens[0] ?? "help").toLowerCase();
  if (cmd === "help" || cmd === "-h" || cmd === "--help") return "help";
  if (cmd === "cve" || /^cve-\d{4}-\d{4,}$/i.test(cmd)) return "cve";
  if (cmd === "digest") return "digest";
  if (cmd === "actions") return "actions";
  if (cmd === "posture") return "posture";
  return "unknown";
}

function resolveBotLogger(opts: SlackBotServerOptions, redactSecrets: string[]): StructuredLogger {
  if (opts.logger instanceof StructuredLogger) {
    return opts.logger.child({
      component: "slack-bot",
      runtimeRole: "bot",
      redactSecrets,
    });
  }
  const writer =
    opts.logWriter ??
    (opts.logger
      ? (line: string, severity: LogSeverityText) => {
          if (severity === "ERROR" || severity === "WARN") {
            opts.logger!.error(line);
          } else {
            opts.logger!.info(line);
          }
        }
      : undefined);
  return new StructuredLogger({
    component: "slack-bot",
    runtimeRole: "bot",
    writer,
    redactSecrets,
  });
}

function statusClassFor(statusCode: number): StatusClassLabel {
  if (statusCode >= 500) return "5xx";
  if (statusCode >= 400) return "4xx";
  return "2xx";
}

function singleHeader(value: string | string[] | undefined): string | undefined {
  if (typeof value === "string") return value;
  if (Array.isArray(value) && value.length > 0) return value[0];
  return undefined;
}

export function createSlackBotServer(opts: SlackBotServerOptions): http.Server {
  const fetchFn = opts.fetchFn ?? fetch;
  const config = opts.config ?? { accountNames: {} };
  const redactSecrets = [opts.signingSecret, ...opts.client.getRedactSecrets()].filter(Boolean);
  const log = resolveBotLogger(opts, redactSecrets);
  const metrics = opts.metrics ?? opts.client.getMetricsRegistry();

  return http.createServer(async (req, res) => {
    const reqStart = performance.now();
    const urlPath = (req.url ?? "/").split("?")[0];
    const traceCtx = startRootTraceContext({
      traceparent: singleHeader(req.headers["traceparent"]),
      tracestate: singleHeader(req.headers["tracestate"]),
    });

    const respondJson = (
      route: BotRouteLabel,
      statusCode: number,
      outcome: BotOutcomeLabel,
      payload: unknown,
    ): void => {
      metrics.observeBotRequest(
        route,
        statusClassFor(statusCode),
        outcome,
        (performance.now() - reqStart) / 1000,
      );
      res.writeHead(statusCode, { "Content-Type": "application/json" });
      res.end(JSON.stringify(payload));
    };

    await runWithTraceContext(traceCtx, async () => {
      if (req.method === "GET" && urlPath === "/healthz") {
        respondJson("healthz", 200, "accepted", { ok: true });
        return;
      }

      if (req.method === "GET" && urlPath === "/readyz") {
        if (!opts.client.isConfigured()) {
          respondJson("readyz", 503, "failed", { ok: false, error: "eshu_not_configured" });
          return;
        }
        respondJson("readyz", 200, "accepted", { ok: true });
        return;
      }

      if (req.method === "GET" && urlPath === "/metrics") {
        const body = metrics.renderText();
        metrics.observeBotRequest("metrics", "2xx", "accepted", (performance.now() - reqStart) / 1000);
        res.writeHead(200, { "Content-Type": PROMETHEUS_CONTENT_TYPE });
        res.end(body);
        return;
      }

      if (req.method !== "POST" || urlPath !== "/slack/commands") {
        respondJson("other", 404, "rejected", { error: "not_found" });
        return;
      }

      let rawBody = "";
      try {
        rawBody = await readRequestBody(req);
      } catch {
        log.warn("Slack request rejected: payload too large", {
          event_name: "slack.request.rejected",
          reason: "payload_too_large",
        });
        respondJson("slack_commands", 413, "rejected", { error: "payload_too_large" });
        return;
      }

      const valid = verifySlackSignature({
        signingSecret: opts.signingSecret,
        timestampHeader: singleHeader(req.headers["x-slack-request-timestamp"]),
        signatureHeader: singleHeader(req.headers["x-slack-signature"]),
        rawBody,
      });
      if (!valid) {
        log.warn("Slack request rejected: invalid signature", {
          event_name: "slack.request.rejected",
          reason: "invalid_signature",
        });
        respondJson("slack_commands", 401, "rejected", { error: "invalid_signature" });
        return;
      }

      const form = new URLSearchParams(rawBody);
      const text = (form.get("text") ?? "").trim();
      const responseUrl = (form.get("response_url") ?? "").trim();
      const command = classifySlashCommand(text);

      // Immediate ack (< 3s Slack requirement)
      const isHelp = !text || /^help$/i.test(text);
      if (isHelp || !responseUrl) {
        const cmdStart = performance.now();
        try {
          const reply = await executeSlashCommand(text, opts.client, config);
          const durationSec = (performance.now() - cmdStart) / 1000;
          metrics.observeSlashCommand(command, "sync", "succeeded", durationSec);
          log.info("Slack slash command completed", {
            event_name: "slack.command.completed",
            command,
            delivery_mode: "sync",
            duration_ms: Math.round(durationSec * 1000),
          });
          respondJson("slack_commands", 200, "accepted", { response_type: "ephemeral", ...reply });
        } catch (err) {
          const durationSec = (performance.now() - cmdStart) / 1000;
          const { errorClass, httpStatus } = classifyError(err);
          metrics.observeSlashCommand(command, "sync", "failed", durationSec);
          log.error("Slack slash command execution failed", {
            event_name: "slack.command.failed",
            command,
            delivery_mode: "sync",
            duration_ms: Math.round(durationSec * 1000),
            error_class: errorClass,
            ...(httpStatus !== undefined ? { http_status: httpStatus } : {}),
          });
          const msg = redactSensitiveText(
            err instanceof Error ? err.message : String(err),
            redactSecrets,
          );
          respondJson("slack_commands", 200, "failed", {
            response_type: "ephemeral",
            text: `Eshu query failed: ${msg}`,
          });
        }
        return;
      }

      respondJson("slack_commands", 200, "accepted", {
        response_type: "ephemeral",
        text: `Querying Eshu for \`${text}\`…`,
      });

      // Run Eshu query asynchronously and post full Block Kit response to Slack response_url
      const asyncStart = performance.now();
      executeSlashCommand(text, opts.client, config)
        .then(async (payload) => {
          let postRes: Response;
          try {
            postRes = await fetchFn(responseUrl, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ response_type: "in_channel", ...payload }),
            });
          } catch (callbackErr) {
            const durationSec = (performance.now() - asyncStart) / 1000;
            const cbClass = classifyError(callbackErr);
            metrics.observeSlashCommand(command, "async", "callback_failed", durationSec);
            log.error("Slack response_url callback failed", {
              event_name: "slack.callback.failed",
              command,
              delivery_mode: "async",
              duration_ms: Math.round(durationSec * 1000),
              error_class: cbClass.errorClass,
            });
            return;
          }
          const durationSec = (performance.now() - asyncStart) / 1000;
          if (!postRes.ok) {
            metrics.observeSlashCommand(command, "async", "callback_failed", durationSec);
            log.error("Slack response_url callback returned non-2xx status", {
              event_name: "slack.callback.failed",
              command,
              delivery_mode: "async",
              http_status: postRes.status,
              duration_ms: Math.round(durationSec * 1000),
            });
            return;
          }
          metrics.observeSlashCommand(command, "async", "succeeded", durationSec);
          log.info("Slack slash command completed", {
            event_name: "slack.command.completed",
            command,
            delivery_mode: "async",
            duration_ms: Math.round(durationSec * 1000),
          });
        })
        .catch(async (err) => {
          const durationSec = (performance.now() - asyncStart) / 1000;
          const { errorClass, httpStatus } = classifyError(err);
          metrics.observeSlashCommand(command, "async", "failed", durationSec);
          log.error("Slack slash command execution failed", {
            event_name: "slack.command.failed",
            command,
            delivery_mode: "async",
            duration_ms: Math.round(durationSec * 1000),
            error_class: errorClass,
            ...(httpStatus !== undefined ? { http_status: httpStatus } : {}),
          });
          const msg = redactSensitiveText(
            err instanceof Error ? err.message : String(err),
            redactSecrets,
          );
          try {
            await fetchFn(responseUrl, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                response_type: "ephemeral",
                text: `Eshu query failed: ${msg}`,
              }),
            });
          } catch (callbackErr) {
            const cbClass = classifyError(callbackErr);
            log.warn("Failed to deliver Slack error callback", {
              event_name: "slack.callback.failed",
              command,
              delivery_mode: "async",
              error_class: cbClass.errorClass,
            });
          }
        });
    });
  });
}
