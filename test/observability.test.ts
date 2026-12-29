// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, test } from "node:test";
import {
  classifySlashCommand,
  createSlackBotServer,
} from "../src/bots/slack-server.js";
import { EshuClient } from "../src/eshu-client.js";
import {
  MetricsRegistry,
  parseTraceparent,
  PROMETHEUS_CONTENT_TYPE,
  runWithTraceContext,
  SEVERITY_NUMBERS,
  startRootTraceContext,
  StructuredLogger,
  type CanonicalLogRecord,
} from "../src/telemetry/index.js";

const W3C_TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

function jsonResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({ "content-type": "application/json" }),
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

function signSlackBody(secret: string, body: string, ts = String(Math.floor(Date.now() / 1000))): {
  ts: string;
  sig: string;
} {
  const sig = `v0=${crypto.createHmac("sha256", secret).update(`v0:${ts}:${body}`).digest("hex")}`;
  return { ts, sig };
}

function parseJsonLines(lines: string[]): CanonicalLogRecord[] {
  return lines.map((line) => JSON.parse(line) as CanonicalLogRecord);
}

describe("StructuredLogger canonical JSON schema and redaction", () => {
  test("emits Eshu canonical fields, OTel severity numbers, and active trace/span IDs", () => {
    const rawLines: string[] = [];
    const logger = new StructuredLogger({
      serviceName: "eshu-automations",
      component: "slack-bot",
      runtimeRole: "bot",
      minLevel: "DEBUG",
      writer: (line) => rawLines.push(line),
    });

    const traceCtx = startRootTraceContext({
      traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    });

    runWithTraceContext(traceCtx, () => {
      logger.debug("debug event", { event_name: "test.debug" });
      logger.info("info event", { event_name: "test.info" });
      logger.warn("warn event", { event_name: "test.warn" });
      logger.error("error event", { event_name: "test.error" });
    });

    // Emit one outside any trace context to confirm trace_id/span_id are omitted cleanly.
    logger.info("no-trace event");

    const entries = parseJsonLines(rawLines);
    assert.equal(entries.length, 5);

    const expectedLevels: Array<{ text: "DEBUG" | "INFO" | "WARN" | "ERROR"; num: number }> = [
      { text: "DEBUG", num: SEVERITY_NUMBERS.DEBUG },
      { text: "INFO", num: SEVERITY_NUMBERS.INFO },
      { text: "WARN", num: SEVERITY_NUMBERS.WARN },
      { text: "ERROR", num: SEVERITY_NUMBERS.ERROR },
    ];

    for (let i = 0; i < expectedLevels.length; i++) {
      const entry = entries[i];
      assert.ok(!Number.isNaN(Date.parse(entry.timestamp)), "timestamp must be ISO-8601 UTC");
      assert.equal(entry.severity_text, expectedLevels[i].text);
      assert.equal(entry.severity_number, expectedLevels[i].num);
      assert.equal(entry.service_name, "eshu-automations");
      assert.equal(entry.service_namespace, "eshu");
      assert.equal(entry.component, "slack-bot");
      assert.equal(entry.runtime_role, "bot");
      assert.equal(entry.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
      assert.equal(entry.span_id, traceCtx.spanId);
      assert.match(entry.span_id ?? "", /^[0-9a-f]{16}$/);
      assert.ok(typeof entry.body === "string" && entry.body.length > 0);
    }

    assert.equal(entries[4].trace_id, undefined);
    assert.equal(entries[4].span_id, undefined);
  });

  test("redacts canary tokens, secrets, auth headers, and forbidden keys from log output", () => {
    const rawLines: string[] = [];
    const canaryToken = "CANARY-ESHU-API-TOKEN-9876543210";
    const canarySigningSecret = "CANARY-SLACK-SIGNING-SECRET-112233";
    const canarySlackBot = ["xoxb", "1234567890", "CANARYBOTSECRET"].join("-");
    const canaryResponseUrl = [
      "https://hooks.slack.com",
      "commands",
      "T123",
      "B456",
      "CANARYHOOKSECRET",
    ].join("/");
    const canaryCommandText = "CANARY_RAW_USER_SLASH_COMMAND_TEXT_DO_NOT_LOG";

    const logger = new StructuredLogger({
      component: "slack-bot",
      runtimeRole: "bot",
      writer: (line) => rawLines.push(line),
      redactSecrets: [canaryToken, canarySigningSecret],
    });

    logger.error(
      `Upstream failed with Authorization: Bearer ${canaryToken} and ${canarySlackBot} and ${canaryResponseUrl} and secret ${canarySigningSecret}`,
      {
        event_name: "test.redaction",
        raw_text: canaryCommandText,
        text: canaryCommandText,
        myText: canaryCommandText,
        mytext: canaryCommandText,
        myToken: canaryToken,
        mySecretValue: canarySigningSecret,
        authorization: `Bearer ${canaryToken}`,
        signing_secret: canarySigningSecret,
        response_url: canaryResponseUrl,
        nested: {
          token: canaryToken,
          myToken: canaryToken,
          myText: canaryCommandText,
          mytext: canaryCommandText,
          mySecretValue: canarySigningSecret,
          command_text: canaryCommandText,
          safe_key: "safe-value",
        },
      },
    );

    const combined = rawLines.join("\n");
    assert.equal(combined.includes(canaryToken), false, "canary API token must never appear in logs");
    assert.equal(
      combined.includes(canarySigningSecret),
      false,
      "canary signing secret must never appear in logs",
    );
    assert.equal(
      combined.includes(canarySlackBot),
      false,
      "canary Slack bot token must never appear in logs",
    );
    assert.equal(
      combined.includes(canaryResponseUrl),
      false,
      "canary Slack response_url must never appear in logs",
    );
    assert.equal(
      combined.includes(canaryCommandText),
      false,
      "canary slash-command text must never appear in logs",
    );

    const parsed = parseJsonLines(rawLines)[0];
    assert.equal(parsed.raw_text, undefined);
    assert.equal(parsed.text, undefined);
    assert.equal(parsed.myText, undefined);
    assert.equal(parsed.mytext, undefined);
    assert.equal(parsed.myToken, undefined);
    assert.equal(parsed.mySecretValue, undefined);
    assert.equal(parsed.authorization, undefined);
    assert.equal(parsed.signing_secret, undefined);
    assert.equal(parsed.response_url, undefined);
    assert.deepEqual(parsed.nested, {
      token: "[REDACTED]",
      myToken: "[REDACTED]",
      myText: "[REDACTED]",
      mytext: "[REDACTED]",
      mySecretValue: "[REDACTED]",
      command_text: "[REDACTED]",
      safe_key: "safe-value",
    });
  });

  test("never logs canary user slash-command text or tokens across sync and async Slack server failures", async () => {
    const rawLines: string[] = [];
    const canaryUserText = "CANARY_SECRET_SLASH_TEXT_7f8e9d0c";
    const canaryApiToken = "eshu_canary_tok_aabbccddeeff0011";
    const canarySigningSecret = "CANARY-SIGNING-SECRET-XYZ987";
    const canaryResponseUrl = "https://hooks.slack.com/commands/T999/B888/CANARY_RESP_TOKEN";

    const logger = new StructuredLogger({
      component: "slack-bot",
      runtimeRole: "bot",
      minLevel: "DEBUG",
      writer: (line) => rawLines.push(line),
      redactSecrets: [canaryApiToken, canarySigningSecret],
    });

    const client = new EshuClient({
      baseUrl: "http://eshu.local:8080",
      token: canaryApiToken,
      logger,
      fetchFn: async () => {
        // Deliberately return 503 on both REST and MCP
        return jsonResponse({ error: `upstream rejected ${canaryApiToken}` }, 503);
      },
    });

    let asyncCallbackDone!: () => void;
    const asyncCallbackPromise = new Promise<void>((resolve) => {
      asyncCallbackDone = resolve;
    });

    const server = createSlackBotServer({
      client,
      signingSecret: canarySigningSecret,
      logger,
      fetchFn: async () => {
        asyncCallbackDone();
        return jsonResponse({ ok: false }, 500);
      },
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === "object");

      // 1. Sync failure with canary user text (CVE + extra canary token in user text)
      const syncBody = new URLSearchParams({
        command: "/eshu",
        text: `cve CVE-2026-20002 ${canaryUserText}`,
      }).toString();
      const syncAuth = signSlackBody(canarySigningSecret, syncBody);
      const syncRes = await fetch(`http://127.0.0.1:${addr.port}/slack/commands`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "x-slack-request-timestamp": syncAuth.ts,
          "x-slack-signature": syncAuth.sig,
        },
        body: syncBody,
      });
      assert.equal(syncRes.status, 200);

      // 2. Async failure with canary user text AND canary response_url
      const asyncBody = new URLSearchParams({
        command: "/eshu",
        text: `posture ${canaryUserText}`,
        response_url: canaryResponseUrl,
      }).toString();
      const asyncAuth = signSlackBody(canarySigningSecret, asyncBody);
      const asyncRes = await fetch(`http://127.0.0.1:${addr.port}/slack/commands`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "x-slack-request-timestamp": asyncAuth.ts,
          "x-slack-signature": asyncAuth.sig,
        },
        body: asyncBody,
      });
      assert.equal(asyncRes.status, 200);
      await asyncCallbackPromise;
      // Allow trailing async log flush
      await new Promise((r) => setTimeout(r, 20));

      // 3. Invalid signature rejection
      const badSigRes = await fetch(`http://127.0.0.1:${addr.port}/slack/commands`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "x-slack-request-timestamp": syncAuth.ts,
          "x-slack-signature": "v0=deadbeefdeadbeefdeadbeefdeadbeef",
        },
        body: syncBody,
      });
      assert.equal(badSigRes.status, 401);

      // Verify logs were emitted and EVERY line is canonical JSON free of all canaries
      assert.ok(rawLines.length >= 4, `expected structured log lines, got ${rawLines.length}`);
      const allLogs = rawLines.join("\n");
      assert.equal(
        allLogs.includes(canaryUserText),
        false,
        "raw user slash-command text MUST NEVER appear in logs",
      );
      assert.equal(
        allLogs.includes(canaryApiToken),
        false,
        "Eshu API token MUST NEVER appear in logs",
      );
      assert.equal(
        allLogs.includes(canarySigningSecret),
        false,
        "Slack signing secret MUST NEVER appear in logs",
      );
      assert.equal(
        allLogs.includes(canaryResponseUrl),
        false,
        "Slack response_url MUST NEVER appear in logs",
      );
      assert.equal(
        allLogs.includes("deadbeefdeadbeef"),
        false,
        "Slack signature header MUST NEVER appear in logs",
      );

      const entries = parseJsonLines(rawLines);
      for (const entry of entries) {
        assert.equal(entry.service_namespace, "eshu");
        assert.equal(entry.service_name, "eshu-automations");
        assert.ok(entry.timestamp);
        assert.ok(entry.severity_text);
        assert.ok(typeof entry.severity_number === "number");
        assert.ok(typeof entry.body === "string");
        assert.ok(entry.component === "slack-bot" || entry.component === "eshu-client");
        assert.ok(typeof entry.trace_id === "string" && /^[0-9a-f]{32}$/.test(entry.trace_id));
        assert.ok(typeof entry.span_id === "string" && /^[0-9a-f]{16}$/.test(entry.span_id));
      }

      const failedCmdLogs = entries.filter((e) => e.event_name === "slack.command.failed");
      assert.equal(failedCmdLogs.length, 2);
      assert.deepEqual(
        failedCmdLogs.map((e) => e.command).sort(),
        ["cve", "posture"],
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe("GET /metrics Prometheus exposition & closed-vocabulary labels", () => {
  test("exposes HTTP 200 Prometheus text metrics for bot requests, slash commands, and Eshu API calls", async () => {
    const metrics = new MetricsRegistry({ runtimeRole: "bot" });
    const secret = "metrics-test-secret";
    const canaryUserArg = "CANARY_HIGH_CARDINALITY_USER_INPUT_42";

    const client = new EshuClient({
      baseUrl: "http://eshu.local:8080",
      metrics,
      logger: new StructuredLogger({
        component: "eshu-client",
        runtimeRole: "bot",
        writer: () => {},
      }),
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes("/api/v0/security/posture")) {
          // Force REST 404 -> MCP fallback so both rest and mcp series are recorded
          return jsonResponse({ error: "not_found" }, 404);
        }
        if (url.includes("/mcp")) {
          return jsonResponse({
            jsonrpc: "2.0",
            id: 1,
            result: {
              data: {
                cloud_findings: { total_findings: 10, by_severity: { CRITICAL: 1, HIGH: 2 } },
                toxic_hosts: { unique_hosts: 0, by_severity: { critical: 0 } },
                collector_readiness: { live: 5, total: 5, degraded: 0 },
              },
            },
          });
        }
        return jsonResponse({}, 404);
      },
    });

    const server = createSlackBotServer({
      client,
      signingSecret: secret,
      metrics,
      logWriter: () => {},
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === "object");

      // Idle scrape first
      const idleMetrics = await fetch(`http://127.0.0.1:${addr.port}/metrics`);
      assert.equal(idleMetrics.status, 200);
      assert.equal(idleMetrics.headers.get("content-type"), PROMETHEUS_CONTENT_TYPE);
      const idleText = await idleMetrics.text();
      assert.match(idleText, /# TYPE eshu_automations_info gauge/);
      assert.match(
        idleText,
        /eshu_automations_info\{service_name="eshu-automations",service_namespace="eshu",runtime_role="bot"\} 1/,
      );

      // Exercise /healthz, /readyz, and sync /slack/commands (posture + unknown with canary)
      assert.equal((await fetch(`http://127.0.0.1:${addr.port}/healthz`)).status, 200);
      assert.equal((await fetch(`http://127.0.0.1:${addr.port}/readyz`)).status, 200);

      const postureBody = new URLSearchParams({
        command: "/eshu",
        text: `posture ${canaryUserArg}`,
      }).toString();
      const postureAuth = signSlackBody(secret, postureBody);
      const postureRes = await fetch(`http://127.0.0.1:${addr.port}/slack/commands`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "x-slack-request-timestamp": postureAuth.ts,
          "x-slack-signature": postureAuth.sig,
        },
        body: postureBody,
      });
      assert.equal(postureRes.status, 200);

      const unknownBody = new URLSearchParams({
        command: "/eshu",
        text: canaryUserArg,
      }).toString();
      const unknownAuth = signSlackBody(secret, unknownBody);
      assert.equal(
        (
          await fetch(`http://127.0.0.1:${addr.port}/slack/commands`, {
            method: "POST",
            headers: {
              "content-type": "application/x-www-form-urlencoded",
              "x-slack-request-timestamp": unknownAuth.ts,
              "x-slack-signature": unknownAuth.sig,
            },
            body: unknownBody,
          })
        ).status,
        200,
      );

      const scrape = await fetch(`http://127.0.0.1:${addr.port}/metrics`);
      assert.equal(scrape.status, 200);
      assert.equal(scrape.headers.get("content-type"), PROMETHEUS_CONTENT_TYPE);
      const body = await scrape.text();

      assert.match(
        body,
        /eshu_automations_bot_requests_total\{service_name="eshu-automations",service_namespace="eshu",route="healthz",status_class="2xx",outcome="accepted"\} 1/,
      );
      assert.match(
        body,
        /eshu_automations_bot_requests_total\{service_name="eshu-automations",service_namespace="eshu",route="readyz",status_class="2xx",outcome="accepted"\} 1/,
      );
      assert.match(
        body,
        /eshu_automations_bot_requests_total\{service_name="eshu-automations",service_namespace="eshu",route="slack_commands",status_class="2xx",outcome="accepted"\} 2/,
      );
      assert.match(
        body,
        /eshu_automations_slash_commands_total\{service_name="eshu-automations",service_namespace="eshu",command="posture",mode="sync",outcome="succeeded"\} 1/,
      );
      assert.match(
        body,
        /eshu_automations_slash_commands_total\{service_name="eshu-automations",service_namespace="eshu",command="unknown",mode="sync",outcome="succeeded"\} 1/,
      );
      assert.match(
        body,
        /eshu_automations_eshu_api_requests_total\{service_name="eshu-automations",service_namespace="eshu",transport="rest",operation="get_security_posture",outcome="failed"\} 1/,
      );
      assert.match(
        body,
        /eshu_automations_eshu_api_requests_total\{service_name="eshu-automations",service_namespace="eshu",transport="mcp",operation="get_security_posture",outcome="succeeded"\} 1/,
      );
      assert.match(
        body,
        /eshu_automations_eshu_api_request_duration_seconds_bucket\{service_name="eshu-automations",service_namespace="eshu",transport="mcp",operation="get_security_posture",le="\+Inf"\} 1/,
      );
      assert.equal(
        body.includes(canaryUserArg),
        false,
        "unbounded user command text must never appear in Prometheus labels",
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  test("classifySlashCommand maps arbitrary input into a closed vocabulary", () => {
    assert.equal(classifySlashCommand(""), "help");
    assert.equal(classifySlashCommand("help"), "help");
    assert.equal(classifySlashCommand("cve CVE-2026-10001"), "cve");
    assert.equal(classifySlashCommand("CVE-2026-10001"), "cve");
    assert.equal(classifySlashCommand("digest 48"), "digest");
    assert.equal(classifySlashCommand("actions"), "actions");
    assert.equal(classifySlashCommand("posture"), "posture");
    assert.equal(classifySlashCommand("secret-arbitrary-user-input"), "unknown");
  });
});

describe("W3C traceparent and tracestate propagation", () => {
  test("EshuClient sends valid W3C traceparent on standalone REST and MCP requests", async () => {
    const capturedHeaders: Array<Record<string, string>> = [];
    const client = new EshuClient({
      baseUrl: "http://eshu.local:8080",
      logger: new StructuredLogger({
        component: "eshu-client",
        runtimeRole: "automation",
        writer: () => {},
      }),
      fetchFn: async (input, init) => {
        const hdrs = (init?.headers ?? {}) as Record<string, string>;
        capturedHeaders.push({ ...hdrs });
        if (String(input).includes("/api/v0/")) {
          return jsonResponse({ error: "not_mounted" }, 404);
        }
        return jsonResponse({
          jsonrpc: "2.0",
          id: 1,
          result: { data: { actions: [] } },
        });
      },
    });

    await client.rankRemediationActions({ limit: 3 });

    assert.equal(capturedHeaders.length, 2, "expected REST attempt + MCP fallback");
    const restTp = capturedHeaders[0]["traceparent"];
    const mcpTp = capturedHeaders[1]["traceparent"];
    assert.ok(restTp && W3C_TRACEPARENT_RE.test(restTp), `invalid REST traceparent: ${restTp}`);
    assert.ok(mcpTp && W3C_TRACEPARENT_RE.test(mcpTp), `invalid MCP traceparent: ${mcpTp}`);

    const restParsed = parseTraceparent(restTp);
    const mcpParsed = parseTraceparent(mcpTp);
    assert.ok(restParsed && mcpParsed);
    assert.equal(
      mcpParsed.traceId,
      restParsed.traceId,
      "MCP fallback must stay on the same trace_id as the failed REST attempt",
    );
    assert.notEqual(
      mcpParsed.spanId,
      restParsed.spanId,
      "MCP fallback must mint a distinct child span_id",
    );
  });

  test("Slack server propagates inbound traceparent/tracestate into EshuClient and logs, or generates a root trace", async () => {
    const rawLines: string[] = [];
    const outboundHeaders: Array<{ traceparent?: string; tracestate?: string }> = [];
    const secret = "trace-test-secret";

    const logger = new StructuredLogger({
      component: "slack-bot",
      runtimeRole: "bot",
      minLevel: "DEBUG",
      writer: (line) => rawLines.push(line),
    });

    const client = new EshuClient({
      baseUrl: "http://eshu.local:8080",
      logger,
      fetchFn: async (_input, init) => {
        const hdrs = (init?.headers ?? {}) as Record<string, string>;
        outboundHeaders.push({
          traceparent: hdrs["traceparent"],
          tracestate: hdrs["tracestate"],
        });
        return jsonResponse({
          data: {
            cloud_findings: { total_findings: 1, by_severity: { CRITICAL: 0, HIGH: 1 } },
            toxic_hosts: { unique_hosts: 0, by_severity: { critical: 0 } },
            collector_readiness: { live: 1, total: 1, degraded: 0 },
          },
        });
      },
    });

    let asyncDone!: () => void;
    const asyncPromise = new Promise<void>((resolve) => {
      asyncDone = resolve;
    });

    const server = createSlackBotServer({
      client,
      signingSecret: secret,
      logger,
      fetchFn: async () => {
        asyncDone();
        return jsonResponse({ ok: true });
      },
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === "object");

      // Case A: Inbound valid traceparent + tracestate across async execution
      const inboundTraceId = "0af7651916cd43dd8448eb211c80319c";
      const inboundParentSpan = "b7ad6b7169203331";
      const inboundTracestate = "congo=t61rcWkgMzE,eshu=1";

      const asyncBody = new URLSearchParams({
        command: "/eshu",
        text: "posture",
        response_url: "https://hooks.slack.com/commands/T1/B1/TESTTOKEN",
      }).toString();
      const authA = signSlackBody(secret, asyncBody);
      const resA = await fetch(`http://127.0.0.1:${addr.port}/slack/commands`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "x-slack-request-timestamp": authA.ts,
          "x-slack-signature": authA.sig,
          traceparent: `00-${inboundTraceId}-${inboundParentSpan}-01`,
          tracestate: inboundTracestate,
        },
        body: asyncBody,
      });
      assert.equal(resA.status, 200);
      await asyncPromise;
      await new Promise((r) => setTimeout(r, 20));

      assert.equal(outboundHeaders.length, 1);
      const outA = parseTraceparent(outboundHeaders[0].traceparent);
      assert.ok(outA, `expected valid outbound traceparent, got ${outboundHeaders[0].traceparent}`);
      assert.equal(outA.traceId, inboundTraceId);
      assert.notEqual(outA.spanId, inboundParentSpan);
      assert.equal(outboundHeaders[0].tracestate, inboundTracestate);

      const entriesA = parseJsonLines(rawLines);
      const completedA = entriesA.find((e) => e.event_name === "slack.command.completed");
      assert.ok(completedA, "expected slack.command.completed log");
      assert.equal(completedA.trace_id, inboundTraceId);
      assert.ok(completedA.span_id && completedA.span_id !== inboundParentSpan);

      // Case B: No inbound traceparent (and invalid all-zero traceparent) -> generates fresh root trace
      rawLines.length = 0;
      outboundHeaders.length = 0;

      const syncBody = new URLSearchParams({ command: "/eshu", text: "posture" }).toString();
      const authB = signSlackBody(secret, syncBody);
      const resB = await fetch(`http://127.0.0.1:${addr.port}/slack/commands`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "x-slack-request-timestamp": authB.ts,
          "x-slack-signature": authB.sig,
          traceparent: "00-00000000000000000000000000000000-0000000000000000-01",
        },
        body: syncBody,
      });
      assert.equal(resB.status, 200);

      assert.equal(outboundHeaders.length, 1);
      const outB = parseTraceparent(outboundHeaders[0].traceparent);
      assert.ok(outB);
      assert.notEqual(outB.traceId, "00000000000000000000000000000000");
      assert.equal(outboundHeaders[0].tracestate, undefined);

      const entriesB = parseJsonLines(rawLines);
      const completedB = entriesB.find((e) => e.event_name === "slack.command.completed");
      assert.ok(completedB);
      assert.equal(completedB.trace_id, outB.traceId);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
