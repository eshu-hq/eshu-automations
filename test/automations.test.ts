// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import {
  buildDailyVulnerabilityDigest,
  buildGitHubFileUrl,
  commitWatchState,
  filterBulletinFeed,
  watchNewExposures,
} from "../src/automations/security/alerts.js";
import {
  createSlackBotServer,
  executeSlashCommand,
  verifySlackSignature,
} from "../src/bots/slack-server.js";
import { run } from "../src/cli.js";
import { formatAccount, loadAccountMap, resolveAccountId } from "../src/config.js";
import { extractCveIds, parseBulletinFeed } from "../src/core/rss.js";
import { loadAlertState } from "../src/core/state.js";
import { EshuClient } from "../src/eshu-client.js";
import {
  formatCveCorrelationSlack,
  formatDailyDigestSlack,
  formatFilterFeedSlackBatch,
  formatSecurityWatchSlack,
  postSlackBotMessage,
  postSlackWebhook,
} from "../src/sinks/slack.js";
import { postJsonWebhook } from "../src/sinks/webhook.js";

function jsonResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({ "content-type": "application/json" }),
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

describe("config & account map", () => {
  test("loads account map JSON and resolves/formats aliases", () => {
    const map = loadAccountMap({
      accountMapJson: JSON.stringify({
        "111122223333": "prod-app",
        "444455556666": "staging-app",
      }),
    });
    assert.equal(formatAccount("111122223333", map, false), "prod-app");
    assert.equal(formatAccount("111122223333", map, true), "prod-app (111122223333)");
    assert.equal(formatAccount("999999999999", map, false), "999999999999");
    assert.equal(resolveAccountId("PROD-APP", map), "111122223333");
    assert.equal(resolveAccountId("444455556666", map), "444455556666");
  });
});

describe("RSS & CISA KEV bulletin parser", () => {
  test("extracts unique sorted CVE IDs and parses RSS 2.0 + CISA KEV JSON", () => {
    assert.deepEqual(
      extractCveIds("Detected cve-2026-10001, CVE-2026-10002, and CVE-2026-10001."),
      ["CVE-2026-10001", "CVE-2026-10002"],
    );

    const xml = `<rss version="2.0"><channel>
      <item>
        <title><![CDATA[Cloud Advisory (CVE-2026-10001)]]></title>
        <guid>ADV-001</guid>
        <link>https://example.com/adv-001</link>
        <pubDate>Mon, 14 Dec 2026 12:00:00 GMT</pubDate>
        <description>Affects unrelated service CVE-2026-10001.</description>
      </item>
    </channel></rss>`;
    const rss = parseBulletinFeed(xml);
    assert.equal(rss.length, 1);
    assert.equal(rss[0].id, "ADV-001");
    assert.deepEqual(rss[0].cves, ["CVE-2026-10001"]);

    const kev = parseBulletinFeed(
      JSON.stringify({
        vulnerabilities: [
          {
            cveID: "CVE-2026-20002",
            vulnerabilityName: "Example Library RCE",
            dateAdded: "2026-12-14",
            shortDescription: "Remote code execution.",
          },
        ],
      }),
    );
    assert.equal(kev.length, 1);
    assert.deepEqual(kev[0].cves, ["CVE-2026-20002"]);
  });
});

describe("filterBulletinFeed", () => {
  test("drops zero-impact bulletins, keeps hits, and deduplicates via state file", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "eshu-auto-feed-"));
    const feedPath = path.join(tmpDir, "feed.xml");
    const statePath = path.join(tmpDir, "state.json");
    fs.writeFileSync(
      feedPath,
      `<rss><channel>
        <item><title>Irrelevant (CVE-2026-10001)</title><guid>B-1</guid><description>CVE-2026-10001</description></item>
        <item><title>Impacting (CVE-2026-20002)</title><guid>B-2</guid><link>https://example.com/b2</link><description>CVE-2026-20002</description></item>
      </channel></rss>`,
      "utf8",
    );

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes("CVE-2026-10001")) {
        return jsonResponse({
          data: {
            cve_id: "CVE-2026-10001",
            vulnerability: { severity_label: "CRITICAL", cvss_score: 9.3, known_exploited: false },
            code_impact: [],
            security_alerts: [],
            containers_and_sboms: { container_images: [], sbom_attachments: [] },
            cloud_runtime: [],
            blast_radius: [],
            missing_bridges: [],
            summary: {
              code_repos_count: 0,
              alerts_count: 0,
              container_images_count: 0,
              sbom_attachments_count: 0,
              cloud_findings_count: 0,
              cloud_accounts: [],
              toxic_hosts_count: 0,
              correlates_code_and_cloud: false,
            },
          },
        });
      }
      return jsonResponse({
        data: {
          cve_id: "CVE-2026-20002",
          vulnerability: {
            severity_label: "CRITICAL",
            cvss_score: 9.8,
            known_exploited: true,
            fixed_versions: ["2.0.1"],
          },
          code_impact: [
            {
              finding_id: "f-1",
              repository_name: "acme/payments-api",
              package_name: "example-lib",
              observed_version: "2.0.0",
              fixed_version: "2.0.1",
            },
          ],
          security_alerts: [],
          containers_and_sboms: { container_images: [], sbom_attachments: [] },
          cloud_runtime: [],
          blast_radius: [],
          missing_bridges: [],
          summary: {
            code_repos_count: 1,
            alerts_count: 0,
            container_images_count: 0,
            sbom_attachments_count: 1,
            cloud_findings_count: 2,
            cloud_accounts: ["111122223333"],
            toxic_hosts_count: 1,
            correlates_code_and_cloud: true,
          },
        },
      });
    };

    const client = new EshuClient({ baseUrl: "http://eshu.local:8080", fetchFn: mockFetch });
    const config = { accountNames: { "111122223333": "prod-app" }, orgLabel: "Acme" };

    const first = await filterBulletinFeed(client, {
      feedFile: feedPath,
      stateFile: statePath,
      updateState: true,
    });
    assert.equal(first.dropped_irrelevant, 1);
    assert.equal(first.matched.length, 1);
    assert.equal(first.matched[0].bulletin.id, "B-2");

    const batch = formatFilterFeedSlackBatch(first, config);
    assert.equal(batch.length, 1);
    const rendered = JSON.stringify(batch[0]);
    assert.match(rendered, /prod-app/);
    assert.match(rendered, /payments-api/);
    assert.match(rendered, /Affecting Acme/);

    const second = await filterBulletinFeed(client, {
      feedFile: feedPath,
      stateFile: statePath,
      updateState: true,
    });
    assert.equal(second.skipped_seen, 2);
    assert.equal(second.matched.length, 0);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  test("does not mark bulletin as seen when CVE correlation fails transiently, and retries cleanly", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "eshu-auto-retry-"));
    const feedPath = path.join(tmpDir, "feed.xml");
    const statePath = path.join(tmpDir, "state.json");
    fs.writeFileSync(
      feedPath,
      `<rss><channel>
        <item><title>Impacting (CVE-2026-20002)</title><guid>B-RETRY</guid><description>CVE-2026-20002</description></item>
      </channel></rss>`,
      "utf8",
    );

    let failNext = true;
    const client = new EshuClient({
      baseUrl: "http://eshu.local:8080",
      fetchFn: async () => {
        if (failNext) {
          return jsonResponse({ error: "transient_outage" }, 503);
        }
        return jsonResponse({
          data: {
            cve_id: "CVE-2026-20002",
            vulnerability: { severity_label: "CRITICAL", cvss_score: 9.8, known_exploited: true },
            code_impact: [{ finding_id: "f1", repository_name: "acme/api" }],
            security_alerts: [],
            containers_and_sboms: { container_images: [], sbom_attachments: [] },
            cloud_runtime: [],
            blast_radius: [],
            missing_bridges: [],
            summary: {
              code_repos_count: 1,
              alerts_count: 0,
              container_images_count: 0,
              sbom_attachments_count: 0,
              cloud_findings_count: 0,
              cloud_accounts: [],
              toxic_hosts_count: 0,
              correlates_code_and_cloud: false,
            },
          },
        });
      },
    });

    const first = await filterBulletinFeed(client, {
      feedFile: feedPath,
      stateFile: statePath,
      updateState: true,
    });
    assert.equal(first.matched.length, 0);
    assert.equal(first.dropped_irrelevant, 0);
    assert.equal(first.warnings.length, 1);
    assert.deepEqual(loadAlertState(statePath).seen_bulletin_ids, []);

    failNext = false;
    const second = await filterBulletinFeed(client, {
      feedFile: feedPath,
      stateFile: statePath,
      updateState: true,
    });
    assert.equal(second.skipped_seen, 0);
    assert.equal(second.matched.length, 1);
    assert.deepEqual(loadAlertState(statePath).seen_bulletin_ids, ["B-RETRY"]);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  test("loadAlertState throws clearly on corrupt JSON instead of resetting silently", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "eshu-auto-corrupt-"));
    const statePath = path.join(tmpDir, "state.json");
    fs.writeFileSync(statePath, "{not valid json", "utf8");
    assert.throws(() => loadAlertState(statePath), /Corrupt state file/);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
});

describe("buildDailyVulnerabilityDigest + EC2 name hydration + sinks", () => {
  test("hydrates EC2 display names, falls back to MCP, formats Slack & delivers webhooks", async () => {
    const now = new Date("2026-12-15T12:00:00Z");
    const config = {
      accountNames: { "111122223333": "prod-app", "444455556666": "data-prod" },
      githubOrg: "acme",
      orgLabel: "Acme",
    };

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.includes("/api/v0/security/posture")) {
        return jsonResponse({
          data: {
            cloud_findings: {
              available: true,
              total_findings: 500,
              by_severity: { CRITICAL: 50, HIGH: 120 },
              exploit_available: 12,
              fix_available: 400,
            },
            toxic_hosts: { available: true, unique_hosts: 5, by_severity: { critical: 2 } },
            collector_readiness: { available: true, live: 19, total: 20, degraded: 1 },
          },
        });
      }
      if (url.includes("/api/v0/security/findings")) {
        return jsonResponse({
          data: {
            findings: [
              {
                uid: "f1",
                source_service: "inspector2",
                account_id: "111122223333",
                region: "us-east-1",
                finding_id: "arn:1",
                severity_label: "CRITICAL",
                cve_id: "CVE-2026-20002",
                title: "CVE-2026-20002 - tomcat-embed-core",
                exploit_available: true,
                fix_available: true,
                first_seen_at: "2026-12-15T09:00:00Z",
                affected_resources: [
                  {
                    resource_id: "i-0abc123456789def0",
                    resource_arn: "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc123456789def0",
                  },
                ],
              },
              {
                uid: "f2",
                source_service: "inspector2",
                account_id: "111122223333",
                region: "us-east-1",
                finding_id: "arn:2",
                severity_label: "CRITICAL",
                cve_id: "CVE-2026-20002",
                title: "CVE-2026-20002 - tomcat-embed-core",
                exploit_available: true,
                fix_available: true,
                first_seen_at: "2026-12-15T06:00:00Z",
                affected_resources: [
                  {
                    resource_id: "i-0abc123456789def0",
                    resource_arn: "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc123456789def0",
                  },
                ],
              },
            ],
          },
        });
      }
      if (url.includes("/api/v0/ownership/resolve")) {
        return jsonResponse({
          data: {
            results: [
              {
                selector: "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc123456789def0",
                status: "resolved",
                resource: {
                  arn: "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc123456789def0",
                  resource_id: "i-0abc123456789def0",
                  name: "payments-worker-prod",
                },
                repository: { repo_slug: "acme/payments-worker" },
              },
            ],
          },
        });
      }
      if (url.includes("/api/v0/supply-chain/impact/findings")) {
        return jsonResponse({ error: "not_mounted" }, 404);
      }
      if (url.includes("/mcp/message")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as { params?: { name?: string } };
        if (body.params?.name === "list_supply_chain_impact_findings") {
          return jsonResponse({
            jsonrpc: "2.0",
            id: 1,
            result: {
              content: [
                {
                  type: "resource",
                  resource: {
                    text: JSON.stringify({
                      data: {
                        findings: [
                          {
                            finding_id: "sc-1",
                            cve_id: "CVE-2026-30003",
                            repository_name: "acme/checkout-api",
                            ecosystem: "npm",
                            package_name: "lodash",
                            observed_version: "4.17.20",
                            fixed_version: "4.17.21",
                            cvss_score: 9.1,
                            known_exploited: true,
                            epss_probability: "0.85",
                            priority_score: 100,
                            priority_bucket: "critical",
                          },
                        ],
                      },
                    }),
                  },
                },
              ],
            },
          });
        }
      }
      if (url.includes("/api/v0/security/cve/CVE-2026-20002/correlation")) {
        return jsonResponse({
          data: {
            cve_id: "CVE-2026-20002",
            vulnerability: { known_exploited: true },
            code_impact: [{ finding_id: "x", repository_name: "acme/payments-worker" }],
            security_alerts: [],
            containers_and_sboms: { container_images: [], sbom_attachments: [] },
            cloud_runtime: [],
            blast_radius: [],
            missing_bridges: [],
            summary: {
              code_repos_count: 1,
              alerts_count: 0,
              container_images_count: 0,
              sbom_attachments_count: 0,
              cloud_findings_count: 1,
              cloud_accounts: ["111122223333"],
              toxic_hosts_count: 2,
              correlates_code_and_cloud: true,
            },
          },
        });
      }
      if (url.includes("/api/v0/security/remediation/top-actions")) {
        return jsonResponse({
          data: {
            actions: [
              {
                rank: 1,
                action_id: "dep:1",
                category: "dependency_upgrade",
                title: "Upgrade tomcat-embed-core",
                score: 250,
                affected_code_repos: 1,
                affected_cloud_findings: 3,
                affected_toxic_hosts: 2,
              },
            ],
          },
        });
      }
      if (url.includes("/api/v0/security/remediation/progress")) {
        return jsonResponse({
          data: {
            unticketed_exposures: [
              {
                account_id: "444455556666",
                resource_id: "arn:aws:ecr:us-east-1:444455556666:repository/analytics/runner",
                critical_count: 42,
                high_count: 80,
              },
            ],
          },
        });
      }
      return jsonResponse({ error: "unexpected" }, 500);
    };

    const client = new EshuClient({ baseUrl: "http://eshu.local:8080", fetchFn: mockFetch });
    const digest = await buildDailyVulnerabilityDigest(client, { config, now, windowHours: 24 });

    assert.equal(digest.source, "mixed");
    assert.equal(digest.new_cloud_cves.length, 1);
    assert.equal(digest.new_cloud_cves[0].first_seen_at, "2026-12-15T06:00:00Z");
    assert.equal(digest.new_cloud_cves[0].resources[0].display_name, "payments-worker-prod");
    assert.equal(digest.new_cloud_cves[0].resources[0].owning_repo, "acme/payments-worker");
    assert.equal(digest.new_cloud_cves[0].toxic_hosts_count, 2);

    const slack = formatDailyDigestSlack(digest, config);
    const rendered = JSON.stringify(slack);
    assert.match(rendered, /\*payments-worker-prod\* \(`i-0abc123456789def0`\)/);
    assert.match(rendered, /prod-app/);
    assert.match(rendered, /data-prod/);
    assert.match(rendered, /ecr\/analytics\/runner/);
    assert.equal(slack.attachments?.[0]?.color, "#D92D20");

    // Verify all 3 sinks
    let seenWebhook = "";
    await postSlackWebhook(
      "https://hooks.slack.com/services/TEXAMPLE/BEXAMPLE/EXAMPLETOKEN",
      slack,
      async (_u, init) => {
        seenWebhook = String(init?.body ?? "");
        return jsonResponse({ ok: true });
      },
    );
    assert.ok(seenWebhook.includes("payments-worker-prod"));

    const botRes = await postSlackBotMessage("xoxb-test", "C0123", slack, async () =>
      jsonResponse({ ok: true, ts: "1700000000.000100", channel: "C0123" }),
    );
    assert.equal(botRes.channel, "C0123");

    let genericAuth = "";
    await postJsonWebhook(
      "https://hooks.example.com/eshu",
      { event: "eshu.security.digest" },
      {
        bearerToken: "secret-123",
        fetchFn: async (_u, init) => {
          genericAuth = String((init?.headers as Record<string, string>)?.Authorization ?? "");
          return jsonResponse({ ok: true });
        },
      },
    );
    assert.equal(genericAuth, "Bearer secret-123");

    await assert.rejects(
      () =>
        postJsonWebhook(
          "http://insecure.example.com/hook",
          { ok: true },
          { bearerToken: "secret-123" },
        ),
      /Refusing to send Bearer token over plaintext http/,
    );
    await assert.rejects(
      () => postSlackWebhook("http://hooks.slack.com/services/TEXAMPLE/BEXAMPLE/EXAMPLETOKEN", slack),
      /must use https/,
    );
  });

  test("reports source=none when every Eshu call fails and warns when resource hydration fails", async () => {
    const failingClient = new EshuClient({
      baseUrl: "http://eshu.local:8080",
      fetchFn: async () => jsonResponse({ error: "down" }, 503),
    });
    const downDigest = await buildDailyVulnerabilityDigest(failingClient, {
      now: new Date("2026-12-15T12:00:00Z"),
    });
    assert.equal(downDigest.source, "none");
    assert.ok(downDigest.warnings.length >= 3);

    const hydrationFailClient = new EshuClient({
      baseUrl: "http://eshu.local:8080",
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes("/api/v0/security/findings")) {
          return jsonResponse({
            data: {
              findings: [
                {
                  uid: "f1",
                  source_service: "inspector2",
                  account_id: "111122223333",
                  region: "us-east-1",
                  finding_id: "arn:1",
                  severity_label: "CRITICAL",
                  cve_id: "CVE-2026-20002",
                  first_seen_at: "2026-12-15T11:00:00Z",
                  affected_resources: [{ resource_id: "i-123" }],
                },
              ],
            },
          });
        }
        return jsonResponse({ error: "unavailable" }, 503);
      },
    });
    const hydrationDigest = await buildDailyVulnerabilityDigest(hydrationFailClient, {
      now: new Date("2026-12-15T12:00:00Z"),
      enrichTopCves: 0,
    });
    assert.ok(
      hydrationDigest.warnings.some((w) => w.includes("resource name hydration unavailable")),
    );
  });
});

describe("Slack slash-command bot & CLI", () => {
  test("verifies Slack HMAC-SHA256 signatures and rejects stale timestamps", () => {
    const secret = "test-signing-secret";
    const body = "command=%2Feshu&text=cve+CVE-2026-20002";
    const ts = "1700000000";
    const sig = `v0=${crypto.createHmac("sha256", secret).update(`v0:${ts}:${body}`).digest("hex")}`;

    assert.equal(
      verifySlackSignature({
        signingSecret: secret,
        timestampHeader: ts,
        signatureHeader: sig,
        rawBody: body,
        nowEpochSeconds: 1700000050,
      }),
      true,
    );
    assert.equal(
      verifySlackSignature({
        signingSecret: secret,
        timestampHeader: ts,
        signatureHeader: sig,
        rawBody: body,
        nowEpochSeconds: 1700000500, // > 300s drift -> rejected
      }),
      false,
    );
    assert.equal(
      verifySlackSignature({
        signingSecret: secret,
        timestampHeader: ts,
        signatureHeader: "v0=deadbeef",
        rawBody: body,
        nowEpochSeconds: 1700000050,
      }),
      false,
    );
  });

  test("executes /eshu help and /eshu cve slash commands", async () => {
    const client = new EshuClient({
      baseUrl: "http://eshu.local:8080",
      fetchFn: async () =>
        jsonResponse({
          data: {
            cve_id: "CVE-2026-10001",
            vulnerability: { severity_label: "HIGH", cvss_score: 7.5 },
            code_impact: [],
            security_alerts: [],
            containers_and_sboms: { container_images: [], sbom_attachments: [] },
            cloud_runtime: [],
            blast_radius: [],
            missing_bridges: [],
            summary: {
              code_repos_count: 0,
              alerts_count: 0,
              container_images_count: 0,
              sbom_attachments_count: 0,
              cloud_findings_count: 0,
              cloud_accounts: [],
              toxic_hosts_count: 0,
              correlates_code_and_cloud: false,
            },
          },
        }),
    });

    const help = await executeSlashCommand("help", client);
    assert.match(help.text, /\/eshu cve/);

    const cve = await executeSlashCommand("cve CVE-2026-10001", client);
    assert.match(cve.text, /no observed impact/i);
    assert.equal(formatCveCorrelationSlack({
      cve_id: "CVE-2026-10001",
      code_impact: [],
      security_alerts: [],
      containers_and_sboms: { container_images: [], sbom_attachments: [] },
      cloud_runtime: [],
      blast_radius: [],
      missing_bridges: [],
      summary: {
        code_repos_count: 0,
        alerts_count: 0,
        container_images_count: 0,
        sbom_attachments_count: 0,
        cloud_findings_count: 0,
        cloud_accounts: [],
        toxic_hosts_count: 0,
        correlates_code_and_cloud: false,
      },
    }).attachments?.[0]?.color, "#12B76A");
  });

  test("CLI help and bot argument validation work cleanly", async () => {
    let out = "";
    const code = await run(["--help"], { stdout: (s) => (out += s), stderr: () => {} });
    assert.equal(code, 0);
    assert.match(out, /eshu-automations/);

    let err = "";
    const badPort = await run(["bot", "slack", "--port", "not-a-port"], {
      stdout: () => {},
      stderr: (s) => (err += s),
    });
    assert.equal(badPort, 2);
    assert.match(err, /--port/);

    let cveErr = "";
    const badCve = await run(["security", "correlate", "not-a-cve", "--eshu-url", "http://eshu.local:8080"], {
      stdout: () => {},
      stderr: (s) => (cveErr += s),
    });
    assert.equal(badCve, 2);
    assert.match(cveErr, /invalid CVE identifier/i);

    // Verify /readyz fails closed (503) when Eshu is not configured, while /healthz returns 200,
    // and sync slash-command Eshu failure returns HTTP 200 ephemeral error instead of hanging.
    const unconfiguredClient = new EshuClient({ baseUrl: "" });
    const secret = "test-secret";
    const server = createSlackBotServer({
      client: unconfiguredClient,
      signingSecret: secret,
      logger: { info: () => {}, error: () => {} },
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === "object");
      const health = await fetch(`http://127.0.0.1:${addr.port}/healthz`);
      assert.equal(health.status, 200);
      const ready = await fetch(`http://127.0.0.1:${addr.port}/readyz`);
      assert.equal(ready.status, 503);

      const body = "command=%2Feshu&text=cve+CVE-2026-20002";
      const ts = String(Math.floor(Date.now() / 1000));
      const sig = `v0=${crypto.createHmac("sha256", secret).update(`v0:${ts}:${body}`).digest("hex")}`;
      const cmdRes = await fetch(`http://127.0.0.1:${addr.port}/slack/commands`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "x-slack-request-timestamp": ts,
          "x-slack-signature": sig,
        },
        body,
      });
      assert.equal(cmdRes.status, 200);
      const cmdJson = (await cmdRes.json()) as { response_type?: string; text?: string };
      assert.equal(cmdJson.response_type, "ephemeral");
      assert.match(cmdJson.text ?? "", /Eshu query failed/);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe("Eshu-native security watch deduplication", () => {
  test("alerts once per exposure, stays silent on repeat runs, and alerts when CVE spreads to a new resource", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "eshu-watch-test-"));
    const stateFile = path.join(tmpDir, "watch-state.json");
    const now = new Date("2026-12-15T18:00:00Z");

    let cloudFindings = [
      {
        finding_id: "f-1",
        account_id: "111122223333",
        source_service: "inspector2",
        severity_label: "CRITICAL",
        status: "ACTIVE",
        cve_id: "CVE-2026-50001",
        title: "CVE-2026-50001 - openssl",
        exploit_available: true,
        fix_available: true,
        first_seen_at: "2026-12-15T17:00:00Z",
        affected_resources: [
          {
            resource_id: "i-001",
            resource_arn: "arn:aws:ec2:us-east-1:111122223333:instance/i-001",
          },
        ],
      },
    ];

    const kevFindings = [
      {
        finding_id: "sc-kev-1",
        cve_id: "CVE-2026-60001",
        severity: "critical",
        cvss_score: 9.8,
        known_exploited: true,
        repository_name: "acme/payments-api",
        ecosystem: "npm",
        package_name: "lodash",
        observed_version: "4.17.20",
        fixed_version: "4.17.21",
      },
    ];

    const reachableFindings = [
      // Duplicate of sc-kev-1 -> must not be duplicated into reachable section
      kevFindings[0],
      {
        finding_id: "sc-reach-2",
        cve_id: "CVE-2026-60002",
        severity: "critical",
        cvss_score: 9.1,
        known_exploited: false,
        repository_name: "acme/checkout-web",
        ecosystem: "npm",
        package_name: "express",
        observed_version: "4.18.0",
        fixed_version: "4.21.0",
      },
    ];

    const client = new EshuClient({
      baseUrl: "http://eshu.local:8080",
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes("/api/v0/security/findings")) {
          return jsonResponse({ data: { findings: cloudFindings } });
        }
        if (url.includes("/api/v0/supply-chain/impact/findings") && url.includes("kev=true")) {
          return jsonResponse({ data: { findings: kevFindings } });
        }
        if (
          url.includes("/api/v0/supply-chain/impact/findings") &&
          url.includes("reachability=reachable")
        ) {
          return jsonResponse({ data: { findings: reachableFindings } });
        }
        if (url.includes("/api/v0/security/cve/")) {
          return jsonResponse({
            data: {
              cve_id: "CVE-2026-50001",
              vulnerability: { known_exploited: true },
              code_impact: [],
              security_alerts: [],
              containers_and_sboms: { container_images: [], sbom_attachments: [] },
              cloud_runtime: [],
              blast_radius: [],
              missing_bridges: [],
              summary: {
                code_repos_count: 0,
                alerts_count: 0,
                container_images_count: 0,
                sbom_attachments_count: 0,
                cloud_findings_count: 1,
                cloud_accounts: ["111122223333"],
                toxic_hosts_count: 1,
                correlates_code_and_cloud: false,
              },
            },
          });
        }
        if (url.includes("/api/v0/ownership/resolve")) {
          return jsonResponse({
            data: {
              results: [
                {
                  selector: "arn:aws:ec2:us-east-1:111122223333:instance/i-001",
                  status: "resolved",
                  resource: { resource_id: "i-001", name: "web-prod-01" },
                },
                {
                  selector: "arn:aws:ec2:us-east-1:111122223333:instance/i-002",
                  status: "resolved",
                  resource: { resource_id: "i-002", name: "web-prod-02" },
                },
              ],
            },
          });
        }
        return jsonResponse({}, 404);
      },
    });

    const cfg = { accountNames: { "111122223333": "prod" }, githubOrg: "acme", orgLabel: "Acme" };

    // Run 1: all 3 net-new exposures emitted; state file NOT touched until commitWatchState
    const run1 = await watchNewExposures(client, { config: cfg, stateFile, now });
    assert.equal(run1.result.new_cloud_cves.length, 1);
    assert.equal(run1.result.new_cloud_cves[0].resources[0].display_name, "web-prod-01");
    assert.equal(run1.result.new_kev_code_findings.length, 1);
    assert.equal(run1.result.new_reachable_critical_findings.length, 1);
    assert.equal(run1.result.total_new_exposures, 3);
    assert.equal(fs.existsSync(stateFile), false, "state must not be saved before commit");

    const payload1 = formatSecurityWatchSlack(run1.result, cfg);
    assert.ok(payload1);
    const json1 = JSON.stringify(payload1);
    assert.match(json1, /web-prod-01/);
    assert.match(json1, /CVE-2026-50001/);
    assert.match(json1, /CVE-2026-60001/);
    assert.match(json1, /CVE-2026-60002/);

    // Simulate successful Slack delivery -> commit state
    commitWatchState(stateFile, run1.pending_seen_ids);
    assert.equal(loadAlertState(stateFile).seen_finding_ids.length, 3);

    // Run 2: identical Eshu data -> 0 new exposures, null Slack payload (complete silence!)
    const run2 = await watchNewExposures(client, { config: cfg, stateFile, now });
    assert.equal(run2.result.total_new_exposures, 0);
    assert.equal(run2.result.suppressed_seen_cloud_count, 1);
    assert.equal(run2.result.suppressed_seen_code_count, 2);
    assert.equal(formatSecurityWatchSlack(run2.result, cfg), null);

    // Run 3: same CVE spreads to a NEW host i-002 -> ONLY i-002 triggers a fresh alert!
    cloudFindings = [
      ...cloudFindings,
      {
        finding_id: "f-2",
        account_id: "111122223333",
        source_service: "inspector2",
        severity_label: "CRITICAL",
        status: "ACTIVE",
        cve_id: "CVE-2026-50001",
        title: "CVE-2026-50001 - openssl",
        exploit_available: true,
        fix_available: true,
        first_seen_at: "2026-12-15T17:30:00Z",
        affected_resources: [
          {
            resource_id: "i-002",
            resource_arn: "arn:aws:ec2:us-east-1:111122223333:instance/i-002",
          },
        ],
      },
    ];
    const run3 = await watchNewExposures(client, { config: cfg, stateFile, now });
    assert.equal(run3.result.total_new_exposures, 1);
    assert.equal(run3.result.new_cloud_cves.length, 1);
    assert.deepEqual(run3.result.new_cloud_cves[0].resource_ids, ["i-002"]);
    assert.equal(run3.result.new_cloud_cves[0].resources[0].display_name, "web-prod-02");
    assert.equal(run3.result.new_kev_code_findings.length, 0);
    assert.equal(run3.result.new_reachable_critical_findings.length, 0);
    assert.equal(run3.result.suppressed_seen_cloud_count, 1);

    const payload3 = formatSecurityWatchSlack(run3.result, cfg);
    assert.ok(payload3);
    assert.match(JSON.stringify(payload3), /web-prod-02/);
    assert.doesNotMatch(JSON.stringify(payload3), /web-prod-01/);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  test("security watch CLI exits non-zero when all Eshu queries fail instead of claiming no new exposures", async () => {
    const server = http.createServer((_req, res) => {
      res.statusCode = 503;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ error: "unavailable" }));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === "object");
      let err = "";
      const code = await run(
        ["security", "watch", "--eshu-url", `http://127.0.0.1:${addr.port}`, "--dry-run"],
        { stdout: () => {}, stderr: (s) => (err += s) },
      );
      assert.equal(code, 1);
      assert.match(err, /all Eshu security watch queries failed/i);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  test("security watch CLI enforces --state-file, refuses to consume exposures without a sink, and surfaces partial warnings", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "eshu-watch-cli-"));
    const stateFile = path.join(tmpDir, "state.json");
    const server = http.createServer((req, res) => {
      res.setHeader("content-type", "application/json");
      if ((req.url ?? "").includes("/api/v0/security/findings")) {
        res.statusCode = 200;
        res.end(JSON.stringify({ data: { findings: [], truncated: true } }));
        return;
      }
      // Simulate KEV / reachable backend failure while cloud succeeds -> partial failure
      res.statusCode = 503;
      res.end(JSON.stringify({ error: "unavailable" }));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === "object");

      // Missing --state-file on --seed-state -> exit 2
      let err1 = "";
      const c1 = await run(
        ["security", "watch", "--eshu-url", `http://127.0.0.1:${addr.port}`, "--seed-state"],
        { stdout: () => {}, stderr: (s) => (err1 += s) },
      );
      assert.equal(c1, 2);
      assert.match(err1, /--seed-state requires --state-file/i);

      // Missing sink on non-dry-run watch -> exit 2 and state file NOT written
      let err2 = "";
      const savedWebhook = process.env.SLACK_WEBHOOK_URL;
      const savedBot = process.env.SLACK_BOT_TOKEN;
      const savedGen = process.env.ESHU_WEBHOOK_URL;
      delete process.env.SLACK_WEBHOOK_URL;
      delete process.env.SLACK_BOT_TOKEN;
      delete process.env.ESHU_WEBHOOK_URL;
      try {
        const c2 = await run(
          [
            "security",
            "watch",
            "--eshu-url",
            `http://127.0.0.1:${addr.port}`,
            "--state-file",
            stateFile,
          ],
          { stdout: () => {}, stderr: (s) => (err2 += s) },
        );
        assert.equal(c2, 2);
        assert.match(err2, /no alert sink configured/i);
        assert.equal(fs.existsSync(stateFile), false);
      } finally {
        if (savedWebhook !== undefined) process.env.SLACK_WEBHOOK_URL = savedWebhook;
        if (savedBot !== undefined) process.env.SLACK_BOT_TOKEN = savedBot;
        if (savedGen !== undefined) process.env.ESHU_WEBHOOK_URL = savedGen;
      }

      // Partial failure + truncated page with 0 new exposures -> surfaces Warnings on stderr
      let out3 = "";
      let err3 = "";
      const c3 = await run(
        [
          "security",
          "watch",
          "--eshu-url",
          `http://127.0.0.1:${addr.port}`,
          "--state-file",
          stateFile,
          "--dry-run",
        ],
        { stdout: (s) => (out3 += s), stderr: (s) => (err3 += s) },
      );
      assert.equal(c3, 0);
      assert.match(out3, /No new exposures/);
      assert.match(err3, /Warnings:.*truncated.*KEV code findings unavailable/i);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("enriches AWS resources with owning repo + CODEOWNERS and code findings with exact GitHub file:line permalinks", async () => {
    assert.equal(
      buildGitHubFileUrl(
        "acme/payments-api",
        "services/api/package.json",
        undefined,
        "42eaf146f28cc2e7845d924ec0e97f6b3e95add8",
        42,
      ),
      "https://github.com/acme/payments-api/blob/42eaf146f28cc2e7845d924ec0e97f6b3e95add8/services/api/package.json#L42",
    );
    assert.equal(
      buildGitHubFileUrl("payments-api", "composer.lock", "acme", "invalid-sha", 191),
      "https://github.com/acme/payments-api/blob/HEAD/composer.lock#L191",
    );

    const now = new Date("2026-12-15T18:00:00Z");
    const client = new EshuClient({
      baseUrl: "http://eshu.local:8080",
      fetchFn: async (input, init) => {
        const url = String(input);
        if (url.includes("/api/v0/security/findings")) {
          return jsonResponse({
            data: {
              findings: [
                {
                  finding_id: "f-cloud-1",
                  account_id: "111122223333",
                  source_service: "inspector2",
                  severity_label: "CRITICAL",
                  status: "ACTIVE",
                  cve_id: "CVE-2026-77777",
                  title: "CVE-2026-77777 - openssl",
                  exploit_available: true,
                  fix_available: true,
                  first_seen_at: "2026-12-15T17:00:00Z",
                  affected_resources: [
                    {
                      resource_id: "i-999",
                      resource_arn: "arn:aws:ec2:us-east-1:111122223333:instance/i-999",
                    },
                  ],
                },
              ],
            },
          });
        }
        if (url.includes("/api/v0/supply-chain/impact/findings") && url.includes("kev=true")) {
          return jsonResponse({
            data: {
              findings: [
                {
                  finding_id: "sc-kev-99",
                  cve_id: "CVE-2026-88888",
                  severity: "critical",
                  cvss_score: 9.8,
                  known_exploited: true,
                  repository_id: "repository:r_123",
                  repository_name: "acme/payments-api",
                  ecosystem: "npm",
                  package_name: "lodash",
                  observed_version: "4.17.20",
                  fixed_version: "4.17.21",
                },
              ],
            },
          });
        }
        if (url.includes("/api/v0/supply-chain/impact/findings")) {
          return jsonResponse({ data: { findings: [] } });
        }
        if (url.includes("/api/v0/security/cve/")) {
          return jsonResponse({
            data: {
              cve_id: "CVE-2026-77777",
              vulnerability: { known_exploited: false },
              code_impact: [
                {
                  finding_id: "ci-1",
                  repository_name: "acme/billing-service",
                },
              ],
              security_alerts: [
                {
                  provider: "github_dependabot",
                  repository_name: "acme/legacy-worker",
                  state: "open",
                },
              ],
              containers_and_sboms: { container_images: [], sbom_attachments: [] },
              cloud_runtime: [],
              blast_radius: [],
              missing_bridges: [],
              summary: {
                code_repos_count: 1,
                alerts_count: 1,
                container_images_count: 0,
                sbom_attachments_count: 0,
                cloud_findings_count: 1,
                cloud_accounts: ["111122223333"],
                toxic_hosts_count: 0,
                correlates_code_and_cloud: true,
              },
            },
          });
        }
        if (url.includes("/api/v0/ownership/resolve")) {
          const body = JSON.parse(String(init?.body ?? "{}")) as { resources?: string[] };
          const results = (body.resources ?? []).map((sel) => {
            if (sel.includes("i-999")) {
              return {
                selector: sel,
                status: "resolved",
                repo_slug: "acme/terraform-stack-payments",
                default_codeowners: ["@acme/payments-platform"],
                resource: { resource_id: "i-999", name: "payments-api-prod-1" },
              };
            }
            if (sel === "acme/billing-service") {
              return {
                selector: sel,
                status: "resolved",
                repo_slug: "acme/billing-service",
                default_codeowners: ["@acme/billing-eng"],
              };
            }
            if (sel === "acme/legacy-worker") {
              return {
                selector: sel,
                status: "resolved",
                repo_slug: "acme/legacy-worker",
                default_codeowners: ["@acme/worker-eng"],
              };
            }
            return {
              selector: sel,
              status: "resolved",
              repo_slug: "acme/payments-api",
              default_codeowners: ["@acme/payments-eng"],
            };
          });
          return jsonResponse({ data: { results } });
        }
        if (url.includes("/api/v0/content/files/search")) {
          return jsonResponse({
            data: {
              results: [
                {
                  relative_path: "package-lock.json",
                  match_line: 880,
                  commit_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                },
                {
                  relative_path: "package.json",
                  match_line: 27,
                  commit_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                },
              ],
            },
          });
        }
        return jsonResponse({}, 404);
      },
    });

    const cfg = { accountNames: { "111122223333": "prod" }, githubOrg: "acme", orgLabel: "Acme" };
    const runResult = await watchNewExposures(client, { config: cfg, now });

    // Cloud resource gets display name + owning repo + CODEOWNERS
    const cloudCve = runResult.result.new_cloud_cves[0];
    const resRef = cloudCve.resources[0];
    assert.equal(resRef.display_name, "payments-api-prod-1");
    assert.equal(resRef.owning_repo, "acme/terraform-stack-payments");
    assert.deepEqual(resRef.codeowners, ["@acme/payments-platform"]);
    // Correlated repos come from both code_impact and security_alerts (Dependabot)
    assert.deepEqual(cloudCve.code_repos, ["acme/billing-service", "acme/legacy-worker"]);
    assert.deepEqual(cloudCve.repo_codeowners, {
      "acme/billing-service": ["@acme/billing-eng"],
      "acme/legacy-worker": ["@acme/worker-eng"],
    });

    // Code finding gets CODEOWNERS + manifest preferred over lockfile + exact GitHub permalink
    const kev = runResult.result.new_kev_code_findings[0];
    assert.deepEqual(kev.codeowners, ["@acme/payments-eng"]);
    assert.equal(kev.code_location?.relative_path, "package.json");
    assert.equal(kev.code_location?.line, 27);
    assert.equal(
      kev.code_location?.url,
      "https://github.com/acme/payments-api/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/package.json#L27",
    );

    const payload = formatSecurityWatchSlack(runResult.result, cfg);
    assert.ok(payload);
    const rendered = JSON.stringify(payload);
    assert.match(rendered, /terraform-stack-payments/);
    assert.match(rendered, /@acme\/payments-platform/);
    assert.match(rendered, /↳ Code:.*billing-service.*@acme\/billing-eng.*legacy-worker.*@acme\/worker-eng/);
    assert.match(rendered, /@acme\/payments-eng/);
    assert.match(rendered, /package\.json:27/);
    assert.match(rendered, /blob\/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\/package\.json#L27/);
  });

  test("routes MCP fallback to mcpUrl instead of REST baseUrl when configured", async () => {
    const calledUrls: string[] = [];
    const client = new EshuClient({
      baseUrl: "http://eshu-extracted-api.local:8080",
      mcpUrl: "http://eshu-mcp-server.local:8080",
      fetchFn: async (input) => {
        const url = String(input);
        calledUrls.push(url);
        if (url.startsWith("http://eshu-extracted-api.local:8080/api/v0/")) {
          return jsonResponse({ error: "timeout" }, 504);
        }
        if (url === "http://eshu-mcp-server.local:8080/mcp/message") {
          return jsonResponse({
            jsonrpc: "2.0",
            id: 1,
            result: { data: { findings: [], truncated: false } },
          });
        }
        return jsonResponse({}, 404);
      },
    });

    const res = await client.listSupplyChainImpactFindings({ kev: true });
    assert.equal(res.source, "eshu-mcp");
    assert.ok(calledUrls.includes("http://eshu-mcp-server.local:8080/mcp/message"));
    assert.ok(!calledUrls.includes("http://eshu-extracted-api.local:8080/mcp/message"));
  });

  test("paginates cloud findings via next_offset sorted by last_seen_desc and stops cleanly past cutoff", async () => {
    const now = new Date("2026-12-16T12:00:00Z");
    const requestedOffsets: number[] = [];
    const requestedSorts: string[] = [];

    const client = new EshuClient({
      baseUrl: "http://eshu.test",
      fetchFn: async (input) => {
        const url = new URL(String(input));
        if (url.pathname === "/api/v0/security/findings") {
          const offset = Number(url.searchParams.get("offset") ?? "0");
          requestedOffsets.push(offset);
          requestedSorts.push(url.searchParams.get("sort") ?? "");
          if (offset === 0) {
            // Simulate a 256 KiB byte-budget trim returning 176 rows with next_offset=176 (< limit 200).
            return jsonResponse({
              data: {
                findings: [
                  {
                    uid: "f-new-1",
                    source_service: "inspector2",
                    account_id: "111122223333",
                    region: "us-east-1",
                    finding_id: "f-new-1",
                    severity_label: "CRITICAL",
                    cve_id: "CVE-2026-10001",
                    first_seen_at: "2026-12-16T11:00:00Z",
                    last_seen_at: "2026-12-16T11:30:00Z",
                    affected_resources: [{ resource_id: "i-1" }],
                  },
                ],
                next_offset: 176,
                truncated: true,
              },
            });
          }
          if (offset === 176) {
            return jsonResponse({
              data: {
                findings: [
                  {
                    uid: "f-new-2",
                    source_service: "inspector2",
                    account_id: "111122223333",
                    region: "us-east-1",
                    finding_id: "f-new-2",
                    severity_label: "CRITICAL",
                    cve_id: "CVE-2026-10002",
                    first_seen_at: "2026-12-16T08:00:00Z",
                    last_seen_at: "2026-12-16T09:00:00Z",
                    affected_resources: [{ resource_id: "i-2" }],
                  },
                ],
                next_offset: 352,
                truncated: true,
              },
            });
          }
          if (offset === 352) {
            // Page entirely older than the 24h cutoff -> must stop cleanly with zero truncation warning.
            return jsonResponse({
              data: {
                findings: [
                  {
                    uid: "f-old-1",
                    source_service: "inspector2",
                    account_id: "111122223333",
                    region: "us-east-1",
                    finding_id: "f-old-1",
                    severity_label: "CRITICAL",
                    cve_id: "CVE-2025-99999",
                    first_seen_at: "2026-12-10T00:00:00Z",
                    last_seen_at: "2026-12-14T00:00:00Z",
                    affected_resources: [{ resource_id: "i-old" }],
                  },
                ],
                next_offset: 528,
                truncated: true,
              },
            });
          }
          return jsonResponse({ data: { findings: [], truncated: false } });
        }
        if (url.pathname === "/api/v0/supply-chain/impact/findings") {
          return jsonResponse({ data: { findings: [], truncated: false } });
        }
        if (url.pathname.startsWith("/api/v0/security/cve/")) {
          return jsonResponse({ data: { cve_id: "CVE-2026-10001", summary: {} } });
        }
        if (url.pathname === "/api/v0/ownership/resolve") {
          return jsonResponse({ data: { results: [] } });
        }
        return jsonResponse({}, 404);
      },
    });

    const runResult = await watchNewExposures(client, { now, windowHours: 24 });
    assert.deepEqual(requestedOffsets, [0, 176, 352]);
    assert.deepEqual(requestedSorts, ["last_seen_desc", "last_seen_desc", "last_seen_desc"]);
    assert.deepEqual(
      runResult.result.new_cloud_cves.map((c) => c.cve_id).sort(),
      ["CVE-2026-10001", "CVE-2026-10002"],
    );
    assert.equal(
      runResult.result.warnings.some((w) => w.includes("truncated")),
      false,
    );
  });

  test("falls back to offset + batch.length without next_offset and paginates over MCP fallback", async () => {
    const now = new Date("2026-12-16T12:00:00Z");
    const mcpCalls: Array<Record<string, unknown>> = [];

    const client = new EshuClient({
      baseUrl: "http://eshu-extracted-api.test",
      mcpUrl: "http://eshu-mcp.test",
      fetchFn: async (input, init) => {
        const url = String(input);
        if (url.startsWith("http://eshu-extracted-api.test/api/v0/security/findings")) {
          // Force MCP fallback for security findings pagination.
          return jsonResponse({ error: "unavailable" }, 503);
        }
        if (url === "http://eshu-mcp.test/mcp/message") {
          const body = JSON.parse(String(init?.body ?? "{}")) as {
            params?: { name?: string; arguments?: Record<string, unknown> };
          };
          if (body.params?.name === "list_security_findings") {
            const args = body.params.arguments ?? {};
            mcpCalls.push(args);
            const offset = Number(args.offset ?? 0);
            if (offset === 0) {
              // Deliberately omit next_offset: next page must request offset = 0 + 2 = 2.
              return jsonResponse({
                jsonrpc: "2.0",
                id: 1,
                result: {
                  data: {
                    findings: [
                      {
                        uid: "mcp-f-1",
                        source_service: "inspector2",
                        account_id: "111122223333",
                        region: "us-east-1",
                        finding_id: "mcp-f-1",
                        severity_label: "CRITICAL",
                        cve_id: "CVE-2026-20001",
                        first_seen_at: "2026-12-16T11:00:00Z",
                        last_seen_at: "2026-12-16T11:30:00Z",
                        affected_resources: [{ resource_id: "i-mcp-1" }],
                      },
                      {
                        uid: "mcp-f-2",
                        source_service: "inspector2",
                        account_id: "111122223333",
                        region: "us-east-1",
                        finding_id: "mcp-f-2",
                        severity_label: "CRITICAL",
                        cve_id: "CVE-2026-20002",
                        first_seen_at: "2026-12-16T10:00:00Z",
                        last_seen_at: "2026-12-16T10:30:00Z",
                        affected_resources: [{ resource_id: "i-mcp-2" }],
                      },
                    ],
                    truncated: true,
                  },
                },
              });
            }
            if (offset === 2) {
              return jsonResponse({
                jsonrpc: "2.0",
                id: 1,
                result: {
                  data: {
                    findings: [
                      {
                        uid: "mcp-f-3",
                        source_service: "inspector2",
                        account_id: "111122223333",
                        region: "us-east-1",
                        finding_id: "mcp-f-3",
                        severity_label: "CRITICAL",
                        cve_id: "CVE-2026-20003",
                        first_seen_at: "2026-12-16T09:00:00Z",
                        last_seen_at: "2026-12-16T09:30:00Z",
                        affected_resources: [{ resource_id: "i-mcp-3" }],
                      },
                    ],
                    truncated: false,
                  },
                },
              });
            }
          }
          return jsonResponse({ jsonrpc: "2.0", id: 1, result: { data: { findings: [], truncated: false } } });
        }
        if (url.includes("/api/v0/supply-chain/impact/findings")) {
          return jsonResponse({ data: { findings: [], truncated: false } });
        }
        if (url.includes("/api/v0/security/cve/")) {
          return jsonResponse({ data: { cve_id: "CVE-2026-20001", summary: {} } });
        }
        if (url.includes("/api/v0/ownership/resolve")) {
          return jsonResponse({ data: { results: [] } });
        }
        return jsonResponse({}, 404);
      },
    });

    const runResult = await watchNewExposures(client, { now, windowHours: 24 });
    assert.equal(mcpCalls.length, 2);
    assert.equal(mcpCalls[0].offset, undefined);
    assert.equal(mcpCalls[0].sort, "last_seen_desc");
    assert.equal(mcpCalls[1].offset, 2);
    assert.equal(mcpCalls[1].sort, "last_seen_desc");
    assert.equal(runResult.result.source, "mixed");
    assert.deepEqual(
      runResult.result.new_cloud_cves.map((c) => c.cve_id).sort(),
      ["CVE-2026-20001", "CVE-2026-20002", "CVE-2026-20003"],
    );
    assert.equal(
      runResult.result.warnings.some((w) => w.includes("truncated")),
      false,
    );
  });
});
