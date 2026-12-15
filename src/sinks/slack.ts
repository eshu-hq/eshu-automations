// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import { formatAccount, type AutomationConfig } from "../config";
import type {
  DailyVulnerabilityDigest,
  FilterFeedResult,
  HydratedCloudResourceRef,
  MatchedBulletin,
  SecurityWatchResult,
} from "../automations/security/types";
import type { EshuCveCorrelation } from "../eshu-client";

export interface SlackBlock {
  type: "header" | "section" | "divider" | "context";
  text?: { type: "plain_text" | "mrkdwn"; text: string; emoji?: boolean };
  fields?: Array<{ type: "mrkdwn" | "plain_text"; text: string }>;
  elements?: Array<{ type: "mrkdwn" | "plain_text"; text: string }>;
}

export interface SlackAttachment {
  color: string;
  blocks: SlackBlock[];
}

export interface SlackMessagePayload {
  text: string;
  blocks?: SlackBlock[];
  attachments?: SlackAttachment[];
}

const MAX_SECTION_TEXT = 2900;
const MAX_BLOCKS = 48;

const COLOR_CRITICAL = "#D92D20";
const COLOR_WARNING = "#F79009";
const COLOR_OK = "#12B76A";

function truncate(text: string, maxLen = MAX_SECTION_TEXT): string {
  if (text.length <= maxLen) return text;
  return text.slice(0, maxLen - 3) + "...";
}

function joinBoundedLines(
  header: string,
  lines: string[],
  totalCount: number,
  maxLen = MAX_SECTION_TEXT,
): string {
  const out: string[] = [header];
  let len = header.length;
  let shown = 0;
  const reserve = 60;
  for (const line of lines) {
    const needed = line.length + 1;
    if (len + needed > maxLen - reserve) {
      break;
    }
    out.push(line);
    len += needed;
    shown += 1;
  }
  const omitted = totalCount - shown;
  if (omitted > 0) {
    out.push(`_…and ${omitted} more._`);
  }
  return out.join("\n");
}

function stripDuplicateCvePrefix(title: string, cveId: string): string {
  const re = new RegExp(`^${cveId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*[-:]\\s*`, "i");
  const stripped = title.replace(re, "").trim();
  return stripped || title;
}

function escapeMrkdwn(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function formatPct(epss?: string | null): string {
  if (!epss) return "";
  const num = Number(epss);
  if (!Number.isFinite(num)) return "";
  return ` · EPSS ${(num * 100).toFixed(1)}%`;
}

function formatRepoLink(rawRepo: string | undefined, githubOrg?: string): string {
  if (!rawRepo) return "`unknown-repo`";
  const trimmed = rawRepo.trim();
  if (trimmed.includes("/")) {
    const short = trimmed.slice(trimmed.indexOf("/") + 1);
    return `<https://github.com/${encodeURI(trimmed)}|\`${escapeMrkdwn(short)}\`>`;
  }
  if (githubOrg) {
    return `<https://github.com/${encodeURI(`${githubOrg}/${trimmed}`)}|\`${escapeMrkdwn(trimmed)}\`>`;
  }
  return `\`${escapeMrkdwn(trimmed)}\``;
}

function formatShortResource(resourceId: string): string {
  const ecrMatch = /^arn:aws:ecr:[^:]+:\d+:repository\/(.+)$/.exec(resourceId);
  if (ecrMatch?.[1]) return `ecr/${ecrMatch[1]}`;
  const ec2Match = /^arn:aws:ec2:[^:]+:\d+:instance\/(.+)$/.exec(resourceId);
  if (ec2Match?.[1]) return ec2Match[1];
  return resourceId;
}

function formatHydratedResource(r: HydratedCloudResourceRef): string {
  const shortId = formatShortResource(r.resource_id);
  if (r.display_name) {
    return `*${escapeMrkdwn(r.display_name)}* (\`${escapeMrkdwn(shortId)}\`)`;
  }
  return `\`${escapeMrkdwn(shortId)}\``;
}

function formatAccountList(
  accountIds: string[],
  accountNames: Readonly<Record<string, string>>,
  maxShown = 3,
): string {
  const shown = accountIds.slice(0, maxShown).map((id) => formatAccount(id, accountNames, false));
  const extra = accountIds.length > maxShown ? ` +${accountIds.length - maxShown}` : "";
  return shown.join(", ") + extra;
}

export function formatDailyDigestSlack(
  digest: DailyVulnerabilityDigest,
  config: AutomationConfig = { accountNames: {} },
): SlackMessagePayload {
  const dateLabel = digest.generated_at.slice(0, 10);
  const titleSuffix = config.orgLabel ? ` (${config.orgLabel})` : "";
  const hasKevOrToxic =
    digest.kev_code_findings.length > 0 ||
    digest.new_cloud_cves.some((g) => g.known_exploited || g.toxic_hosts_count > 0);
  const hasAnyCritical = digest.new_cloud_cves.length > 0 || hasKevOrToxic;
  const sidebarColor = hasKevOrToxic ? COLOR_CRITICAL : hasAnyCritical ? COLOR_WARNING : COLOR_OK;

  const blocks: SlackBlock[] = [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: `Daily Vulnerability Digest${titleSuffix} — ${dateLabel}`,
        emoji: true,
      },
    },
  ];

  const kpiFields: Array<{ type: "mrkdwn"; text: string }> = [
    {
      type: "mrkdwn",
      text: `*New Critical Cloud CVEs (${digest.window_hours}h)*\n${digest.new_cloud_cves.length} unique CVE(s)`,
    },
    {
      type: "mrkdwn",
      text: `*Active CISA KEV (Code)*\n${digest.kev_code_findings.length} finding(s)${digest.suppressed_seen_kev_count ? ` (${digest.suppressed_seen_kev_count} previously seen)` : ""}`,
    },
  ];
  if (digest.posture) {
    kpiFields.push(
      {
        type: "mrkdwn",
        text: `*Active Cloud Posture*\n${digest.posture.cloud_critical.toLocaleString()} CRIT · ${digest.posture.cloud_high.toLocaleString()} HIGH (${digest.posture.exploit_available.toLocaleString()} exploit)`,
      },
      {
        type: "mrkdwn",
        text: `*Toxic Exposure Hosts*\n${digest.posture.toxic_unique_hosts} hosts (${digest.posture.toxic_critical} critical)`,
      },
    );
  }
  blocks.push({ type: "section", fields: kpiFields });

  // Section 1: Cloud Runtime — New Critical CVEs
  blocks.push({ type: "divider" });
  if (digest.new_cloud_cves.length === 0) {
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*Cloud Runtime — New Critical CVEs (last ${digest.window_hours}h)*\n_No new Critical cloud CVEs observed in this window._`,
      },
    });
  } else {
    const lines = digest.new_cloud_cves.slice(0, 6).map((g) => {
      const badges: string[] = [];
      if (g.known_exploited) badges.push("KEV");
      if (g.toxic_hosts_count > 0) badges.push(`TOXIC:${g.toxic_hosts_count}`);
      if (g.exploit_available) badges.push("EXPLOIT");
      if (g.fix_available) badges.push("FIX");
      const badgeStr = badges.length > 0 ? ` \`${badges.join(" · ")}\`` : "";
      const cveLink = g.console_url
        ? `<${g.console_url}|*${escapeMrkdwn(g.cve_id)}*>`
        : `*${escapeMrkdwn(g.cve_id)}*`;
      const cleanTitle = stripDuplicateCvePrefix(g.title, g.cve_id);
      const acctStr = formatAccountList(g.accounts, config.accountNames);
      const resList = g.resources.slice(0, 2).map(formatHydratedResource).join(", ");
      const resMore = g.resources.length > 2 ? ` +${g.resources.length - 2}` : "";
      const repoStr =
        g.code_repos.length > 0
          ? `\n    ↳ Code: ${g.code_repos
              .slice(0, 3)
              .map((r) => formatRepoLink(r, config.githubOrg))
              .join(", ")}`
          : "";
      return `• ${cveLink}${badgeStr} — ${escapeMrkdwn(cleanTitle)}\n    _${acctStr} · ${g.finding_count} finding(s) ·_ ${resList}${resMore}${repoStr}`;
    });
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: joinBoundedLines(
          `*Cloud Runtime — New Critical CVEs (last ${digest.window_hours}h)*`,
          lines,
          digest.new_cloud_cves.length,
        ),
      },
    });
  }

  // Section 2: Code & Supply Chain — CISA KEV Findings
  blocks.push({ type: "divider" });
  if (digest.kev_code_findings.length === 0) {
    const collapsedNote = digest.suppressed_seen_kev_count
      ? `_No new KEV code findings (${digest.suppressed_seen_kev_count} previously alerted findings hidden)._`
      : "_No active CISA KEV code findings._";
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*Code & Supply Chain — CISA KEV Findings*\n${collapsedNote}`,
      },
    });
  } else {
    const lines = digest.kev_code_findings.slice(0, 8).map((f) => {
      const cve = escapeMrkdwn(f.cve_id ?? f.advisory_id ?? "UNKNOWN");
      const repoLink = formatRepoLink(f.repository_name ?? f.repository_id, config.githubOrg);
      const pkg = escapeMrkdwn(
        `${f.ecosystem ? `${f.ecosystem}:` : ""}${f.package_name ?? f.package_id ?? "pkg"}@${f.observed_version ?? "?"}`,
      );
      const fix = f.fixed_version ? ` → \`${escapeMrkdwn(f.fixed_version)}\`` : " _(no fix)_";
      const cvss = typeof f.cvss_score === "number" ? `CVSS ${f.cvss_score}` : "";
      const k8s =
        f.kubernetes_runtime_workload_refs && f.kubernetes_runtime_workload_refs.length > 0
          ? ` · *K8s:* \`${f.kubernetes_runtime_workload_refs
              .slice(0, 2)
              .map((w) => `${w.cluster_id ?? "?"}/${w.namespace ?? "?"}/${w.name ?? w.workload_uid}`)
              .join("`, `")}\``
          : "";
      return `• *${cve}* (${cvss}${formatPct(f.epss_probability)}) — ${repoLink} · \`${pkg}\`${fix}${k8s}`;
    });
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: joinBoundedLines(
          `*Code & Supply Chain — CISA KEV Findings*`,
          lines,
          digest.kev_code_findings.length,
        ),
      },
    });
  }

  // Section 3: Top Remediation Actions
  if (digest.top_actions.length > 0) {
    blocks.push({ type: "divider" });
    const lines = digest.top_actions.slice(0, 4).map((a) => {
      const impactParts: string[] = [];
      if (a.affected_code_repos > 0) impactParts.push(`${a.affected_code_repos} repo(s)`);
      if (a.affected_cloud_findings > 0) impactParts.push(`${a.affected_cloud_findings} cloud`);
      if (a.affected_toxic_hosts > 0) impactParts.push(`${a.affected_toxic_hosts} toxic host(s)`);
      const impact = impactParts.length > 0 ? ` — ${impactParts.join(", ")}` : "";
      return `${a.rank}. *${escapeMrkdwn(a.title)}* (\`${a.category}\` · score ${a.score})${impact}`;
    });
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: truncate(`*Top Highest-Leverage Actions Today*\n${lines.join("\n")}`),
      },
    });
  }

  // Section 4: Top Unticketed Cloud Exposures
  if (digest.unticketed_exposures.length > 0) {
    const lines = digest.unticketed_exposures.slice(0, 4).map((u) => {
      const acct = formatAccount(u.account_id, config.accountNames, false);
      const shortRes = formatShortResource(u.resource_id);
      return `• \`${acct}\` \`${escapeMrkdwn(shortRes)}\` — *${u.critical_count ?? 0} CRIT* / ${u.high_count ?? 0} HIGH _(unticketed)_`;
    });
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: truncate(`*Top Unticketed Cloud Exposures*\n${lines.join("\n")}`),
      },
    });
  }

  const footerParts: string[] = [`Source: Eshu (${digest.source})`];
  if (digest.posture) {
    footerParts.push(
      `Collectors: ${digest.posture.collectors_live}/${digest.posture.collectors_total} live (${digest.posture.collectors_degraded} degraded)`,
    );
  }
  if (digest.scope_filters?.accounts) {
    footerParts.push(
      `Accounts: ${formatAccountList(digest.scope_filters.accounts, config.accountNames, 5)}`,
    );
  }
  if (digest.excluded_repo_findings_count) {
    footerParts.push(`Muted ${digest.excluded_repo_findings_count} excluded repo finding(s)`);
  }
  if (digest.warnings.length > 0) {
    footerParts.push(`Warnings: ${digest.warnings.slice(0, 2).join("; ")}`);
  }
  blocks.push({
    type: "context",
    elements: [{ type: "mrkdwn", text: truncate(footerParts.join(" · "), 1500) }],
  });

  return {
    text: `Daily Vulnerability Digest (${dateLabel}): ${digest.new_cloud_cves.length} new Critical cloud CVEs, ${digest.kev_code_findings.length} KEV code findings.`,
    attachments: [{ color: sidebarColor, blocks: blocks.slice(0, MAX_BLOCKS) }],
  };
}

export function formatMatchedBulletinSlack(
  match: MatchedBulletin,
  config: AutomationConfig = { accountNames: {} },
): SlackMessagePayload {
  const b = match.bulletin;
  const isCritical = match.correlations.some(
    (c) =>
      c.vulnerability?.known_exploited ||
      c.vulnerability?.severity_label === "CRITICAL" ||
      c.summary.toxic_hosts_count > 0,
  );
  const titleLink = b.link ? `<${b.link}|*${escapeMrkdwn(b.title)}*>` : `*${escapeMrkdwn(b.title)}*`;
  const scopeLabel = config.orgLabel ? `Affecting ${config.orgLabel}` : "Affecting Our Fleet";
  const blocks: SlackBlock[] = [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: `Verified Security Bulletin ${scopeLabel}`,
        emoji: true,
      },
    },
    {
      type: "section",
      text: { type: "mrkdwn", text: truncate(titleLink) },
      fields: [
        { type: "mrkdwn", text: `*Affected Repos*\n${match.total_affected_repos}` },
        { type: "mrkdwn", text: `*Cloud Findings*\n${match.total_cloud_findings}` },
        { type: "mrkdwn", text: `*Toxic Hosts*\n${match.total_toxic_hosts}` },
        {
          type: "mrkdwn",
          text: `*Accounts*\n${match.affected_accounts.length > 0 ? formatAccountList(match.affected_accounts, config.accountNames, 4) : "none"}`,
        },
      ],
    },
  ];

  const cveLines = match.correlations.map((c) => {
    const sev = c.vulnerability?.severity_label ?? "UNKNOWN";
    const cvss =
      typeof c.vulnerability?.cvss_score === "number"
        ? ` · CVSS ${c.vulnerability.cvss_score}`
        : "";
    const kev = c.vulnerability?.known_exploited ? " · `CISA KEV`" : "";
    const fixes =
      c.vulnerability?.fixed_versions && c.vulnerability.fixed_versions.length > 0
        ? ` · Fix: \`${c.vulnerability.fixed_versions.slice(0, 3).join(", ")}\``
        : "";
    const repos = Array.from(
      new Set(c.code_impact.map((f) => f.repository_name).filter((r): r is string => Boolean(r))),
    );
    const details: string[] = [];
    if (repos.length > 0) {
      details.push(
        `Repos: ${repos
          .slice(0, 4)
          .map((r) => formatRepoLink(r, config.githubOrg))
          .join(", ")}`,
      );
    }
    if (c.summary.cloud_findings_count > 0) {
      details.push(
        `Cloud: ${c.summary.cloud_findings_count} finding(s) in ${formatAccountList(c.summary.cloud_accounts, config.accountNames, 4)}`,
      );
    }
    if (c.summary.toxic_hosts_count > 0) {
      details.push(`*Toxic hosts:* ${c.summary.toxic_hosts_count}`);
    }
    return `• *${c.cve_id}* (${sev}${cvss}${kev}${fixes})\n    ${details.join(" · ")}`;
  });

  blocks.push({ type: "divider" });
  blocks.push({
    type: "section",
    text: { type: "mrkdwn", text: truncate(cveLines.join("\n")) },
  });

  blocks.push({
    type: "context",
    elements: [
      {
        type: "mrkdwn",
        text: `Published: ${escapeMrkdwn(b.published_at ?? "unknown")} · Verified by Eshu CVE correlation`,
      },
    ],
  });

  return {
    text: `Security Bulletin ${scopeLabel}: ${b.title} (${match.correlations.map((c) => c.cve_id).join(", ")})`,
    attachments: [
      { color: isCritical ? COLOR_CRITICAL : COLOR_WARNING, blocks: blocks.slice(0, MAX_BLOCKS) },
    ],
  };
}

export function formatFilterFeedSlackBatch(
  res: FilterFeedResult,
  config: AutomationConfig = { accountNames: {} },
): SlackMessagePayload[] {
  return res.matched.map((m) => formatMatchedBulletinSlack(m, config));
}

export function formatCveCorrelationSlack(
  corr: EshuCveCorrelation,
  config: AutomationConfig = { accountNames: {} },
): SlackMessagePayload {
  const s = corr.summary;
  const hitCount =
    s.code_repos_count +
    s.alerts_count +
    s.container_images_count +
    s.cloud_findings_count +
    s.toxic_hosts_count;
  const sev = corr.vulnerability?.severity_label ?? "UNKNOWN";
  const cvss =
    typeof corr.vulnerability?.cvss_score === "number"
      ? ` · CVSS ${corr.vulnerability.cvss_score}`
      : "";
  const kev = corr.vulnerability?.known_exploited ? " · CISA KEV" : "";
  const color =
    hitCount === 0
      ? COLOR_OK
      : corr.vulnerability?.known_exploited || s.toxic_hosts_count > 0
        ? COLOR_CRITICAL
        : COLOR_WARNING;

  const blocks: SlackBlock[] = [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: `${corr.cve_id} — ${hitCount > 0 ? "AFFECTS OUR FLEET" : "No Observed Impact"}`,
        emoji: true,
      },
    },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*Severity:* ${sev}${cvss}${kev}${formatPct(corr.vulnerability?.epss_probability)}`,
      },
      fields: [
        { type: "mrkdwn", text: `*Code Repos*\n${s.code_repos_count}` },
        { type: "mrkdwn", text: `*Cloud Findings*\n${s.cloud_findings_count}` },
        { type: "mrkdwn", text: `*Toxic Hosts*\n${s.toxic_hosts_count}` },
        {
          type: "mrkdwn",
          text: `*Images / SBOMs*\n${s.container_images_count} / ${s.sbom_attachments_count}`,
        },
      ],
    },
  ];

  if (corr.code_impact.length > 0) {
    const lines = corr.code_impact.slice(0, 8).map((f) => {
      const target = f.repository_name
        ? formatRepoLink(f.repository_name, config.githubOrg)
        : `\`${escapeMrkdwn(f.image_ref ?? f.package_id ?? "unknown")}\``;
      const fix = f.fixed_version ? ` → \`${f.fixed_version}\`` : "";
      return `• ${target} — \`${escapeMrkdwn(f.package_name ?? "")}@${escapeMrkdwn(f.observed_version ?? "?")}\`${fix}`;
    });
    blocks.push({
      type: "section",
      text: { type: "mrkdwn", text: truncate(`*Code & Image Impact*\n${lines.join("\n")}`) },
    });
  }

  if (corr.cloud_runtime.length > 0) {
    const lines = corr.cloud_runtime.slice(0, 8).map((f) => {
      const resId = formatShortResource(f.affected_resources?.[0]?.resource_id ?? f.finding_id);
      const link = f.console_url
        ? `<${f.console_url}|\`${escapeMrkdwn(resId)}\`>`
        : `\`${escapeMrkdwn(resId)}\``;
      const cleanTitle = stripDuplicateCvePrefix(f.title ?? corr.cve_id, corr.cve_id);
      return `• \`${formatAccount(f.account_id, config.accountNames, false)}\` (${f.source_service}) ${link} — ${escapeMrkdwn(cleanTitle)}`;
    });
    blocks.push({
      type: "section",
      text: { type: "mrkdwn", text: truncate(`*Cloud Runtime Findings*\n${lines.join("\n")}`) },
    });
  }

  if (corr.blast_radius.length > 0) {
    const lines = corr.blast_radius.slice(0, 5).map((h) => {
      const acct = h.account_id ? formatAccount(h.account_id, config.accountNames, false) : "?";
      const res = formatShortResource(h.host_arn ?? h.host_uid ?? "");
      return `• *${(h.severity ?? "").toUpperCase()}* (risk ${h.risk_score ?? "?"}) \`${acct}\` \`${escapeMrkdwn(res)}\` — ${escapeMrkdwn(h.title ?? h.rule_id ?? "")}`;
    });
    blocks.push({
      type: "section",
      text: { type: "mrkdwn", text: truncate(`*Overlapping Toxic Hosts*\n${lines.join("\n")}`) },
    });
  }

  if (corr.missing_bridges.length > 0) {
    blocks.push({
      type: "context",
      elements: [
        {
          type: "mrkdwn",
          text: truncate(
            `Coverage notes: ${corr.missing_bridges.map((b) => `${b.stage}:${b.code}`).join(", ")}`,
            1000,
          ),
        },
      ],
    });
  }

  return {
    text: `${corr.cve_id}: ${hitCount > 0 ? `${s.code_repos_count} repos, ${s.cloud_findings_count} cloud findings, ${s.toxic_hosts_count} toxic hosts` : "no observed impact"}`,
    attachments: [{ color, blocks: blocks.slice(0, MAX_BLOCKS) }],
  };
}

export function formatSecurityWatchSlack(
  watch: SecurityWatchResult,
  config: AutomationConfig = { accountNames: {} },
): SlackMessagePayload | null {
  if (watch.total_new_exposures === 0) return null;

  const titleSuffix = config.orgLabel ? ` (${config.orgLabel})` : "";
  const hasHighUrgency =
    watch.new_kev_code_findings.length > 0 ||
    watch.new_reachable_critical_findings.length > 0 ||
    watch.new_cloud_cves.some((g) => g.known_exploited || g.toxic_hosts_count > 0);
  const sidebarColor = hasHighUrgency ? COLOR_CRITICAL : COLOR_WARNING;

  const blocks: SlackBlock[] = [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: `New Security Exposures${titleSuffix}`,
        emoji: true,
      },
    },
    {
      type: "section",
      fields: [
        {
          type: "mrkdwn",
          text: `*New Cloud CVEs (${watch.window_hours}h)*\n${watch.new_cloud_cves.length} unique CVE(s)`,
        },
        {
          type: "mrkdwn",
          text: `*New CISA KEV (Code)*\n${watch.new_kev_code_findings.length} finding(s)`,
        },
        {
          type: "mrkdwn",
          text: `*New Reachable Critical (Code)*\n${watch.new_reachable_critical_findings.length} finding(s)`,
        },
      ],
    },
  ];

  if (watch.new_cloud_cves.length > 0) {
    blocks.push({ type: "divider" });
    const lines = watch.new_cloud_cves.slice(0, 6).map((g) => {
      const badges: string[] = [];
      if (g.known_exploited) badges.push("KEV");
      if (g.toxic_hosts_count > 0) badges.push(`TOXIC:${g.toxic_hosts_count}`);
      if (g.exploit_available) badges.push("EXPLOIT");
      if (g.fix_available) badges.push("FIX");
      const badgeStr = badges.length > 0 ? ` \`${badges.join(" · ")}\`` : "";
      const cveLink = g.console_url
        ? `<${g.console_url}|*${escapeMrkdwn(g.cve_id)}*>`
        : `*${escapeMrkdwn(g.cve_id)}*`;
      const cleanTitle = stripDuplicateCvePrefix(g.title, g.cve_id);
      const acctStr = formatAccountList(g.accounts, config.accountNames);
      const resList = g.resources.slice(0, 2).map(formatHydratedResource).join(", ");
      const resMore = g.resources.length > 2 ? ` +${g.resources.length - 2}` : "";
      const repoStr =
        g.code_repos.length > 0
          ? `\n    ↳ Code: ${g.code_repos
              .slice(0, 3)
              .map((r) => formatRepoLink(r, config.githubOrg))
              .join(", ")}`
          : "";
      return `• ${cveLink}${badgeStr} — ${escapeMrkdwn(cleanTitle)}\n    _${acctStr} · ${g.finding_count} finding(s) ·_ ${resList}${resMore}${repoStr}`;
    });
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: joinBoundedLines(
          `*New Cloud Runtime Exposures (last ${watch.window_hours}h)*`,
          lines,
          watch.new_cloud_cves.length,
        ),
      },
    });
  }

  if (watch.new_kev_code_findings.length > 0) {
    blocks.push({ type: "divider" });
    const lines = watch.new_kev_code_findings.slice(0, 8).map((f) => {
      const cve = escapeMrkdwn(f.cve_id ?? f.advisory_id ?? "UNKNOWN");
      const repoLink = formatRepoLink(f.repository_name ?? f.repository_id, config.githubOrg);
      const pkg = escapeMrkdwn(
        `${f.ecosystem ? `${f.ecosystem}:` : ""}${f.package_name ?? f.package_id ?? "pkg"}@${f.observed_version ?? "?"}`,
      );
      const fix = f.fixed_version ? ` → \`${escapeMrkdwn(f.fixed_version)}\`` : " _(no fix)_";
      const cvss = typeof f.cvss_score === "number" ? `CVSS ${f.cvss_score}` : "";
      const k8s =
        f.kubernetes_runtime_workload_refs && f.kubernetes_runtime_workload_refs.length > 0
          ? ` · *K8s:* \`${f.kubernetes_runtime_workload_refs
              .slice(0, 2)
              .map((w) => `${w.cluster_id ?? "?"}/${w.namespace ?? "?"}/${w.name ?? w.workload_uid}`)
              .join("`, `")}\``
          : "";
      return `• *${cve}* \`KEV\` (${cvss}${formatPct(f.epss_probability)}) — ${repoLink} · \`${pkg}\`${fix}${k8s}`;
    });
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: joinBoundedLines(
          `*New CISA KEV Code Exposures*`,
          lines,
          watch.new_kev_code_findings.length,
        ),
      },
    });
  }

  if (watch.new_reachable_critical_findings.length > 0) {
    blocks.push({ type: "divider" });
    const lines = watch.new_reachable_critical_findings.slice(0, 8).map((f) => {
      const cve = escapeMrkdwn(f.cve_id ?? f.advisory_id ?? "UNKNOWN");
      const repoLink = formatRepoLink(f.repository_name ?? f.repository_id, config.githubOrg);
      const pkg = escapeMrkdwn(
        `${f.ecosystem ? `${f.ecosystem}:` : ""}${f.package_name ?? f.package_id ?? "pkg"}@${f.observed_version ?? "?"}`,
      );
      const fix = f.fixed_version ? ` → \`${escapeMrkdwn(f.fixed_version)}\`` : " _(no fix)_";
      const cvss = typeof f.cvss_score === "number" ? `CVSS ${f.cvss_score}` : "";
      const k8s =
        f.kubernetes_runtime_workload_refs && f.kubernetes_runtime_workload_refs.length > 0
          ? ` · *K8s:* \`${f.kubernetes_runtime_workload_refs
              .slice(0, 2)
              .map((w) => `${w.cluster_id ?? "?"}/${w.namespace ?? "?"}/${w.name ?? w.workload_uid}`)
              .join("`, `")}\``
          : "";
      return `• *${cve}* \`REACHABLE\` (${cvss}${formatPct(f.epss_probability)}) — ${repoLink} · \`${pkg}\`${fix}${k8s}`;
    });
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: joinBoundedLines(
          `*New Reachable Critical Code Exposures*`,
          lines,
          watch.new_reachable_critical_findings.length,
        ),
      },
    });
  }

  const totalSuppressed = watch.suppressed_seen_cloud_count + watch.suppressed_seen_code_count;
  const footerParts = [
    `Eshu-native watch (source: \`${watch.source}\`)`,
    `${watch.generated_at.slice(0, 16).replace("T", " ")} UTC`,
  ];
  if (totalSuppressed > 0) {
    footerParts.push(`${totalSuppressed} previously alerted exposure(s) suppressed`);
  }
  if (watch.warnings.length > 0) {
    footerParts.push(`Warnings: ${watch.warnings.slice(0, 2).join("; ")}`);
  }
  blocks.push({
    type: "context",
    elements: [{ type: "mrkdwn", text: truncate(footerParts.join(" · "), 1000) }],
  });

  const summary = `New Security Exposures${titleSuffix}: ${watch.new_cloud_cves.length} new cloud CVE(s), ${watch.new_kev_code_findings.length} new KEV code finding(s), ${watch.new_reachable_critical_findings.length} new reachable critical code finding(s).`;
  return {
    text: summary,
    attachments: [{ color: sidebarColor, blocks: blocks.slice(0, MAX_BLOCKS) }],
  };
}

export async function postSlackWebhook(
  webhookUrl: string,
  payload: SlackMessagePayload,
  fetchFn: typeof fetch = fetch,
  timeoutMs = 10_000,
): Promise<void> {
  const trimmed = webhookUrl.trim();
  if (!/^https:\/\//i.test(trimmed)) {
    throw new Error("Invalid Slack webhook URL (must use https://)");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(trimmed, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    if (!res.ok) {
      const body = typeof res.text === "function" ? await res.text() : "";
      throw new Error(
        `Slack webhook returned HTTP ${res.status}${body ? `: ${body.slice(0, 200)}` : ""}`,
      );
    }
  } finally {
    clearTimeout(timer);
  }
}

export async function postSlackBotMessage(
  botToken: string,
  channel: string,
  payload: SlackMessagePayload,
  fetchFn: typeof fetch = fetch,
  timeoutMs = 10_000,
): Promise<{ ts?: string; channel?: string }> {
  const token = botToken.trim();
  const ch = channel.trim();
  if (!token) throw new Error("Slack bot token is required");
  if (!ch) throw new Error("Slack channel ID or name is required");

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn("https://slack.com/api/chat.postMessage", {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        channel: ch,
        text: payload.text,
        blocks: payload.blocks,
        attachments: payload.attachments,
        unfurl_links: false,
        unfurl_media: false,
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`Slack chat.postMessage returned HTTP ${res.status}`);
    }
    const body = (await res.json()) as {
      ok?: boolean;
      error?: string;
      ts?: string;
      channel?: string;
    };
    if (!body.ok) {
      throw new Error(`Slack chat.postMessage failed: ${body.error ?? "unknown_error"}`);
    }
    return { ts: body.ts, channel: body.channel };
  } finally {
    clearTimeout(timer);
  }
}
