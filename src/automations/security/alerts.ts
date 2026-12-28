// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import fs from "node:fs";
import { resolveAccountId, type AutomationConfig } from "../../config.js";
import { parseBulletinFeed } from "../../core/rss.js";
import { loadAlertState, saveAlertState } from "../../core/state.js";
import {
  EshuClient,
  type EshuCloudSecurityFinding,
  type EshuCveCorrelation,
  type EshuFileContentSearchHit,
  type EshuResolvedResourceOwner,
} from "../../eshu-client.js";
import type {
  CodeLocationRef,
  DailyVulnerabilityDigest,
  EnrichedSupplyChainFinding,
  FilterFeedResult,
  HydratedCloudResourceRef,
  MatchedBulletin,
  NewCloudCveGroup,
  SecurityWatchResult,
} from "./types.js";

export function hasObservedImpact(corr: EshuCveCorrelation): boolean {
  const s = corr.summary;
  return (
    s.code_repos_count +
      s.alerts_count +
      s.container_images_count +
      s.cloud_findings_count +
      s.toxic_hosts_count >
    0
  );
}

function normalizeRepoShortName(raw?: string): string {
  const trimmed = (raw ?? "").trim().toLowerCase();
  const slashIdx = trimmed.indexOf("/");
  return slashIdx >= 0 ? trimmed.slice(slashIdx + 1) : trimmed;
}

export function isRepoExcluded(
  repoName: string | undefined,
  excludeRepos?: ReadonlySet<string>,
  excludePrefixes?: readonly string[],
): boolean {
  const full = (repoName ?? "").trim().toLowerCase();
  const short = normalizeRepoShortName(repoName);
  if (!short) return false;
  if (excludeRepos && (excludeRepos.has(short) || excludeRepos.has(full))) return true;
  if (excludePrefixes) {
    for (const p of excludePrefixes) {
      if (p && (short.startsWith(p) || full.startsWith(p))) return true;
    }
  }
  return false;
}

export interface BuildDigestOptions {
  config?: AutomationConfig;
  windowHours?: number;
  accountId?: string;
  accounts?: string[];
  environment?: string;
  excludeRepos?: string[];
  excludeRepoPrefixes?: string[];
  topActionsLimit?: number;
  enrichTopCves?: number;
  hydrateResourceNames?: boolean;
  onlyNew?: boolean;
  stateFile?: string;
  updateState?: boolean;
  now?: Date;
}

function groupRecentCloudCves(
  findings: EshuCloudSecurityFinding[],
  cutoffMs: number,
): NewCloudCveGroup[] {
  const groups = new Map<
    string,
    {
      cve_id: string;
      title: string;
      severity: string;
      exploit_available: boolean;
      fix_available: boolean;
      first_seen_at: string;
      accounts: Set<string>;
      resources: Map<string, HydratedCloudResourceRef>;
      finding_count: number;
      console_url?: string;
    }
  >();

  for (const f of findings) {
    if (!f.cve_id) continue;
    const seenIso = f.first_seen_at ?? f.last_seen_at;
    if (!seenIso) continue;
    const seenMs = Date.parse(seenIso);
    if (!Number.isFinite(seenMs) || seenMs < cutoffMs) continue;

    const cve = f.cve_id.toUpperCase();
    let g = groups.get(cve);
    if (!g) {
      g = {
        cve_id: cve,
        title: f.title ?? cve,
        severity: f.severity_label,
        exploit_available: Boolean(f.exploit_available),
        fix_available: Boolean(f.fix_available),
        first_seen_at: seenIso,
        accounts: new Set<string>(),
        resources: new Map<string, HydratedCloudResourceRef>(),
        finding_count: 0,
        console_url: f.console_url,
      };
      groups.set(cve, g);
    }
    g.finding_count += 1;
    if (f.exploit_available) g.exploit_available = true;
    if (f.fix_available) g.fix_available = true;
    if (f.account_id) g.accounts.add(f.account_id);
    if (f.affected_resources) {
      for (const r of f.affected_resources) {
        const resId = r.resource_id ?? r.resource_arn ?? r.resource_uid;
        if (!resId) continue;
        if (!g.resources.has(resId)) {
          g.resources.set(resId, {
            resource_id: resId,
            resource_arn: r.resource_arn,
          });
        }
      }
    }
    if (seenIso < g.first_seen_at) {
      g.first_seen_at = seenIso;
    }
  }

  return Array.from(groups.values())
    .map((g) => {
      const resources = Array.from(g.resources.values()).sort((a, b) =>
        a.resource_id.localeCompare(b.resource_id),
      );
      return {
        cve_id: g.cve_id,
        title: g.title,
        severity: g.severity,
        exploit_available: g.exploit_available,
        fix_available: g.fix_available,
        first_seen_at: g.first_seen_at,
        accounts: Array.from(g.accounts).sort(),
        resource_ids: resources.map((r) => r.resource_id),
        resources,
        finding_count: g.finding_count,
        console_url: g.console_url,
        toxic_hosts_count: 0,
        code_repos: [],
        known_exploited: false,
      };
    })
    .sort((a, b) => {
      if (a.exploit_available !== b.exploit_available) return a.exploit_available ? -1 : 1;
      if (a.finding_count !== b.finding_count) return b.finding_count - a.finding_count;
      return b.first_seen_at.localeCompare(a.first_seen_at);
    });
}

function extractCodeowners(item: EshuResolvedResourceOwner): string[] {
  const owners = new Set<string>();
  for (const o of item.default_codeowners ?? []) {
    const trimmed = o.trim();
    if (trimmed) owners.add(trimmed);
  }
  const eff = item.effective_owner?.owner_ref?.trim();
  if (eff && owners.size === 0) owners.add(eff);
  return Array.from(owners);
}

function extractOwningRepo(item: EshuResolvedResourceOwner): string | undefined {
  const candidates = [
    item.repo_slug,
    item.repository?.repo_slug,
    item.repository_name,
    item.repository?.name,
  ];
  for (const c of candidates) {
    const trimmed = c?.trim();
    if (trimmed) return trimmed;
  }
  return undefined;
}

const MANIFEST_BASENAME_RE =
  /^(package\.json|composer\.json|go\.mod|pom\.xml|build\.gradle(\.kts)?|pyproject\.toml|requirements.*\.txt|pipfile|gemfile|cargo\.toml|dockerfile(\..+)?)$/i;
const LOCKFILE_BASENAME_RE =
  /^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|go\.sum|cargo\.lock|poetry\.lock|gemfile\.lock|pipfile\.lock)$/i;

function scoreCodeSearchHit(hit: EshuFileContentSearchHit): number {
  const rel = (hit.relative_path ?? "").trim();
  if (!rel) return -1;
  const base = rel.slice(rel.lastIndexOf("/") + 1);
  let score = 10;
  if (MANIFEST_BASENAME_RE.test(base) || base.toLowerCase().endsWith(".csproj")) {
    score = 30;
  } else if (LOCKFILE_BASENAME_RE.test(base)) {
    score = 20;
  }
  if (typeof hit.match_line === "number" && hit.match_line > 0) {
    score += 5;
  }
  return score;
}

function pickBestCodeHit(hits: EshuFileContentSearchHit[]): EshuFileContentSearchHit | undefined {
  let best: EshuFileContentSearchHit | undefined;
  let bestScore = -1;
  for (const hit of hits) {
    const score = scoreCodeSearchHit(hit);
    if (score > bestScore) {
      bestScore = score;
      best = hit;
    }
  }
  return best;
}

function extractCorrelatedRepos(
  corr: EshuCveCorrelation,
  excludeRepoSet: ReadonlySet<string>,
  excludePrefixes: readonly string[],
): string[] {
  const repos = new Set<string>();
  for (const f of corr.code_impact ?? []) {
    const name = f.repository_name?.trim();
    if (name && !isRepoExcluded(name, excludeRepoSet, excludePrefixes)) {
      repos.add(name);
    }
  }
  for (const alert of corr.security_alerts ?? []) {
    const rec = alert as Record<string, unknown>;
    const raw =
      (typeof rec.repository_name === "string" && rec.repository_name) ||
      (typeof rec.repo_slug === "string" && rec.repo_slug) ||
      (typeof rec.repository === "string" && rec.repository) ||
      "";
    const name = raw.trim();
    if (name && !isRepoExcluded(name, excludeRepoSet, excludePrefixes)) {
      repos.add(name);
    }
  }
  return Array.from(repos).sort();
}

export function buildGitHubFileUrl(
  repoName: string | undefined,
  relativePath: string,
  githubOrg?: string,
  commitSha?: string,
  line?: number,
): string | undefined {
  const rawRepo = (repoName ?? "").trim();
  const rel = relativePath.trim().replace(/^\/+/, "");
  if (!rawRepo || !rel) return undefined;
  const fullSlug = rawRepo.includes("/")
    ? rawRepo
    : githubOrg?.trim()
      ? `${githubOrg.trim()}/${rawRepo}`
      : "";
  if (!fullSlug) return undefined;
  const slugParts = fullSlug.split("/").map((p) => encodeURIComponent(p));
  const ref = commitSha && /^[0-9a-f]{7,40}$/i.test(commitSha.trim()) ? commitSha.trim() : "HEAD";
  const encodedPath = rel
    .split("/")
    .filter(Boolean)
    .map((seg) => encodeURIComponent(seg))
    .join("/");
  if (!encodedPath) return undefined;
  const lineAnchor = typeof line === "number" && Number.isInteger(line) && line > 0 ? `#L${line}` : "";
  return `https://github.com/${slugParts.join("/")}/blob/${ref}/${encodedPath}${lineAnchor}`;
}

async function hydrateCloudResourceMetadata(
  client: EshuClient,
  groups: NewCloudCveGroup[],
  warnings: string[],
): Promise<void> {
  const selectors: string[] = [];
  const seen = new Set<string>();
  const addSelector = (sel?: string) => {
    const trimmed = sel?.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      selectors.push(trimmed);
    }
  };
  for (const g of groups.slice(0, 10)) {
    for (const r of g.resources.slice(0, 5)) {
      addSelector(r.resource_arn ?? r.resource_id);
    }
    for (const repo of g.code_repos.slice(0, 5)) {
      addSelector(repo);
    }
  }
  if (selectors.length === 0) return;

  try {
    const res = await client.resolveResourceOwners(selectors.slice(0, 100));
    const bySelector = new Map<
      string,
      { displayName?: string; owningRepo?: string; codeowners: string[] }
    >();
    for (const item of res.data.results ?? []) {
      const rawName = item.resource?.name?.trim();
      const rawId = item.resource?.resource_id?.trim();
      const displayName = rawName && rawName !== rawId ? rawName : undefined;
      const owningRepo = extractOwningRepo(item);
      const codeowners = extractCodeowners(item);
      if (displayName || owningRepo || codeowners.length > 0) {
        const entry = { displayName, owningRepo, codeowners };
        if (item.selector) bySelector.set(item.selector, entry);
        if (item.resource?.arn) bySelector.set(item.resource.arn, entry);
        if (rawId) bySelector.set(rawId, entry);
      }
    }

    for (const g of groups) {
      for (const r of g.resources) {
        const hit =
          (r.resource_arn ? bySelector.get(r.resource_arn) : undefined) ??
          bySelector.get(r.resource_id);
        if (hit?.displayName) r.display_name = hit.displayName;
        if (hit?.owningRepo) r.owning_repo = hit.owningRepo;
        if (hit && hit.codeowners.length > 0) r.codeowners = hit.codeowners;
      }
      if (g.code_repos.length > 0) {
        const repoOwners: Record<string, string[]> = {};
        for (const repo of g.code_repos) {
          const hit = bySelector.get(repo);
          if (hit && hit.codeowners.length > 0) {
            repoOwners[repo] = hit.codeowners;
          }
        }
        if (Object.keys(repoOwners).length > 0) {
          g.repo_codeowners = repoOwners;
        }
      }
    }
  } catch (err) {
    warnings.push(
      `resource name hydration unavailable: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

async function enrichCodeFindingsWithOwnershipAndLocations(
  client: EshuClient,
  findings: EnrichedSupplyChainFinding[],
  githubOrg: string | undefined,
  warnings: string[],
  maxLocationLookups = 12,
): Promise<void> {
  if (findings.length === 0) return;

  // 1. Batch-resolve CODEOWNERS for all unique affected repositories in one call.
  const repoSelectors: string[] = [];
  const seenRepos = new Set<string>();
  for (const f of findings) {
    const sel = (f.repository_name ?? f.repository_id ?? "").trim();
    if (sel && !seenRepos.has(sel)) {
      seenRepos.add(sel);
      repoSelectors.push(sel);
    }
  }

  if (repoSelectors.length > 0) {
    try {
      const res = await client.resolveResourceOwners(repoSelectors.slice(0, 100));
      const ownersByKey = new Map<string, string[]>();
      for (const item of res.data.results ?? []) {
        const owners = extractCodeowners(item);
        if (owners.length === 0) continue;
        for (const key of [
          item.selector,
          item.repo_slug,
          item.repository_id,
          item.repository_name,
          item.repository?.repo_slug,
          item.repository?.id,
          item.repository?.name,
        ]) {
          const trimmed = key?.trim();
          if (trimmed) ownersByKey.set(trimmed, owners);
        }
      }
      for (const f of findings) {
        const owners =
          (f.repository_name ? ownersByKey.get(f.repository_name.trim()) : undefined) ??
          (f.repository_id ? ownersByKey.get(f.repository_id.trim()) : undefined);
        if (owners && owners.length > 0) {
          f.codeowners = owners;
        }
      }
    } catch (err) {
      warnings.push(
        `CODEOWNERS lookup unavailable: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  // 2. Pinpoint exact file + line + commit SHA for top displayed findings.
  const lookupPairs: Array<{ key: string; repoSelector: string; repoName?: string; pattern: string }> =
    [];
  const seenPairs = new Set<string>();
  for (const f of findings) {
    if (lookupPairs.length >= maxLocationLookups) break;
    const repoSelector = (f.repository_id ?? f.repository_name ?? "").trim();
    const pkg = (f.package_name ?? "").trim();
    if (!repoSelector || !pkg) continue;
    const key = `${repoSelector}\0${pkg}`;
    if (seenPairs.has(key)) continue;
    seenPairs.add(key);
    lookupPairs.push({ key, repoSelector, repoName: f.repository_name, pattern: pkg });
  }

  if (lookupPairs.length === 0) return;

  const searchResults = await Promise.allSettled(
    lookupPairs.map((p) =>
      client.searchFileContent({ repoId: p.repoSelector, pattern: p.pattern, limit: 5 }),
    ),
  );
  const locationByKey = new Map<string, CodeLocationRef>();
  for (let i = 0; i < lookupPairs.length; i++) {
    const r = searchResults[i];
    if (r.status !== "fulfilled") continue;
    const best = pickBestCodeHit(r.value.data.results ?? []);
    if (!best?.relative_path) continue;
    const line =
      typeof best.match_line === "number" && best.match_line > 0 ? best.match_line : undefined;
    const commitSha = best.commit_sha?.trim() || undefined;
    const url = buildGitHubFileUrl(
      lookupPairs[i].repoName,
      best.relative_path,
      githubOrg,
      commitSha,
      line,
    );
    locationByKey.set(lookupPairs[i].key, {
      relative_path: best.relative_path,
      line,
      commit_sha: commitSha,
      url,
    });
  }

  for (const f of findings) {
    const repoSelector = (f.repository_id ?? f.repository_name ?? "").trim();
    const pkg = (f.package_name ?? "").trim();
    if (!repoSelector || !pkg) continue;
    const loc = locationByKey.get(`${repoSelector}\0${pkg}`);
    if (loc) {
      f.code_location = loc;
    }
  }
}

export async function buildDailyVulnerabilityDigest(
  client: EshuClient,
  opts: BuildDigestOptions = {},
): Promise<DailyVulnerabilityDigest> {
  const now = opts.now ?? new Date();
  const windowHours = Math.max(1, Math.min(720, opts.windowHours ?? 24));
  const cutoffMs = now.getTime() - windowHours * 3_600_000;
  const topActionsLimit = Math.max(1, Math.min(20, opts.topActionsLimit ?? 5));
  const enrichTopCves = Math.max(0, Math.min(10, opts.enrichTopCves ?? 5));
  const accountNames = opts.config?.accountNames ?? {};

  const state = loadAlertState(opts.stateFile);
  const seenIds = new Set(state.seen_finding_ids);
  const warnings: string[] = [];
  const sources = new Set<"eshu-http" | "eshu-mcp">();

  const resolvedAccounts = Array.from(
    new Set(
      [...(opts.accounts ?? []), ...(opts.accountId ? [opts.accountId] : [])]
        .map((a) => resolveAccountId(a, accountNames))
        .filter(Boolean),
    ),
  );
  const accountSet = resolvedAccounts.length > 0 ? new Set(resolvedAccounts) : null;
  const singleAccountId = resolvedAccounts.length === 1 ? resolvedAccounts[0] : undefined;

  const excludeRepoSet = new Set(
    (opts.excludeRepos ?? []).map((r) => r.trim().toLowerCase()).filter(Boolean),
  );
  const excludePrefixes = (opts.excludeRepoPrefixes ?? [])
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);

  const [postureRes, cloudRes, kevRes, actionsRes, progressRes] = await Promise.allSettled([
    client.getSecurityPosture({ accountId: singleAccountId, environment: opts.environment }),
    client.listSecurityFindings({
      category: "vulnerability",
      severity: "CRITICAL",
      status: "ACTIVE",
      accountId: singleAccountId,
      limit: 100,
    }),
    client.listSupplyChainImpactFindings({
      priorityBucket: "critical",
      kev: true,
      sort: "priority_score_desc",
      detail: "summary",
      environment: opts.environment,
      limit: 50,
    }),
    client.rankRemediationActions({
      limit: topActionsLimit,
      accountId: singleAccountId,
      environment: opts.environment,
    }),
    client.getSecurityRemediationProgress({
      baselineWindowDays: 1,
      maxDeltas: 1,
      maxTickets: 10,
      accountId: singleAccountId,
    }),
  ]);

  let posture: DailyVulnerabilityDigest["posture"] = null;
  if (postureRes.status === "fulfilled") {
    sources.add(postureRes.value.source);
    const p = postureRes.value.data;
    posture = {
      cloud_total: p.cloud_findings?.total_findings ?? 0,
      cloud_critical: p.cloud_findings?.by_severity?.CRITICAL ?? 0,
      cloud_high: p.cloud_findings?.by_severity?.HIGH ?? 0,
      exploit_available: p.cloud_findings?.exploit_available ?? 0,
      fix_available: p.cloud_findings?.fix_available ?? 0,
      toxic_unique_hosts: p.toxic_hosts?.unique_hosts ?? 0,
      toxic_critical: p.toxic_hosts?.by_severity?.critical ?? 0,
      collectors_live: p.collector_readiness?.live ?? 0,
      collectors_total: p.collector_readiness?.total ?? 0,
      collectors_degraded: p.collector_readiness?.degraded ?? 0,
    };
    if ((p.collector_readiness?.degraded ?? 0) > 0) {
      warnings.push(`${p.collector_readiness?.degraded} collector(s) degraded`);
    }
  } else {
    warnings.push(
      `posture unavailable: ${postureRes.reason instanceof Error ? postureRes.reason.message : String(postureRes.reason)}`,
    );
  }

  let newCloudCves: NewCloudCveGroup[] = [];
  if (cloudRes.status === "fulfilled") {
    sources.add(cloudRes.value.source);
    const rawCloud = (cloudRes.value.data.findings ?? []).filter(
      (f) => !accountSet || accountSet.has(f.account_id),
    );
    newCloudCves = groupRecentCloudCves(rawCloud, cutoffMs);
    if (opts.onlyNew && seenIds.size > 0) {
      newCloudCves = newCloudCves.filter((g) => !seenIds.has(`cloud-cve:${g.cve_id}`));
    }

    const toEnrich = newCloudCves.slice(0, enrichTopCves);
    const enrichResults = await Promise.allSettled(
      toEnrich.map((g) => client.correlateCveEndToEnd(g.cve_id)),
    );
    for (let i = 0; i < toEnrich.length; i++) {
      const r = enrichResults[i];
      if (r.status === "fulfilled") {
        const corr = r.value.data;
        toEnrich[i].toxic_hosts_count = corr.summary.toxic_hosts_count;
        toEnrich[i].known_exploited = Boolean(corr.vulnerability?.known_exploited);
        toEnrich[i].code_repos = extractCorrelatedRepos(corr, excludeRepoSet, excludePrefixes);
      }
    }

    newCloudCves.sort((a, b) => {
      if (a.known_exploited !== b.known_exploited) return a.known_exploited ? -1 : 1;
      if (a.toxic_hosts_count !== b.toxic_hosts_count)
        return b.toxic_hosts_count - a.toxic_hosts_count;
      if (a.exploit_available !== b.exploit_available) return a.exploit_available ? -1 : 1;
      if (a.finding_count !== b.finding_count) return b.finding_count - a.finding_count;
      return b.first_seen_at.localeCompare(a.first_seen_at);
    });

    if (opts.hydrateResourceNames !== false && newCloudCves.length > 0) {
      await hydrateCloudResourceMetadata(client, newCloudCves, warnings);
    }
  } else {
    warnings.push(
      `cloud findings unavailable: ${cloudRes.reason instanceof Error ? cloudRes.reason.message : String(cloudRes.reason)}`,
    );
  }

  let kevCodeFindings: DailyVulnerabilityDigest["kev_code_findings"] = [];
  let newKevCodeCount = 0;
  let suppressedSeenKevCount = 0;
  let excludedRepoFindingsCount = 0;
  if (kevRes.status === "fulfilled") {
    sources.add(kevRes.value.source);
    const rawFindings = kevRes.value.data.findings ?? [];
    const kept = [];
    for (const f of rawFindings) {
      if (isRepoExcluded(f.repository_name ?? f.repository_id, excludeRepoSet, excludePrefixes)) {
        excludedRepoFindingsCount += 1;
        continue;
      }
      const isNew = !seenIds.has(f.finding_id);
      if (isNew) newKevCodeCount += 1;
      kept.push({ ...f, is_new: isNew });
    }
    if (opts.onlyNew && seenIds.size > 0) {
      kevCodeFindings = kept.filter((f) => f.is_new);
      suppressedSeenKevCount = kept.length - kevCodeFindings.length;
    } else {
      kevCodeFindings = kept;
    }
    if (opts.hydrateResourceNames !== false && kevCodeFindings.length > 0) {
      await enrichCodeFindingsWithOwnershipAndLocations(
        client,
        kevCodeFindings,
        opts.config?.githubOrg,
        warnings,
        8,
      );
    }
  } else {
    warnings.push(
      `KEV code findings unavailable: ${kevRes.reason instanceof Error ? kevRes.reason.message : String(kevRes.reason)}`,
    );
  }

  const topActions =
    actionsRes.status === "fulfilled"
      ? (sources.add(actionsRes.value.source), actionsRes.value.data.actions ?? [])
      : (warnings.push(
          `ranked actions unavailable: ${actionsRes.reason instanceof Error ? actionsRes.reason.message : String(actionsRes.reason)}`,
        ),
        []);

  const unticketedExposures =
    progressRes.status === "fulfilled"
      ? (sources.add(progressRes.value.source),
        (progressRes.value.data.unticketed_exposures ?? []).filter(
          (u) => !accountSet || accountSet.has(u.account_id),
        ))
      : [];

  if (opts.stateFile && opts.updateState) {
    for (const g of newCloudCves) state.seen_finding_ids.push(`cloud-cve:${g.cve_id}`);
    for (const f of kevCodeFindings) state.seen_finding_ids.push(f.finding_id);
    saveAlertState(opts.stateFile, state);
  }

  const source: DailyVulnerabilityDigest["source"] =
    sources.size === 0
      ? "none"
      : sources.size > 1
        ? "mixed"
        : sources.has("eshu-http")
          ? "eshu-http"
          : "eshu-mcp";

  const scopeFilters: DailyVulnerabilityDigest["scope_filters"] =
    resolvedAccounts.length > 0 ||
    opts.environment ||
    excludeRepoSet.size > 0 ||
    excludePrefixes.length > 0
      ? {
          accounts: resolvedAccounts.length > 0 ? resolvedAccounts : undefined,
          environment: opts.environment,
          exclude_repos: excludeRepoSet.size > 0 ? Array.from(excludeRepoSet).sort() : undefined,
          exclude_repo_prefixes: excludePrefixes.length > 0 ? excludePrefixes : undefined,
        }
      : undefined;

  return {
    generated_at: now.toISOString(),
    window_hours: windowHours,
    source,
    posture,
    new_cloud_cves: newCloudCves,
    kev_code_findings: kevCodeFindings,
    new_kev_code_count: newKevCodeCount,
    suppressed_seen_kev_count: suppressedSeenKevCount || undefined,
    excluded_repo_findings_count: excludedRepoFindingsCount || undefined,
    scope_filters: scopeFilters,
    top_actions: topActions,
    unticketed_exposures: unticketedExposures,
    warnings,
  };
}

export interface FilterFeedOptions {
  feedUrl?: string;
  feedFile?: string;
  maxItems?: number;
  timeoutMs?: number;
  maxFeedBytes?: number;
  stateFile?: string;
  updateState?: boolean;
  fetchFn?: typeof fetch;
  now?: Date;
}

const DEFAULT_FEED_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_FEED_BYTES = 5 * 1024 * 1024; // 5 MiB

export async function filterBulletinFeed(
  client: EshuClient,
  opts: FilterFeedOptions = {},
): Promise<FilterFeedResult> {
  const now = opts.now ?? new Date();
  const warnings: string[] = [];
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = Math.max(500, opts.timeoutMs ?? DEFAULT_FEED_TIMEOUT_MS);
  const maxFeedBytes = Math.max(1024, opts.maxFeedBytes ?? DEFAULT_MAX_FEED_BYTES);

  let rawFeed = "";
  let feedSource = "";
  if (opts.feedFile) {
    feedSource = opts.feedFile;
    rawFeed = fs.readFileSync(opts.feedFile, "utf8");
  } else {
    if (!opts.feedUrl?.trim()) {
      throw new Error("filter-feed requires --feed-url <url> or --feed-file <path>");
    }
    feedSource = opts.feedUrl.trim();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchFn(feedSource, {
        method: "GET",
        headers: {
          Accept: "application/rss+xml, application/atom+xml, application/json, text/xml",
        },
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`Failed to fetch feed ${feedSource}: HTTP ${res.status}`);
      }
      const contentLenHeader = res.headers?.get?.("content-length");
      if (contentLenHeader && Number(contentLenHeader) > maxFeedBytes) {
        throw new Error(
          `Feed ${feedSource} exceeds max size (${contentLenHeader} > ${maxFeedBytes} bytes)`,
        );
      }
      rawFeed = await res.text();
      if (Buffer.byteLength(rawFeed, "utf8") > maxFeedBytes) {
        throw new Error(`Feed ${feedSource} body exceeds max size (${maxFeedBytes} bytes)`);
      }
    } finally {
      clearTimeout(timer);
    }
  }

  const allItems = parseBulletinFeed(rawFeed);
  const maxItems = Math.max(1, Math.min(200, opts.maxItems ?? 30));
  const items = allItems.slice(0, maxItems);

  const state = loadAlertState(opts.stateFile);
  const seenBulletins = new Set(state.seen_bulletin_ids);
  const correlationCache = new Map<string, EshuCveCorrelation | null>();

  let skippedSeen = 0;
  let itemsWithoutCves = 0;
  let droppedIrrelevant = 0;
  const matched: MatchedBulletin[] = [];

  for (const item of items) {
    if (seenBulletins.has(item.id)) {
      skippedSeen += 1;
      continue;
    }
    if (item.cves.length === 0) {
      itemsWithoutCves += 1;
      continue;
    }

    const hitCorrelations: EshuCveCorrelation[] = [];
    let hadCorrelationFailure = false;
    for (const cveId of item.cves) {
      if (!correlationCache.has(cveId)) {
        try {
          const env = await client.correlateCveEndToEnd(cveId);
          correlationCache.set(cveId, env.data);
        } catch (err) {
          correlationCache.set(cveId, null);
          warnings.push(
            `CVE ${cveId} correlation failed: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
      const corr = correlationCache.get(cveId);
      if (corr === null || corr === undefined) {
        hadCorrelationFailure = true;
      } else if (hasObservedImpact(corr)) {
        hitCorrelations.push(corr);
      }
    }

    if (hitCorrelations.length > 0) {
      const accounts = new Set<string>();
      const repos = new Set<string>();
      let cloudFindings = 0;
      let toxicHosts = 0;
      for (const c of hitCorrelations) {
        cloudFindings += c.summary.cloud_findings_count;
        toxicHosts += c.summary.toxic_hosts_count;
        for (const a of c.summary.cloud_accounts) accounts.add(a);
        for (const f of c.code_impact) {
          if (f.repository_name) repos.add(f.repository_name);
        }
      }
      matched.push({
        bulletin: item,
        correlations: hitCorrelations,
        total_affected_repos: repos.size,
        total_cloud_findings: cloudFindings,
        total_toxic_hosts: toxicHosts,
        affected_accounts: Array.from(accounts).sort(),
      });
    } else if (!hadCorrelationFailure) {
      droppedIrrelevant += 1;
    }

    // Never mark a bulletin as seen if any CVE correlation failed transiently,
    // so the next run retries it instead of silently suppressing alerts.
    if (opts.stateFile && opts.updateState && !hadCorrelationFailure) {
      state.seen_bulletin_ids.push(item.id);
    }
  }

  if (opts.stateFile && opts.updateState) {
    saveAlertState(opts.stateFile, state);
  }

  return {
    generated_at: now.toISOString(),
    feed_source: feedSource,
    total_items: items.length,
    skipped_seen: skippedSeen,
    items_without_cves: itemsWithoutCves,
    dropped_irrelevant: droppedIrrelevant,
    matched,
    warnings,
  };
}

export interface WatchExposuresOptions {
  config?: AutomationConfig;
  windowHours?: number;
  accountId?: string;
  accounts?: string[];
  environment?: string;
  excludeRepos?: string[];
  excludeRepoPrefixes?: string[];
  includeReachable?: boolean;
  enrichTopCves?: number;
  hydrateResourceNames?: boolean;
  stateFile?: string;
  now?: Date;
}

export interface WatchExposuresRun {
  result: SecurityWatchResult;
  pending_seen_ids: string[];
}

export function cloudExposureKey(
  cveId: string,
  accountId: string,
  resourceOrFindingId: string,
): string {
  return `watch-cloud:${cveId.toUpperCase()}:${accountId}:${resourceOrFindingId}`;
}

export function codeExposureKey(findingId: string): string {
  return `watch-code:${findingId}`;
}

export function commitWatchState(stateFilePath: string, pendingSeenIds: readonly string[]): void {
  if (pendingSeenIds.length === 0) return;
  const state = loadAlertState(stateFilePath);
  for (const id of pendingSeenIds) {
    state.seen_finding_ids.push(id);
  }
  saveAlertState(stateFilePath, state);
}

const WATCH_MAX_CLOUD_PAGES = 25;
const WATCH_CLOUD_PAGE_SIZE = 200;
const WATCH_MAX_CODE_PAGES = 5;
const WATCH_CODE_PAGE_SIZE = 100;

async function fetchPagedCloudFindings(
  client: EshuClient,
  accountId: string | undefined,
  cutoffMs: number,
  warnings: string[],
): Promise<{ findings: EshuCloudSecurityFinding[]; sources: Array<"eshu-http" | "eshu-mcp"> }> {
  const findings: EshuCloudSecurityFinding[] = [];
  const sources: Array<"eshu-http" | "eshu-mcp"> = [];
  let truncated = false;
  let offset = 0;
  for (let page = 0; page < WATCH_MAX_CLOUD_PAGES; page++) {
    const res = await client.listSecurityFindings({
      category: "vulnerability",
      severity: "CRITICAL",
      status: "ACTIVE",
      accountId,
      sort: "last_seen_desc",
      limit: WATCH_CLOUD_PAGE_SIZE,
      offset,
    });
    sources.push(res.source);
    const batch = res.data.findings ?? [];
    findings.push(...batch);
    truncated = Boolean(res.data.truncated);
    if (!truncated || batch.length === 0) break;

    // Because rows are ordered last_seen_desc and first_seen_at <= last_seen_at,
    // once every row on a page has last_seen_at older than cutoffMs, no later
    // page can contain findings inside the watch window.
    const allOlderThanCutoff = batch.every((row) => {
      if (!row.last_seen_at) return false;
      const ms = Date.parse(row.last_seen_at);
      return Number.isFinite(ms) && ms < cutoffMs;
    });
    if (allOlderThanCutoff) {
      truncated = false;
      break;
    }

    const nextOffset =
      typeof res.data.next_offset === "number" && res.data.next_offset > offset
        ? res.data.next_offset
        : offset + batch.length;
    if (nextOffset <= offset) break;
    offset = nextOffset;
  }
  if (truncated) {
    warnings.push(
      `cloud security findings truncated after ${findings.length} row(s); coverage may be partial`,
    );
  }
  return { findings, sources };
}

function extractSupplyChainCursor(nextCursor: unknown): string | undefined {
  if (typeof nextCursor === "string" && nextCursor.trim()) return nextCursor.trim();
  if (nextCursor && typeof nextCursor === "object") {
    const rec = nextCursor as Record<string, unknown>;
    if (typeof rec.after_finding_id === "string" && rec.after_finding_id.trim()) {
      return rec.after_finding_id.trim();
    }
  }
  return undefined;
}

async function fetchPagedSupplyChainFindings(
  client: EshuClient,
  baseOpts: Parameters<EshuClient["listSupplyChainImpactFindings"]>[0],
  label: string,
  warnings: string[],
): Promise<{
  findings: SecurityWatchResult["new_kev_code_findings"];
  sources: Array<"eshu-http" | "eshu-mcp">;
}> {
  const findings: SecurityWatchResult["new_kev_code_findings"] = [];
  const sources: Array<"eshu-http" | "eshu-mcp"> = [];
  let cursor: string | undefined;
  let truncated = false;
  for (let page = 0; page < WATCH_MAX_CODE_PAGES; page++) {
    const res = await client.listSupplyChainImpactFindings({
      ...baseOpts,
      limit: WATCH_CODE_PAGE_SIZE,
      afterFindingId: cursor,
    });
    sources.push(res.source);
    const batch = res.data.findings ?? [];
    findings.push(...batch);
    truncated = Boolean(res.data.truncated);
    cursor = extractSupplyChainCursor(res.data.next_cursor);
    if (!truncated || !cursor || batch.length === 0) break;
  }
  if (truncated) {
    warnings.push(`${label} truncated after ${findings.length} row(s); coverage may be partial`);
  }
  return { findings, sources };
}

/**
 * Eshu-native deduplicated exposure watcher (no external RSS feeds).
 *
 * Queries Eshu directly for newly seen Critical cloud CVEs, active CISA KEV
 * supply-chain findings, and (optionally) active reachable Critical code
 * findings. Filters out every exposure already recorded in `--state-file` so
 * repeat runs never re-send the previous Slack alert.
 *
 * State persistence is intentionally deferred: callers should invoke
 * `commitWatchState(stateFile, run.pending_seen_ids)` only after sink delivery
 * succeeds (or immediately when seeding baseline state).
 */
export async function watchNewExposures(
  client: EshuClient,
  opts: WatchExposuresOptions = {},
): Promise<WatchExposuresRun> {
  const now = opts.now ?? new Date();
  const windowHours = Math.max(1, Math.min(720, opts.windowHours ?? 24));
  const cutoffMs = now.getTime() - windowHours * 3_600_000;
  const enrichTopCves = Math.max(0, Math.min(10, opts.enrichTopCves ?? 5));
  const includeReachable = opts.includeReachable !== false;
  const accountNames = opts.config?.accountNames ?? {};

  const state = loadAlertState(opts.stateFile);
  const seenIds = new Set(state.seen_finding_ids);
  const pendingSeenIds = new Set<string>();
  const warnings: string[] = [];
  const sources = new Set<"eshu-http" | "eshu-mcp">();

  const resolvedAccounts = Array.from(
    new Set(
      [...(opts.accounts ?? []), ...(opts.accountId ? [opts.accountId] : [])]
        .map((a) => resolveAccountId(a, accountNames))
        .filter(Boolean),
    ),
  );
  const accountSet = resolvedAccounts.length > 0 ? new Set(resolvedAccounts) : null;
  const singleAccountId = resolvedAccounts.length === 1 ? resolvedAccounts[0] : undefined;

  const excludeRepoSet = new Set(
    (opts.excludeRepos ?? []).map((r) => r.trim().toLowerCase()).filter(Boolean),
  );
  const excludePrefixes = (opts.excludeRepoPrefixes ?? [])
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);

  const [cloudRes, kevRes, reachableRes] = await Promise.allSettled([
    fetchPagedCloudFindings(client, singleAccountId, cutoffMs, warnings),
    fetchPagedSupplyChainFindings(
      client,
      {
        priorityBucket: "critical",
        kev: true,
        sort: "priority_score_desc",
        detail: "summary",
        environment: opts.environment,
      },
      "KEV code findings",
      warnings,
    ),
    includeReachable
      ? fetchPagedSupplyChainFindings(
          client,
          {
            severity: "critical",
            reachability: "reachable",
            sort: "priority_score_desc",
            detail: "summary",
            environment: opts.environment,
          },
          "reachable critical code findings",
          warnings,
        )
      : Promise.resolve(null),
  ]);

  let suppressedSeenCloud = 0;
  let newCloudCves: NewCloudCveGroup[] = [];
  if (cloudRes.status === "fulfilled") {
    for (const s of cloudRes.value.sources) sources.add(s);
    const filteredFindings: EshuCloudSecurityFinding[] = [];
    for (const f of cloudRes.value.findings) {
      if (!f.cve_id) continue;
      if (accountSet && !accountSet.has(f.account_id)) continue;
      const seenIso = f.first_seen_at ?? f.last_seen_at;
      if (!seenIso) continue;
      const seenMs = Date.parse(seenIso);
      if (!Number.isFinite(seenMs) || seenMs < cutoffMs) continue;

      const cve = f.cve_id.toUpperCase();
      const rawResources = f.affected_resources ?? [];
      if (rawResources.length > 0) {
        const unseenResources = [];
        for (const r of rawResources) {
          const resId = r.resource_id ?? r.resource_arn ?? r.resource_uid;
          if (!resId) continue;
          const key = cloudExposureKey(cve, f.account_id, resId);
          if (seenIds.has(key)) {
            suppressedSeenCloud += 1;
            continue;
          }
          pendingSeenIds.add(key);
          unseenResources.push(r);
        }
        if (unseenResources.length > 0) {
          filteredFindings.push({ ...f, affected_resources: unseenResources });
        }
      } else {
        const key = cloudExposureKey(cve, f.account_id, f.finding_id);
        if (seenIds.has(key)) {
          suppressedSeenCloud += 1;
          continue;
        }
        pendingSeenIds.add(key);
        filteredFindings.push(f);
      }
    }

    newCloudCves = groupRecentCloudCves(filteredFindings, cutoffMs);

    const toEnrich = newCloudCves.slice(0, enrichTopCves);
    const enrichResults = await Promise.allSettled(
      toEnrich.map((g) => client.correlateCveEndToEnd(g.cve_id)),
    );
    for (let i = 0; i < toEnrich.length; i++) {
      const r = enrichResults[i];
      if (r.status === "fulfilled") {
        const corr = r.value.data;
        toEnrich[i].toxic_hosts_count = corr.summary.toxic_hosts_count;
        toEnrich[i].known_exploited = Boolean(corr.vulnerability?.known_exploited);
        toEnrich[i].code_repos = extractCorrelatedRepos(corr, excludeRepoSet, excludePrefixes);
      }
    }

    newCloudCves.sort((a, b) => {
      if (a.known_exploited !== b.known_exploited) return a.known_exploited ? -1 : 1;
      if (a.toxic_hosts_count !== b.toxic_hosts_count)
        return b.toxic_hosts_count - a.toxic_hosts_count;
      if (a.exploit_available !== b.exploit_available) return a.exploit_available ? -1 : 1;
      if (a.finding_count !== b.finding_count) return b.finding_count - a.finding_count;
      return b.first_seen_at.localeCompare(a.first_seen_at);
    });

    if (opts.hydrateResourceNames !== false && newCloudCves.length > 0) {
      await hydrateCloudResourceMetadata(client, newCloudCves, warnings);
    }
  } else {
    warnings.push(
      `cloud findings unavailable: ${cloudRes.reason instanceof Error ? cloudRes.reason.message : String(cloudRes.reason)}`,
    );
  }

  let suppressedSeenCode = 0;
  let excludedRepoCount = 0;
  const newKevCodeFindings: SecurityWatchResult["new_kev_code_findings"] = [];
  const emittedCodeIds = new Set<string>();

  if (kevRes.status === "fulfilled") {
    for (const s of kevRes.value.sources) sources.add(s);
    for (const f of kevRes.value.findings) {
      if (isRepoExcluded(f.repository_name ?? f.repository_id, excludeRepoSet, excludePrefixes)) {
        excludedRepoCount += 1;
        continue;
      }
      const key = codeExposureKey(f.finding_id);
      if (seenIds.has(key) || seenIds.has(f.finding_id)) {
        suppressedSeenCode += 1;
        emittedCodeIds.add(f.finding_id);
        continue;
      }
      pendingSeenIds.add(key);
      emittedCodeIds.add(f.finding_id);
      newKevCodeFindings.push(f);
    }
  } else {
    warnings.push(
      `KEV code findings unavailable: ${kevRes.reason instanceof Error ? kevRes.reason.message : String(kevRes.reason)}`,
    );
  }

  const newReachableCriticalFindings: SecurityWatchResult["new_reachable_critical_findings"] = [];
  if (includeReachable) {
    if (reachableRes.status === "fulfilled" && reachableRes.value !== null) {
      for (const s of reachableRes.value.sources) sources.add(s);
      for (const f of reachableRes.value.findings) {
        if (emittedCodeIds.has(f.finding_id)) continue;
        if (isRepoExcluded(f.repository_name ?? f.repository_id, excludeRepoSet, excludePrefixes)) {
          excludedRepoCount += 1;
          continue;
        }
        const key = codeExposureKey(f.finding_id);
        if (seenIds.has(key) || seenIds.has(f.finding_id)) {
          suppressedSeenCode += 1;
          continue;
        }
        pendingSeenIds.add(key);
        emittedCodeIds.add(f.finding_id);
        newReachableCriticalFindings.push(f);
      }
    } else if (reachableRes.status === "rejected") {
      warnings.push(
        `reachable critical code findings unavailable: ${reachableRes.reason instanceof Error ? reachableRes.reason.message : String(reachableRes.reason)}`,
      );
    }
  }

  if (
    opts.hydrateResourceNames !== false &&
    (newKevCodeFindings.length > 0 || newReachableCriticalFindings.length > 0)
  ) {
    await enrichCodeFindingsWithOwnershipAndLocations(
      client,
      [...newKevCodeFindings.slice(0, 8), ...newReachableCriticalFindings.slice(0, 8)],
      opts.config?.githubOrg,
      warnings,
      16,
    );
  }

  const source: SecurityWatchResult["source"] =
    sources.size === 0
      ? "none"
      : sources.size > 1
        ? "mixed"
        : sources.has("eshu-http")
          ? "eshu-http"
          : "eshu-mcp";

  const scopeFilters: SecurityWatchResult["scope_filters"] =
    resolvedAccounts.length > 0 ||
    opts.environment ||
    excludeRepoSet.size > 0 ||
    excludePrefixes.length > 0
      ? {
          accounts: resolvedAccounts.length > 0 ? resolvedAccounts : undefined,
          environment: opts.environment,
          exclude_repos: excludeRepoSet.size > 0 ? Array.from(excludeRepoSet).sort() : undefined,
          exclude_repo_prefixes: excludePrefixes.length > 0 ? excludePrefixes : undefined,
        }
      : undefined;

  const totalNew =
    newCloudCves.length + newKevCodeFindings.length + newReachableCriticalFindings.length;

  return {
    result: {
      generated_at: now.toISOString(),
      window_hours: windowHours,
      source,
      total_new_exposures: totalNew,
      new_cloud_cves: newCloudCves,
      new_kev_code_findings: newKevCodeFindings,
      new_reachable_critical_findings: newReachableCriticalFindings,
      suppressed_seen_cloud_count: suppressedSeenCloud,
      suppressed_seen_code_count: suppressedSeenCode,
      excluded_repo_findings_count: excludedRepoCount,
      scope_filters: scopeFilters,
      warnings,
    },
    pending_seen_ids: Array.from(pendingSeenIds),
  };
}
