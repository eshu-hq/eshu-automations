// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import type { BulletinItem } from "../../core/rss.js";
import type {
  EshuCveCorrelation,
  EshuRankedRemediationAction,
  EshuSupplyChainFinding,
  EshuUnticketedExposure,
} from "../../eshu-client.js";

export interface CodeLocationRef {
  relative_path: string;
  line?: number;
  commit_sha?: string;
  url?: string;
}

export type EnrichedSupplyChainFinding = EshuSupplyChainFinding & {
  is_new?: boolean;
  codeowners?: string[];
  code_location?: CodeLocationRef;
};

export interface HydratedCloudResourceRef {
  resource_id: string;
  resource_arn?: string;
  display_name?: string;
  owning_repo?: string;
  codeowners?: string[];
}

export interface NewCloudCveGroup {
  cve_id: string;
  title: string;
  severity: string;
  exploit_available: boolean;
  fix_available: boolean;
  first_seen_at: string;
  accounts: string[];
  resource_ids: string[];
  resources: HydratedCloudResourceRef[];
  finding_count: number;
  console_url?: string;
  toxic_hosts_count: number;
  code_repos: string[];
  repo_codeowners?: Record<string, string[]>;
  known_exploited: boolean;
}

export interface DailyVulnerabilityDigest {
  generated_at: string;
  window_hours: number;
  source: "eshu-http" | "eshu-mcp" | "mixed" | "none";
  posture: {
    cloud_total: number;
    cloud_critical: number;
    cloud_high: number;
    exploit_available: number;
    fix_available: number;
    toxic_unique_hosts: number;
    toxic_critical: number;
    collectors_live: number;
    collectors_total: number;
    collectors_degraded: number;
  } | null;
  new_cloud_cves: NewCloudCveGroup[];
  kev_code_findings: EnrichedSupplyChainFinding[];
  new_kev_code_count: number;
  suppressed_seen_kev_count?: number;
  excluded_repo_findings_count?: number;
  scope_filters?: {
    accounts?: string[];
    environment?: string;
    exclude_repos?: string[];
    exclude_repo_prefixes?: string[];
  };
  top_actions: EshuRankedRemediationAction[];
  unticketed_exposures: EshuUnticketedExposure[];
  warnings: string[];
}

export interface MatchedBulletin {
  bulletin: BulletinItem;
  correlations: EshuCveCorrelation[];
  total_affected_repos: number;
  total_cloud_findings: number;
  total_toxic_hosts: number;
  affected_accounts: string[];
}

export interface FilterFeedResult {
  generated_at: string;
  feed_source: string;
  total_items: number;
  skipped_seen: number;
  items_without_cves: number;
  dropped_irrelevant: number;
  matched: MatchedBulletin[];
  warnings: string[];
}

export interface SecurityWatchResult {
  generated_at: string;
  window_hours: number;
  source: "eshu-http" | "eshu-mcp" | "mixed" | "none";
  total_new_exposures: number;
  new_cloud_cves: NewCloudCveGroup[];
  new_kev_code_findings: EnrichedSupplyChainFinding[];
  new_reachable_critical_findings: EnrichedSupplyChainFinding[];
  suppressed_seen_cloud_count: number;
  suppressed_seen_code_count: number;
  excluded_repo_findings_count: number;
  scope_filters?: {
    accounts?: string[];
    environment?: string;
    exclude_repos?: string[];
    exclude_repo_prefixes?: string[];
  };
  warnings: string[];
}
