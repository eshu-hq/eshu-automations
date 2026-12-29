// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import {
  buildOutboundTraceHeaders,
  classifyError,
  MetricsRegistry,
  startChildSpanContext,
  StructuredLogger,
  type EshuOperationLabel,
  type EshuTransportLabel,
  type TraceContext,
} from "./telemetry/index.js";

/**
 * Standalone, zero-dependency, read-only Eshu HTTP REST & MCP client.
 *
 * Calls Eshu's REST endpoints (`/api/v0/...`) first and automatically falls
 * back to Eshu MCP (`POST /mcp`, Streamable HTTP; direct or router `call_tool` facade)
 * when a REST route is unavailable.
 */

export interface EshuTruthOmission {
  section?: string;
  detail?: string;
  total?: number;
}

export interface EshuTruthMeta {
  level?: string;
  capability?: string;
  basis?: string;
  freshness?: { state?: string; observed_at?: string };
  reason?: string;
  omissions?: EshuTruthOmission[];
}

export interface EshuApiEnvelope<T> {
  source: "eshu-http" | "eshu-mcp";
  data: T;
  truth?: EshuTruthMeta;
}

export interface EshuSecurityPosture {
  code_supply_chain?: {
    available?: boolean;
    total_findings?: number;
    affected_findings?: number;
    affected_repos?: number;
    affected_packages?: number;
    by_severity?: Record<string, number>;
    by_priority_bucket?: Record<string, number>;
  };
  cloud_findings?: {
    available?: boolean;
    total_findings?: number;
    by_source_service?: Record<string, number>;
    by_severity?: Record<string, number>;
    exploit_available?: number;
    fix_available?: number;
    cross_tool_deduped?: number;
  };
  toxic_hosts?: {
    available?: boolean;
    total_findings?: number;
    unique_hosts?: number;
    by_severity?: Record<string, number>;
  };
  collector_readiness?: {
    available?: boolean;
    total?: number;
    live?: number;
    zero_observations?: number;
    degraded?: number;
    disabled?: number;
  };
  correlation_coverage?: Record<string, unknown>;
}

export interface EshuAffectedCloudResource {
  resource_uid?: string;
  resource_type?: string;
  resource_arn?: string;
  resource_id?: string;
}

export interface EshuCloudSecurityFinding {
  uid: string;
  provider?: string;
  source_service: string;
  source_services?: string[];
  account_id: string;
  region: string;
  finding_id: string;
  finding_type?: string;
  category?: string;
  title?: string;
  severity_label: string;
  severity_rank?: number;
  severity_score?: number;
  record_state?: string;
  first_seen_at?: string;
  last_seen_at?: string;
  cve_id?: string;
  exploit_available?: boolean;
  fix_available?: boolean;
  console_url?: string;
  affected_resources?: EshuAffectedCloudResource[];
}

export interface EshuSecurityFindingsPage {
  findings: EshuCloudSecurityFinding[];
  count?: number;
  limit?: number;
  offset?: number;
  next_offset?: number | null;
  truncated?: boolean;
}

export interface EshuK8sRuntimeWorkloadRef {
  workload_uid: string;
  cluster_id?: string;
  namespace?: string;
  name?: string;
}

export interface EshuSupplyChainFinding {
  finding_id: string;
  cve_id?: string;
  advisory_id?: string;
  package_id?: string;
  ecosystem?: string;
  package_name?: string;
  observed_version?: string | null;
  fixed_version?: string | null;
  impact_status?: string;
  cvss_score?: number;
  known_exploited?: boolean;
  epss_probability?: string | null;
  epss_percentile?: string | null;
  priority_score?: number;
  priority_bucket?: string;
  runtime_reachability?: string;
  repository_id?: string;
  repository_name?: string;
  image_ref?: string;
  subject_digest?: string;
  environments?: string[] | null;
  advisory_published_at?: string | null;
  advisory_updated_at?: string | null;
  kubernetes_runtime_workload_refs?: EshuK8sRuntimeWorkloadRef[] | null;
  cloud_runtime_resource_refs?: string[] | null;
  remediation?: {
    first_patched_version?: string;
    manifest_allows_fix?: string;
    reason?: string;
  };
  suppression?: {
    state?: string;
  };
}

export interface EshuSupplyChainFindingsPage {
  findings: EshuSupplyChainFinding[];
  truncated?: boolean;
  next_cursor?: string;
}

export interface EshuToxicHostRef {
  finding_uid?: string;
  host_uid?: string;
  host_arn?: string;
  account_id?: string;
  region?: string;
  rule_id?: string;
  severity?: string;
  risk_score?: number;
  factor_count?: number;
  title?: string;
}

export interface EshuCveCorrelation {
  cve_id: string;
  vulnerability?: {
    cve_id?: string;
    severity_label?: string;
    cvss_score?: number;
    cvss_vector?: string;
    known_exploited?: boolean;
    kev_date_added?: string;
    kev_due_date?: string;
    epss_probability?: string;
    epss_percentile?: string;
    fixed_versions?: string[];
    sources?: string[];
  };
  code_impact: EshuSupplyChainFinding[];
  security_alerts: Array<Record<string, unknown>>;
  containers_and_sboms: {
    container_images: Array<Record<string, unknown>>;
    sbom_attachments: Array<Record<string, unknown>>;
  };
  cloud_runtime: EshuCloudSecurityFinding[];
  blast_radius: EshuToxicHostRef[];
  missing_bridges: Array<{ stage: string; code: string; detail: string }>;
  summary: {
    code_repos_count: number;
    alerts_count: number;
    container_images_count: number;
    sbom_attachments_count: number;
    cloud_findings_count: number;
    cloud_accounts: string[];
    toxic_hosts_count: number;
    correlates_code_and_cloud: boolean;
  };
}

export interface EshuRankedRemediationAction {
  rank: number;
  action_id: string;
  category: string;
  title: string;
  recommended_fix?: string | null;
  score: number;
  affected_code_repos: number;
  affected_cloud_findings: number;
  affected_toxic_hosts: number;
  score_breakdown?: Record<string, number>;
  evidence_handles?: string[];
}

export interface EshuRankedActionsPage {
  actions: EshuRankedRemediationAction[];
  count?: number;
  total_candidates?: number;
  truncated?: boolean;
}

export interface EshuUnticketedExposure {
  account_id: string;
  region?: string;
  resource_id: string;
  resource_type?: string;
  critical_count?: number;
  high_count?: number;
  reason?: string;
  verdict?: string;
}

export interface EshuRemediationProgress {
  baseline_date?: string | null;
  current_date?: string | null;
  delta_buckets?: {
    patched_on_active_resource?: number;
    closed_resource_replaced_or_retired?: number;
    closed_scan_stopped_unverified?: number;
    newly_introduced?: number;
  };
  unticketed_exposures?: EshuUnticketedExposure[];
  scan_lapse_warnings?: Array<Record<string, unknown>>;
  truncated?: boolean;
}

export interface EshuResolvedResourceOwner {
  selector: string;
  status: string;
  reason?: string;
  repo_slug?: string;
  repository_id?: string;
  repository_name?: string;
  has_codeowners?: boolean;
  effective_owner?: {
    owner_ref?: string;
    source?: string;
  };
  resource?: {
    uid?: string;
    arn?: string;
    name?: string;
    resource_id?: string;
    resource_type?: string;
    account_id?: string;
    region?: string;
  };
  repository?: {
    id?: string;
    name?: string;
    repo_slug?: string;
  };
  default_codeowners?: string[];
}

export interface EshuFileContentSearchHit {
  repo_id?: string;
  relative_path?: string;
  match_line?: number;
  match_snippet?: string;
  commit_sha?: string;
  language?: string;
}

export interface EshuFileContentSearchResponse {
  results: EshuFileContentSearchHit[];
  count?: number;
  truncated?: boolean;
}

export interface EshuResolveResourceOwnersResponse {
  results: EshuResolvedResourceOwner[];
  count?: number;
  resolved_count?: number;
  unresolved_count?: number;
}

export interface ListSecurityFindingsOptions {
  accountId?: string;
  region?: string;
  sourceService?: string;
  category?: "threat" | "posture" | "vulnerability" | "health";
  severity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFORMATIONAL";
  status?: "ACTIVE" | "ARCHIVED" | "ALL";
  exploitAvailable?: boolean;
  fixAvailable?: boolean;
  dedupedOnly?: boolean;
  resource?: string;
  sort?: "severity_desc" | "last_seen_desc" | "event_count_desc";
  limit?: number;
  offset?: number;
}

export interface ListSupplyChainImpactOptions {
  cveId?: string;
  advisoryId?: string;
  repositoryId?: string;
  ecosystem?: string;
  environment?: string;
  severity?: "critical" | "high" | "medium" | "low" | "none";
  priorityBucket?: "critical" | "high" | "medium" | "low" | "informational";
  minPriorityScore?: number;
  kev?: boolean;
  reachability?: "reachable" | "unreachable" | "unknown";
  sort?: "finding_id" | "priority" | "priority_score_desc" | "priority_score_asc";
  detail?: "handles" | "summary" | "full";
  includeSuppressed?: boolean;
  limit?: number;
  afterFindingId?: string;
}

export interface EshuClientOptions {
  baseUrl?: string;
  mcpUrl?: string;
  token?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
  logger?: StructuredLogger;
  metrics?: MetricsRegistry;
  traceContext?: TraceContext;
}

export class EshuHttpError extends Error {
  public readonly status: number;
  public readonly transport: EshuTransportLabel;
  public readonly operation: EshuOperationLabel;

  constructor(
    status: number,
    transport: EshuTransportLabel,
    operation: EshuOperationLabel,
    url: string,
  ) {
    super(`HTTP ${status} from ${url}`);
    this.name = "EshuHttpError";
    this.status = status;
    this.transport = transport;
    this.operation = operation;
  }
}

const DEFAULT_TIMEOUT_MS = 15_000;

const MCP_TOOL_TO_OPERATION: Readonly<Record<string, EshuOperationLabel>> = {
  get_devsecops_posture: "get_security_posture",
  list_security_findings: "list_security_findings",
  list_supply_chain_impact_findings: "list_supply_chain_impact_findings",
  correlate_cve_end_to_end: "correlate_cve_end_to_end",
  rank_remediation_actions: "rank_remediation_actions",
  get_security_remediation_progress: "get_security_remediation_progress",
  resolve_resource_owners: "resolve_resource_owners",
  search_file_content: "search_file_content",
};

function toOperationLabel(mcpTool: string): EshuOperationLabel {
  return MCP_TOOL_TO_OPERATION[mcpTool] ?? "other";
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export class EshuClient {
  private readonly baseUrl: string | null;
  private readonly mcpUrl: string | null;
  private readonly token: string | null;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;
  private readonly logger: StructuredLogger;
  private readonly metrics: MetricsRegistry;
  private readonly traceContext?: TraceContext;

  constructor(options: EshuClientOptions = {}) {
    const envUrl = options.baseUrl ?? process.env.ESHU_URL ?? process.env.ESHU_API_URL ?? "";
    const trimmed = envUrl.trim().replace(/\/+$/, "").replace(/\/mcp(?:\/message)?$/, "");
    this.baseUrl = trimmed ? trimmed : null;
    const envMcpUrl = options.mcpUrl ?? process.env.ESHU_MCP_URL ?? "";
    const trimmedMcp = envMcpUrl.trim().replace(/\/+$/, "").replace(/\/mcp(?:\/message)?$/, "");
    this.mcpUrl = trimmedMcp ? trimmedMcp : this.baseUrl;
    const envTok = options.token ?? process.env.ESHU_API_TOKEN ?? process.env.ESHU_TOKEN ?? "";
    this.token = envTok.trim() ? envTok.trim() : null;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchFn = options.fetchFn ?? fetch;
    this.traceContext = options.traceContext;
    this.metrics = options.metrics ?? new MetricsRegistry({ runtimeRole: "automation" });
    const secretList = this.token ? [this.token] : [];
    this.logger = options.logger
      ? options.logger.child({ component: "eshu-client", redactSecrets: secretList })
      : new StructuredLogger({
          component: "eshu-client",
          runtimeRole: "automation",
          redactSecrets: secretList,
        });
  }

  public isConfigured(): boolean {
    return this.baseUrl !== null;
  }

  public getMetricsRegistry(): MetricsRegistry {
    return this.metrics;
  }

  public getRedactSecrets(): readonly string[] {
    return this.token ? [this.token] : [];
  }

  private headers(traceCtx: TraceContext): Record<string, string> {
    const h: Record<string, string> = {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      ...buildOutboundTraceHeaders(traceCtx),
    };
    if (this.token) {
      h["Authorization"] = `Bearer ${this.token}`;
    }
    return h;
  }

  private async fetchJson(
    url: string,
    init: RequestInit,
    transport: EshuTransportLabel,
    operation: EshuOperationLabel,
  ): Promise<unknown> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchFn(url, { ...init, signal: controller.signal });
      if (!res.ok) {
        throw new EshuHttpError(res.status, transport, operation, url);
      }
      const contentType = res.headers?.get?.("content-type") ?? "";
      if (contentType.includes("text/event-stream") && typeof res.text === "function") {
        const text = await res.text();
        const dataLines = text
          .split(/\r?\n/)
          .filter((l) => l.startsWith("data:"))
          .map((l) => l.slice(5).trim())
          .filter((l) => l.length > 0 && l !== "[DONE]");
        if (dataLines.length === 0) {
          throw new Error(`Empty SSE response from ${url}`);
        }
        return JSON.parse(dataLines[dataLines.length - 1]);
      }
      return await res.json();
    } finally {
      clearTimeout(timer);
    }
  }

  private parseMcpEnvelope(raw: unknown): { data: unknown; truth?: EshuTruthMeta } {
    if (!isRecord(raw)) {
      throw new Error("Invalid MCP JSON-RPC response");
    }
    if (raw.error) {
      throw new Error(`MCP error: ${JSON.stringify(raw.error)}`);
    }
    const result = raw.result;
    if (isRecord(result) && Array.isArray(result.content)) {
      const candidates: string[] = [];
      for (const block of result.content) {
        if (!isRecord(block)) continue;
        if (
          block.type === "resource" &&
          isRecord(block.resource) &&
          typeof block.resource.text === "string"
        ) {
          candidates.unshift(block.resource.text);
        } else if (typeof block.text === "string") {
          candidates.push(block.text);
        }
      }
      for (const rawText of candidates) {
        const trimmed = rawText.trim();
        if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) continue;
        try {
          const parsed = JSON.parse(trimmed);
          if (isRecord(parsed) && parsed.error) {
            throw new Error(`Eshu tool error: ${JSON.stringify(parsed.error)}`);
          }
          if (isRecord(parsed) && "data" in parsed) {
            return {
              data: parsed.data,
              truth: isRecord(parsed.truth) ? (parsed.truth as EshuTruthMeta) : undefined,
            };
          }
          return { data: parsed };
        } catch (err) {
          if (err instanceof Error && err.message.startsWith("Eshu tool error:")) {
            throw err;
          }
        }
      }
      if (result.isError === true) {
        const msg = candidates.find(Boolean) ?? "MCP tool returned isError=true";
        throw new Error(`Eshu tool error: ${msg}`);
      }
    }
    if (isRecord(result) && "data" in result) {
      return {
        data: result.data,
        truth: isRecord(result.truth) ? (result.truth as EshuTruthMeta) : undefined,
      };
    }
    return { data: result };
  }

  private async callMcpEnvelope(
    name: string,
    args: Record<string, unknown>,
    operation: EshuOperationLabel,
    spanCtx: TraceContext,
  ): Promise<{ data: unknown; truth?: EshuTruthMeta }> {
    const targetMcpUrl = this.mcpUrl;
    if (!targetMcpUrl) {
      throw new Error("ESHU_URL is not configured");
    }
    const invoke = async (
      toolName: string,
      toolArgs: Record<string, unknown>,
      callSpan: TraceContext,
    ): Promise<{ data: unknown; truth?: EshuTruthMeta }> => {
      const payload = {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: toolName, arguments: toolArgs },
      };
      const raw = await this.fetchJson(
        `${targetMcpUrl}/mcp`,
        {
          method: "POST",
          headers: this.headers(callSpan),
          body: JSON.stringify(payload),
        },
        "mcp",
        operation,
      );
      return this.parseMcpEnvelope(raw);
    };

    try {
      return await invoke(name, args, spanCtx);
    } catch (directErr) {
      if (name !== "call_tool") {
        try {
          return await invoke("call_tool", { name, arguments: args }, startChildSpanContext(spanCtx));
        } catch (routerErr) {
          if (routerErr instanceof Error && routerErr.message.startsWith("Eshu tool error:")) {
            throw routerErr;
          }
        }
      }
      throw directErr;
    }
  }

  private async callRestOrMcp<T>(
    method: "GET" | "POST",
    restPath: string,
    query: URLSearchParams,
    body: unknown,
    mcpTool: string,
    mcpArgs: Record<string, unknown>,
  ): Promise<EshuApiEnvelope<T>> {
    if (!this.baseUrl) {
      throw new Error("ESHU_URL is not configured");
    }
    const operation = toOperationLabel(mcpTool);
    const qs = query.toString() ? `?${query.toString()}` : "";
    const restSpan = startChildSpanContext(this.traceContext);
    const restStart = performance.now();
    let restErr: unknown;
    try {
      const raw = await this.fetchJson(
        `${this.baseUrl}${restPath}${qs}`,
        {
          method,
          headers: this.headers(restSpan),
          body: method === "POST" ? JSON.stringify(body ?? {}) : undefined,
        },
        "rest",
        operation,
      );
      if (isRecord(raw) && raw.error) {
        throw new Error(`Eshu API error: ${JSON.stringify(raw.error)}`);
      }
      const restDurationSec = (performance.now() - restStart) / 1000;
      this.metrics.observeEshuApiRequest("rest", operation, "succeeded", restDurationSec);
      this.logger.debug(
        "Eshu REST request completed",
        {
          event_name: "eshu.api.request.completed",
          transport: "rest",
          operation,
          duration_ms: Math.round(restDurationSec * 1000),
        },
        restSpan,
      );
      if (isRecord(raw) && "data" in raw) {
        return {
          source: "eshu-http",
          data: raw.data as T,
          truth: isRecord(raw.truth) ? (raw.truth as EshuTruthMeta) : undefined,
        };
      }
      return { source: "eshu-http", data: raw as T };
    } catch (err) {
      restErr = err;
      const restDurationSec = (performance.now() - restStart) / 1000;
      this.metrics.observeEshuApiRequest("rest", operation, "failed", restDurationSec);
      const { errorClass, httpStatus } = classifyError(err);
      this.logger.warn(
        "Eshu REST request failed; falling back to MCP",
        {
          event_name: "eshu.api.rest_fallback",
          transport: "rest",
          operation,
          duration_ms: Math.round(restDurationSec * 1000),
          error_class: errorClass,
          ...(httpStatus !== undefined ? { http_status: httpStatus } : {}),
        },
        restSpan,
      );
    }

    const mcpSpan = startChildSpanContext(this.traceContext ?? restSpan);
    const mcpStart = performance.now();
    try {
      const mcp = await this.callMcpEnvelope(mcpTool, mcpArgs, operation, mcpSpan);
      const mcpDurationSec = (performance.now() - mcpStart) / 1000;
      this.metrics.observeEshuApiRequest("mcp", operation, "succeeded", mcpDurationSec);
      this.logger.debug(
        "Eshu MCP request completed",
        {
          event_name: "eshu.api.request.completed",
          transport: "mcp",
          operation,
          duration_ms: Math.round(mcpDurationSec * 1000),
        },
        mcpSpan,
      );
      return {
        source: "eshu-mcp",
        data: mcp.data as T,
        truth: mcp.truth,
      };
    } catch (mcpErr) {
      const mcpDurationSec = (performance.now() - mcpStart) / 1000;
      this.metrics.observeEshuApiRequest("mcp", operation, "failed", mcpDurationSec);
      const { errorClass, httpStatus } = classifyError(mcpErr);
      this.logger.error(
        "Eshu API request failed across REST and MCP",
        {
          event_name: "eshu.api.request.failed",
          transport: "mcp",
          operation,
          duration_ms: Math.round(mcpDurationSec * 1000),
          error_class: errorClass,
          ...(httpStatus !== undefined ? { http_status: httpStatus } : {}),
        },
        mcpSpan,
      );
      const rMsg = restErr instanceof Error ? restErr.message : String(restErr);
      const mMsg = mcpErr instanceof Error ? mcpErr.message : String(mcpErr);
      throw new Error(
        `Eshu REST (${method} ${restPath}) failed: ${rMsg}; MCP (${mcpTool}) failed: ${mMsg}`,
      );
    }
  }

  public async getSecurityPosture(opts?: {
    accountId?: string;
    environment?: string;
  }): Promise<EshuApiEnvelope<EshuSecurityPosture>> {
    const query = new URLSearchParams();
    const mcpArgs: Record<string, unknown> = {};
    if (opts?.accountId) {
      query.set("account_id", opts.accountId);
      mcpArgs.account_id = opts.accountId;
    }
    if (opts?.environment) {
      query.set("environment", opts.environment);
      mcpArgs.environment = opts.environment;
    }
    return this.callRestOrMcp<EshuSecurityPosture>(
      "GET",
      "/api/v0/security/posture",
      query,
      undefined,
      "get_devsecops_posture",
      mcpArgs,
    );
  }

  public async listSecurityFindings(
    opts: ListSecurityFindingsOptions = {},
  ): Promise<EshuApiEnvelope<EshuSecurityFindingsPage>> {
    const query = new URLSearchParams();
    const mcpArgs: Record<string, unknown> = {};
    const limit = Math.max(1, Math.min(200, opts.limit ?? 50));
    query.set("limit", String(limit));
    mcpArgs.limit = limit;
    if (opts.offset !== undefined && opts.offset > 0) {
      query.set("offset", String(opts.offset));
      mcpArgs.offset = opts.offset;
    }
    if (opts.accountId) {
      query.set("account_id", opts.accountId);
      mcpArgs.account_id = opts.accountId;
    }
    if (opts.region) {
      query.set("region", opts.region);
      mcpArgs.region = opts.region;
    }
    if (opts.sourceService) {
      query.set("source_service", opts.sourceService);
      mcpArgs.source_service = opts.sourceService;
    }
    if (opts.category) {
      query.set("category", opts.category);
      mcpArgs.category = opts.category;
    }
    if (opts.severity) {
      query.set("severity", opts.severity);
      mcpArgs.severity = opts.severity;
    }
    if (opts.status) {
      query.set("status", opts.status);
      mcpArgs.status = opts.status;
    }
    if (opts.exploitAvailable !== undefined) {
      query.set("exploit_available", String(opts.exploitAvailable));
      mcpArgs.exploit_available = opts.exploitAvailable;
    }
    if (opts.fixAvailable !== undefined) {
      query.set("fix_available", String(opts.fixAvailable));
      mcpArgs.fix_available = opts.fixAvailable;
    }
    if (opts.dedupedOnly !== undefined) {
      query.set("deduped_only", String(opts.dedupedOnly));
      mcpArgs.deduped_only = opts.dedupedOnly;
    }
    if (opts.resource) {
      query.set("resource", opts.resource);
      mcpArgs.resource = opts.resource;
    }
    if (opts.sort) {
      query.set("sort", opts.sort);
      mcpArgs.sort = opts.sort;
    }
    return this.callRestOrMcp<EshuSecurityFindingsPage>(
      "GET",
      "/api/v0/security/findings",
      query,
      undefined,
      "list_security_findings",
      mcpArgs,
    );
  }

  public async listSupplyChainImpactFindings(
    opts: ListSupplyChainImpactOptions,
  ): Promise<EshuApiEnvelope<EshuSupplyChainFindingsPage>> {
    const query = new URLSearchParams();
    const mcpArgs: Record<string, unknown> = {};
    const limit = Math.max(1, Math.min(200, opts.limit ?? 50));
    query.set("limit", String(limit));
    mcpArgs.limit = limit;
    if (opts.cveId) {
      query.set("cve_id", opts.cveId);
      mcpArgs.cve_id = opts.cveId;
    }
    if (opts.advisoryId) {
      query.set("advisory_id", opts.advisoryId);
      mcpArgs.advisory_id = opts.advisoryId;
    }
    if (opts.repositoryId) {
      query.set("repository_id", opts.repositoryId);
      mcpArgs.repository_id = opts.repositoryId;
    }
    if (opts.ecosystem) {
      query.set("ecosystem", opts.ecosystem);
      mcpArgs.ecosystem = opts.ecosystem;
    }
    if (opts.environment) {
      query.set("environment", opts.environment);
      mcpArgs.environment = opts.environment;
    }
    if (opts.severity) {
      query.set("severity", opts.severity);
      mcpArgs.severity = opts.severity;
    }
    if (opts.priorityBucket) {
      query.set("priority_bucket", opts.priorityBucket);
      mcpArgs.priority_bucket = opts.priorityBucket;
    }
    if (opts.minPriorityScore !== undefined && opts.minPriorityScore > 0) {
      query.set("min_priority_score", String(opts.minPriorityScore));
      mcpArgs.min_priority_score = opts.minPriorityScore;
    }
    if (opts.kev !== undefined) {
      query.set("kev", String(opts.kev));
      mcpArgs.kev = opts.kev;
    }
    if (opts.reachability) {
      query.set("reachability", opts.reachability);
      mcpArgs.reachability = opts.reachability;
    }
    if (opts.sort) {
      query.set("sort", opts.sort);
      mcpArgs.sort = opts.sort;
    }
    if (opts.detail) {
      query.set("detail", opts.detail);
      mcpArgs.detail = opts.detail;
    }
    if (opts.includeSuppressed !== undefined) {
      query.set("include_suppressed", String(opts.includeSuppressed));
      mcpArgs.include_suppressed = opts.includeSuppressed;
    }
    if (opts.afterFindingId) {
      query.set("after_finding_id", opts.afterFindingId);
      mcpArgs.after_finding_id = opts.afterFindingId;
    }
    return this.callRestOrMcp<EshuSupplyChainFindingsPage>(
      "GET",
      "/api/v0/supply-chain/impact/findings",
      query,
      undefined,
      "list_supply_chain_impact_findings",
      mcpArgs,
    );
  }

  public async correlateCveEndToEnd(
    cveId: string,
  ): Promise<EshuApiEnvelope<EshuCveCorrelation>> {
    const normalized = cveId.trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,}$/.test(normalized)) {
      throw new Error(`Invalid CVE identifier "${cveId}" (expected CVE-YYYY-NNNN+)`);
    }
    return this.callRestOrMcp<EshuCveCorrelation>(
      "GET",
      `/api/v0/security/cve/${encodeURIComponent(normalized)}/correlation`,
      new URLSearchParams(),
      undefined,
      "correlate_cve_end_to_end",
      { cve_id: normalized },
    );
  }

  public async rankRemediationActions(opts?: {
    limit?: number;
    accountId?: string;
    environment?: string;
  }): Promise<EshuApiEnvelope<EshuRankedActionsPage>> {
    const query = new URLSearchParams();
    const mcpArgs: Record<string, unknown> = {};
    const limit = Math.max(1, Math.min(50, opts?.limit ?? 10));
    query.set("limit", String(limit));
    mcpArgs.limit = limit;
    if (opts?.accountId) {
      query.set("account_id", opts.accountId);
      mcpArgs.account_id = opts.accountId;
    }
    if (opts?.environment) {
      query.set("environment", opts.environment);
      mcpArgs.environment = opts.environment;
    }
    return this.callRestOrMcp<EshuRankedActionsPage>(
      "GET",
      "/api/v0/security/remediation/top-actions",
      query,
      undefined,
      "rank_remediation_actions",
      mcpArgs,
    );
  }

  public async getSecurityRemediationProgress(opts?: {
    baselineWindowDays?: number;
    maxDeltas?: number;
    maxTickets?: number;
    accountId?: string;
  }): Promise<EshuApiEnvelope<EshuRemediationProgress>> {
    const query = new URLSearchParams();
    const mcpArgs: Record<string, unknown> = {};
    if (opts?.baselineWindowDays !== undefined) {
      query.set("baseline_window_days", String(opts.baselineWindowDays));
      mcpArgs.baseline_window_days = opts.baselineWindowDays;
    }
    if (opts?.maxDeltas !== undefined) {
      query.set("max_deltas", String(opts.maxDeltas));
      mcpArgs.max_deltas = opts.maxDeltas;
    }
    if (opts?.maxTickets !== undefined) {
      query.set("max_tickets", String(opts.maxTickets));
      mcpArgs.max_tickets = opts.maxTickets;
    }
    if (opts?.accountId) {
      query.set("account_id", opts.accountId);
      mcpArgs.account_id = opts.accountId;
    }
    return this.callRestOrMcp<EshuRemediationProgress>(
      "GET",
      "/api/v0/security/remediation/progress",
      query,
      undefined,
      "get_security_remediation_progress",
      mcpArgs,
    );
  }

  /**
   * Batch-resolves 1..100 cloud resource or repository selectors (ARNs, UIDs,
   * repo slugs) to hydrate display names, owning repositories, and CODEOWNERS.
   */
  public async resolveResourceOwners(
    resources: string[],
  ): Promise<EshuApiEnvelope<EshuResolveResourceOwnersResponse>> {
    const unique = Array.from(new Set(resources.map((r) => r.trim()).filter(Boolean))).slice(
      0,
      100,
    );
    if (unique.length === 0) {
      return { source: "eshu-http", data: { results: [], count: 0 } };
    }
    return this.callRestOrMcp<EshuResolveResourceOwnersResponse>(
      "POST",
      "/api/v0/ownership/resolve",
      new URLSearchParams(),
      { resources: unique },
      "resolve_resource_owners",
      { resources: unique },
    );
  }

  /**
   * Searches indexed file content within a repository to pinpoint the exact
   * relative file path, line number, and commit SHA where a package or symbol lives.
   */
  public async searchFileContent(opts: {
    repoId: string;
    pattern: string;
    limit?: number;
  }): Promise<EshuApiEnvelope<EshuFileContentSearchResponse>> {
    const body = {
      repo_id: opts.repoId,
      pattern: opts.pattern,
      limit: Math.max(1, Math.min(50, opts.limit ?? 5)),
    };
    return this.callRestOrMcp<EshuFileContentSearchResponse>(
      "POST",
      "/api/v0/content/files/search",
      new URLSearchParams(),
      body,
      "search_file_content",
      body,
    );
  }
}
