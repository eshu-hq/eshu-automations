// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import { CANONICAL_SERVICE_NAMESPACE, DEFAULT_SERVICE_NAME } from "./logger.js";

export const PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8";

export type BotRouteLabel = "healthz" | "readyz" | "metrics" | "slack_commands" | "other";
export type StatusClassLabel = "2xx" | "4xx" | "5xx";
export type BotOutcomeLabel = "accepted" | "rejected" | "failed";

export type SlashCommandLabel = "help" | "cve" | "digest" | "actions" | "posture" | "unknown";
export type SlashModeLabel = "sync" | "async";
export type SlashOutcomeLabel = "succeeded" | "failed" | "callback_failed";

export type EshuTransportLabel = "rest" | "mcp";
export type EshuOperationLabel =
  | "get_security_posture"
  | "list_security_findings"
  | "list_supply_chain_impact_findings"
  | "correlate_cve_end_to_end"
  | "rank_remediation_actions"
  | "get_security_remediation_progress"
  | "resolve_resource_owners"
  | "search_file_content"
  | "other";
export type EshuOutcomeLabel = "succeeded" | "failed";

export const BOT_DURATION_BUCKETS: readonly number[] = [
  0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
];

export const OPERATION_DURATION_BUCKETS: readonly number[] = [
  0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30,
];

interface HistogramState {
  readonly buckets: readonly number[];
  readonly counts: number[];
  count: number;
  sum: number;
}

export interface MetricsRegistryOptions {
  serviceName?: string;
  runtimeRole?: string;
}

function escapeLabelValue(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
}

function formatLabels(labels: ReadonlyArray<readonly [string, string]>): string {
  return labels.map(([k, v]) => `${k}="${escapeLabelValue(v)}"`).join(",");
}

function createHistogram(buckets: readonly number[]): HistogramState {
  return {
    buckets,
    counts: new Array<number>(buckets.length).fill(0),
    count: 0,
    sum: 0,
  };
}

function observeHistogram(hist: HistogramState, seconds: number): void {
  const value = Number.isFinite(seconds) && seconds >= 0 ? seconds : 0;
  hist.count += 1;
  hist.sum += value;
  for (let i = 0; i < hist.buckets.length; i++) {
    if (value <= hist.buckets[i]) {
      hist.counts[i] += 1;
      break;
    }
  }
}

function renderHistogramSeries(
  lines: string[],
  metricName: string,
  baseLabels: ReadonlyArray<readonly [string, string]>,
  hist: HistogramState,
): void {
  let cumulative = 0;
  for (let i = 0; i < hist.buckets.length; i++) {
    cumulative += hist.counts[i];
    const labels = formatLabels([...baseLabels, ["le", String(hist.buckets[i])]]);
    lines.push(`${metricName}_bucket{${labels}} ${cumulative}`);
  }
  const infLabels = formatLabels([...baseLabels, ["le", "+Inf"]]);
  lines.push(`${metricName}_bucket{${infLabels}} ${hist.count}`);
  const summaryLabels = formatLabels(baseLabels);
  lines.push(`${metricName}_sum{${summaryLabels}} ${hist.sum}`);
  lines.push(`${metricName}_count{${summaryLabels}} ${hist.count}`);
}

/**
 * Zero-dependency in-process Prometheus metrics registry with strictly closed-vocabulary
 * labels so series cardinality stays bounded regardless of user input.
 */
export class MetricsRegistry {
  private readonly serviceName: string;
  private readonly serviceNamespace = CANONICAL_SERVICE_NAMESPACE;
  private readonly runtimeRole: string;

  private readonly botRequests = new Map<string, number>();
  private readonly botDurations = new Map<BotRouteLabel, HistogramState>();

  private readonly slashCommands = new Map<string, number>();
  private readonly slashDurations = new Map<SlashCommandLabel, HistogramState>();

  private readonly eshuApiRequests = new Map<string, number>();
  private readonly eshuApiDurations = new Map<string, HistogramState>();

  constructor(options: MetricsRegistryOptions = {}) {
    this.serviceName =
      options.serviceName?.trim() ||
      process.env.ESHU_SERVICE_NAME?.trim() ||
      process.env.OTEL_SERVICE_NAME?.trim() ||
      DEFAULT_SERVICE_NAME;
    this.runtimeRole = options.runtimeRole?.trim() || "bot";
  }

  public observeBotRequest(
    route: BotRouteLabel,
    statusClass: StatusClassLabel,
    outcome: BotOutcomeLabel,
    durationSeconds: number,
  ): void {
    const key = `${route}\0${statusClass}\0${outcome}`;
    this.botRequests.set(key, (this.botRequests.get(key) ?? 0) + 1);
    let hist = this.botDurations.get(route);
    if (!hist) {
      hist = createHistogram(BOT_DURATION_BUCKETS);
      this.botDurations.set(route, hist);
    }
    observeHistogram(hist, durationSeconds);
  }

  public observeSlashCommand(
    command: SlashCommandLabel,
    mode: SlashModeLabel,
    outcome: SlashOutcomeLabel,
    durationSeconds: number,
  ): void {
    const key = `${command}\0${mode}\0${outcome}`;
    this.slashCommands.set(key, (this.slashCommands.get(key) ?? 0) + 1);
    let hist = this.slashDurations.get(command);
    if (!hist) {
      hist = createHistogram(OPERATION_DURATION_BUCKETS);
      this.slashDurations.set(command, hist);
    }
    observeHistogram(hist, durationSeconds);
  }

  public observeEshuApiRequest(
    transport: EshuTransportLabel,
    operation: EshuOperationLabel,
    outcome: EshuOutcomeLabel,
    durationSeconds: number,
  ): void {
    const reqKey = `${transport}\0${operation}\0${outcome}`;
    this.eshuApiRequests.set(reqKey, (this.eshuApiRequests.get(reqKey) ?? 0) + 1);
    const durKey = `${transport}\0${operation}`;
    let hist = this.eshuApiDurations.get(durKey);
    if (!hist) {
      hist = createHistogram(OPERATION_DURATION_BUCKETS);
      this.eshuApiDurations.set(durKey, hist);
    }
    observeHistogram(hist, durationSeconds);
  }

  /**
   * Renders Prometheus text exposition 0.0.4 with deterministic series sorting.
   * All family headers are emitted even when idle so scrapes always produce a valid document.
   */
  public renderText(): string {
    const lines: string[] = [];
    const resourceLabels: ReadonlyArray<readonly [string, string]> = [
      ["service_name", this.serviceName],
      ["service_namespace", this.serviceNamespace],
    ];

    lines.push(
      "# HELP eshu_automations_info Static build and identity metadata for the eshu-automations process.",
      "# TYPE eshu_automations_info gauge",
      `eshu_automations_info{${formatLabels([...resourceLabels, ["runtime_role", this.runtimeRole]])}} 1`,
    );

    lines.push(
      "# HELP eshu_automations_bot_requests_total HTTP requests handled by the Slack bot server, by route, status_class, and outcome.",
      "# TYPE eshu_automations_bot_requests_total counter",
    );
    for (const key of Array.from(this.botRequests.keys()).sort()) {
      const [route, statusClass, outcome] = key.split("\0");
      const labels = formatLabels([
        ...resourceLabels,
        ["route", route],
        ["status_class", statusClass],
        ["outcome", outcome],
      ]);
      lines.push(`eshu_automations_bot_requests_total{${labels}} ${this.botRequests.get(key)}`);
    }

    lines.push(
      "# HELP eshu_automations_bot_request_duration_seconds HTTP request handling duration in seconds for the Slack bot server, by route.",
      "# TYPE eshu_automations_bot_request_duration_seconds histogram",
    );
    for (const route of Array.from(this.botDurations.keys()).sort()) {
      const hist = this.botDurations.get(route)!;
      renderHistogramSeries(
        lines,
        "eshu_automations_bot_request_duration_seconds",
        [...resourceLabels, ["route", route]],
        hist,
      );
    }

    lines.push(
      "# HELP eshu_automations_slash_commands_total Slack slash commands processed, by command family, delivery mode, and outcome.",
      "# TYPE eshu_automations_slash_commands_total counter",
    );
    for (const key of Array.from(this.slashCommands.keys()).sort()) {
      const [command, mode, outcome] = key.split("\0");
      const labels = formatLabels([
        ...resourceLabels,
        ["command", command],
        ["mode", mode],
        ["outcome", outcome],
      ]);
      lines.push(`eshu_automations_slash_commands_total{${labels}} ${this.slashCommands.get(key)}`);
    }

    lines.push(
      "# HELP eshu_automations_slash_command_duration_seconds Slack slash command execution duration in seconds, by command family.",
      "# TYPE eshu_automations_slash_command_duration_seconds histogram",
    );
    for (const command of Array.from(this.slashDurations.keys()).sort()) {
      const hist = this.slashDurations.get(command)!;
      renderHistogramSeries(
        lines,
        "eshu_automations_slash_command_duration_seconds",
        [...resourceLabels, ["command", command]],
        hist,
      );
    }

    lines.push(
      "# HELP eshu_automations_eshu_api_requests_total Outbound requests to Eshu REST and MCP endpoints, by transport, operation, and outcome.",
      "# TYPE eshu_automations_eshu_api_requests_total counter",
    );
    for (const key of Array.from(this.eshuApiRequests.keys()).sort()) {
      const [transport, operation, outcome] = key.split("\0");
      const labels = formatLabels([
        ...resourceLabels,
        ["transport", transport],
        ["operation", operation],
        ["outcome", outcome],
      ]);
      lines.push(
        `eshu_automations_eshu_api_requests_total{${labels}} ${this.eshuApiRequests.get(key)}`,
      );
    }

    lines.push(
      "# HELP eshu_automations_eshu_api_request_duration_seconds Outbound Eshu REST and MCP request duration in seconds, by transport and operation.",
      "# TYPE eshu_automations_eshu_api_request_duration_seconds histogram",
    );
    for (const key of Array.from(this.eshuApiDurations.keys()).sort()) {
      const [transport, operation] = key.split("\0");
      const hist = this.eshuApiDurations.get(key)!;
      renderHistogramSeries(
        lines,
        "eshu_automations_eshu_api_request_duration_seconds",
        [...resourceLabels, ["transport", transport], ["operation", operation]],
        hist,
      );
    }

    return lines.join("\n") + "\n";
  }
}
