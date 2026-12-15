// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import fs from "node:fs";

export interface AutomationConfig {
  /** Optional map of cloud account ID -> human-readable alias (e.g. {"111122223333": "prod"}). */
  accountNames: Readonly<Record<string, string>>;
  /** Optional default GitHub org/owner for clickable repository links when slugs omit an org prefix. */
  githubOrg?: string;
  /** Optional organization or platform label shown in Slack message headers. */
  orgLabel?: string;
}

export function loadAccountMap(options: {
  accountMapFile?: string;
  accountMapJson?: string;
}): Record<string, string> {
  const merged: Record<string, string> = {};

  const parseAndMerge = (raw: string, source: string): void => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(
        `Invalid JSON in ${source}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Expected a JSON object mapping account IDs to aliases in ${source}`);
    }
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      const id = k.trim();
      const alias = typeof v === "string" ? v.trim() : "";
      if (id && alias) {
        merged[id] = alias;
      }
    }
  };

  if (options.accountMapFile) {
    parseAndMerge(fs.readFileSync(options.accountMapFile, "utf8"), options.accountMapFile);
  }
  const envJson = options.accountMapJson ?? process.env.ESHU_ACCOUNT_MAP_JSON;
  if (envJson) {
    parseAndMerge(envJson, "ESHU_ACCOUNT_MAP_JSON");
  }

  return merged;
}

export function formatAccount(
  accountId: string,
  accountNames: Readonly<Record<string, string>>,
  includeId = false,
): string {
  const trimmed = accountId.trim();
  const alias = accountNames[trimmed];
  if (!alias) return trimmed;
  return includeId ? `${alias} (${trimmed})` : alias;
}

export function resolveAccountId(
  nameOrId: string,
  accountNames: Readonly<Record<string, string>>,
): string {
  const trimmed = nameOrId.trim();
  if (/^\d{12}$/.test(trimmed)) return trimmed;
  const lower = trimmed.toLowerCase();
  for (const [id, alias] of Object.entries(accountNames)) {
    if (alias.toLowerCase() === lower) return id;
  }
  return trimmed;
}
