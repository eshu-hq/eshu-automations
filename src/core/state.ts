// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

import fs from "node:fs";
import path from "node:path";

export interface AlertStateFile {
  version: 1;
  updated_at: string;
  seen_finding_ids: string[];
  seen_bulletin_ids: string[];
}

export function loadAlertState(stateFilePath?: string): AlertStateFile {
  const empty: AlertStateFile = {
    version: 1,
    updated_at: new Date(0).toISOString(),
    seen_finding_ids: [],
    seen_bulletin_ids: [],
  };
  if (!stateFilePath || !fs.existsSync(stateFilePath)) return empty;

  let raw: string;
  try {
    raw = fs.readFileSync(stateFilePath, "utf8");
  } catch (err) {
    throw new Error(
      `Failed to read state file "${stateFilePath}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Corrupt state file "${stateFilePath}" (${err instanceof Error ? err.message : String(err)}). Inspect or delete the file to reset deduplication state.`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(
      `Corrupt state file "${stateFilePath}" (expected a JSON object). Inspect or delete the file to reset deduplication state.`,
    );
  }
  const rec = parsed as Partial<AlertStateFile>;
  return {
    version: 1,
    updated_at: typeof rec.updated_at === "string" ? rec.updated_at : empty.updated_at,
    seen_finding_ids: Array.isArray(rec.seen_finding_ids)
      ? rec.seen_finding_ids.filter((x): x is string => typeof x === "string")
      : [],
    seen_bulletin_ids: Array.isArray(rec.seen_bulletin_ids)
      ? rec.seen_bulletin_ids.filter((x): x is string => typeof x === "string")
      : [],
  };
}

export function saveAlertState(stateFilePath: string, state: AlertStateFile): void {
  const dir = path.dirname(stateFilePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const bounded: AlertStateFile = {
    version: 1,
    updated_at: new Date().toISOString(),
    seen_finding_ids: Array.from(new Set(state.seen_finding_ids)).slice(-5000),
    seen_bulletin_ids: Array.from(new Set(state.seen_bulletin_ids)).slice(-5000),
  };
  fs.writeFileSync(stateFilePath, JSON.stringify(bounded, null, 2) + "\n", "utf8");
}
