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
  try {
    const parsed = JSON.parse(fs.readFileSync(stateFilePath, "utf8")) as Partial<AlertStateFile>;
    return {
      version: 1,
      updated_at: typeof parsed.updated_at === "string" ? parsed.updated_at : empty.updated_at,
      seen_finding_ids: Array.isArray(parsed.seen_finding_ids)
        ? parsed.seen_finding_ids.filter((x): x is string => typeof x === "string")
        : [],
      seen_bulletin_ids: Array.isArray(parsed.seen_bulletin_ids)
        ? parsed.seen_bulletin_ids.filter((x): x is string => typeof x === "string")
        : [],
    };
  } catch {
    return empty;
  }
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
