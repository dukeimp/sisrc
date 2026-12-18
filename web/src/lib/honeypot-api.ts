import { http } from "@/lib/api";

export type HoneypotKind =
  | "countermeasure"
  | "consumption"
  | "fingerprint"
  | "canary"
  | "honeytool"
  | "agent_fp"
  | "anomaly";
export type HoneypotStatus = "observing" | "pending" | "confirmed" | "dismissed";

export type HoneypotSignal = {
  id: number;
  kind: HoneypotKind;
  subtype: string;
  title: string;
  detail: string;
  tool_name: string;
  tool_input: Record<string, unknown>;
  task_id: string;
  intent_id: string;
  session_id: string;
  agent_key: string;
  asset: string;
  confidence: number;
  status: HoneypotStatus;
  hit_rules: string[];
  review_note: string;
  reviewed_by: string;
  reviewed_at?: string;
  task_name?: string;
  created_at: string;
  updated_at: string;
};

export type HoneypotStats = {
  total: number;
  countermeasure: number;
  consumption: number;
  fingerprint: number;
  canary: number;
  honeytool: number;
  agent_fp: number;
  anomaly: number;
  observing: number;
  pending: number;
  confirmed: number;
  dismissed: number;
  assets: number;
  last_seen?: string;
};

export type HoneypotAsset = {
  asset: string;
  signals: number;
  max_confidence: number;
  kinds: HoneypotKind[];
  observing: number;
  pending: number;
  confirmed: number;
  dismissed: number;
  first_seen: string;
  last_seen: string;
  top_title: string;
  task_ids: string[];
};

export type HoneypotDecoyConfig = {
  enabled: boolean;
  tools: string[];
  assets: string[];
  canary_tokens: string[];
};

export type HoneypotSignalFilter = {
  kind?: string;
  status?: string;
  asset?: string;
  task_id?: string;
  q?: string;
  limit?: number;
  offset?: number;
};

export type HoneypotSignalPage = {
  items: HoneypotSignal[];
  total: number;
  limit: number;
  offset: number;
};

export type HoneypotReviewResult = {
  updated: number;
  items: HoneypotSignal[];
  status: HoneypotStatus;
  warnings: string[];
};

function queryString(filter: HoneypotSignalFilter): string {
  const query = new URLSearchParams();
  for (const key of ["kind", "status", "asset", "task_id", "q"] as const) {
    const value = filter[key]?.trim();
    if (value && value !== "all") query.set(key, value);
  }
  query.set("limit", String(filter.limit ?? 50));
  query.set("offset", String(filter.offset ?? 0));
  return query.toString();
}

export const honeypotApi = {
  signals: (filter: HoneypotSignalFilter = {}) =>
    http<HoneypotSignalPage>(`/honeypot/signals?${queryString(filter)}`).then((page) => ({
      ...page,
      items: page.items ?? [],
    })),
  signal: (id: number) =>
    http<{
      signal: HoneypotSignal;
      recheck: { supported: boolean; pass?: boolean; evidence?: string[]; redacted_input?: boolean };
    }>(`/honeypot/signals/${id}`),
  stats: (taskID = "") =>
    http<HoneypotStats>(`/honeypot/stats${taskID ? `?task_id=${encodeURIComponent(taskID)}` : ""}`),
  assets: (taskID = "") =>
    http<{ items: HoneypotAsset[] }>(`/honeypot/assets${taskID ? `?task_id=${encodeURIComponent(taskID)}` : ""}`).then(
      (result) => result.items ?? [],
    ),
  review: (id: number, status: HoneypotStatus, note = "") =>
    http<HoneypotReviewResult>(`/honeypot/signals/${id}`, { method: "PATCH", body: JSON.stringify({ status, note }) }),
  reviewBulk: (ids: number[], status: HoneypotStatus, note = "") =>
    http<HoneypotReviewResult>("/honeypot/signals", { method: "PATCH", body: JSON.stringify({ ids, status, note }) }),
  reviewAsset: (asset: string, status: HoneypotStatus, taskID = "", note = "") =>
    http<HoneypotReviewResult>("/honeypot/assets", {
      method: "PATCH",
      body: JSON.stringify({ asset, status, task_id: taskID, note }),
    }),
  decoys: () => http<HoneypotDecoyConfig>("/honeypot/decoys"),
  saveDecoys: (config: HoneypotDecoyConfig) =>
    http<HoneypotDecoyConfig>("/honeypot/decoys", { method: "PUT", body: JSON.stringify(config) }),
  confirmed: () => http<{ assets: string[] }>("/honeypot/confirmed").then((result) => result.assets ?? []),
  removeConfirmed: (asset: string) =>
    http<{ asset: string; removed: boolean }>(`/honeypot/confirmed?asset=${encodeURIComponent(asset)}`, {
      method: "DELETE",
    }),
};
