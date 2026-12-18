import { http } from "@/lib/api";

export type AssetFindJobStatus = "queued" | "running" | "completed" | "failed" | "interrupted";
export type AssetFindItemKind = "root_domain" | "subdomain" | "ip" | "web";

export interface AssetFindProvider {
  id: string;
  name: string;
  credential: string;
  configured: boolean;
  enabled: boolean;
  account_id_set?: boolean;
  email_set?: boolean;
  discovery_capabilities?: string[];
}

export interface AssetFindJob {
  id: string;
  name: string;
  targets: string[];
  providers: string[];
  status: AssetFindJobStatus;
  phase: string;
  total: number;
  done: number;
  warnings: string[];
  last_error?: string;
  item_count: number;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

export interface AssetFindItem {
  id: number;
  job_id: string;
  kind: AssetFindItemKind;
  value: string;
  providers: string[];
  evidence: Record<string, unknown>[];
  dns?: Record<string, unknown>;
  http?: Record<string, unknown>;
  asset_id?: number;
  imported_at?: string;
  created_at: string;
  updated_at: string;
}

export interface AssetFindTaskOption {
  id: string;
  name?: string;
  description: string;
  status: string;
}

export function getAssetFindProviders() {
  return http<{ providers: AssetFindProvider[]; ready: number; total: number; empty: boolean; message: string }>(
    "/assetfind/providers",
  );
}

export function listAssetFindJobs() {
  return http<{ jobs: AssetFindJob[] }>("/assetfind/jobs");
}

export function getAssetFindJob(id: string) {
  return http<AssetFindJob>(`/assetfind/jobs/${encodeURIComponent(id)}`);
}

export function createAssetFindJob(input: { name: string; targets: string[]; providers: string[] }) {
  return http<AssetFindJob>("/assetfind/jobs", { method: "POST", body: JSON.stringify(input) });
}

export function deleteAssetFindJob(id: string) {
  return http<{ ok: true; id: string }>(`/assetfind/jobs/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function getAssetFindItems(
  id: string,
  filter: { kind?: string; provider?: string; q?: string; imported?: boolean } = {},
) {
  const query = new URLSearchParams();
  if (filter.kind) query.set("kind", filter.kind);
  if (filter.provider) query.set("provider", filter.provider);
  if (filter.q) query.set("q", filter.q);
  if (filter.imported !== undefined) query.set("imported", String(filter.imported));
  const suffix = query.size > 0 ? `?${query.toString()}` : "";
  return http<{ items: AssetFindItem[]; total: number }>(`/assetfind/jobs/${encodeURIComponent(id)}/items${suffix}`);
}

export function importAssetFindItems(id: string, itemIDs: number[]) {
  return http<{ ok: true; imported: number; items: AssetFindItem[] }>(
    `/assetfind/jobs/${encodeURIComponent(id)}/import`,
    { method: "POST", body: JSON.stringify({ item_ids: itemIDs }) },
  );
}

export function createAssetFindTask(
  id: string,
  input: {
    item_ids: number[];
    task_id?: number;
    name?: string;
    goal?: string;
    authorization_confirmed: boolean;
    authorization_scopes: string[];
  },
) {
  return http<{ ok: true; task_id: string; created: boolean; attached: number; authorization_scopes: string[] }>(
    `/assetfind/jobs/${encodeURIComponent(id)}/create-task`,
    { method: "POST", body: JSON.stringify(input) },
  );
}

export async function listAssetFindTaskOptions() {
  const response = await http<{ tasks: AssetFindTaskOption[] }>("/tasks");
  return response.tasks;
}
