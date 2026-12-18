import { http } from "@/lib/api";

export interface SystemUsage {
  percent: number;
  used_bytes: number;
  total_bytes: number;
  path?: string;
}

export interface SystemEgress {
  ip?: string;
  country?: string;
  region?: string;
  city?: string;
  country_code?: string;
  mode: "direct" | "proxy";
  kind?: "direct" | "proxy" | "openvpn";
  label?: string;
  proxy?: string;
  checked_at?: string;
  attempted_at?: string;
  latency_ms?: number;
  refreshing: boolean;
  stale: boolean;
  error?: string;
}

export interface SystemStatus {
  available: boolean;
  collected_at: string;
  cpu: SystemUsage | null;
  memory: SystemUsage | null;
  disk: SystemUsage | null;
  egress: SystemEgress;
  errors?: Partial<Record<"cpu" | "memory" | "disk", string>>;
}

export function getSystemStatus(): Promise<SystemStatus> {
  return http<SystemStatus>("/system/status");
}
