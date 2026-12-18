import { http } from "@/lib/api";

export type ProxyProtocol =
  | "http"
  | "https"
  | "socks4"
  | "socks5"
  | "vless"
  | "vmess"
  | "trojan"
  | "shadowsocks"
  | "hysteria2";

export type RotationMode = "manual" | "rotate" | "count" | "failover";

export interface ProxyVPNConfig {
  mode: "direct" | "proxy";
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username: string;
  has_password: boolean;
}

export interface OpenVPNAccount {
  id: string;
  username: string;
  has_password: boolean;
  created_at: number;
  updated_at: number;
}

export interface OpenVPNProfile {
  id: string;
  name: string;
  remote: string;
  allow_no_server_identity: boolean;
  legacy_no_tls_auth: boolean;
  legacy_cbc?: boolean;
  warning?: string;
  accounts: OpenVPNAccount[];
  created_at: number;
  updated_at: number;
}

export interface OpenVPNStatus {
  configured: boolean;
  available: boolean;
  active: boolean;
  running: boolean;
  listen_url?: string;
  last_error?: string;
  updated_at: number;
  active_profile_id?: string;
  active_account_id?: string;
  profiles: OpenVPNProfile[];
}

export interface ProxyVPNSubscription {
  id: string;
  name: string;
  url: string;
  node_count: number;
  enabled: boolean;
  refresh_sec?: number;
  last_fetch_at?: number;
  last_error?: string;
  created_at: number;
  updated_at: number;
}

export interface NodeProbeResult {
  node_id: string;
  ok: boolean;
  status: string;
  reason?: string;
  exit_ip?: string;
  latency_ms?: number;
  checked_at: number;
}

export interface ProbeStatus {
  running: boolean;
  done: number;
  total: number;
  ok: number;
  bad: number;
  results: NodeProbeResult[];
  started_at?: number;
  checked_at?: number;
  concurrency?: number;
  canceled?: boolean;
}

export interface SwitchEvent {
  id: string;
  from_node_id?: string;
  to_node_id?: string;
  reason: string;
  host?: string;
  time: number;
  from_exit_ip?: string;
  to_exit_ip?: string;
  exit_ip?: string;
  ip_verified: boolean;
  detail?: string;
  skip_no_usable?: boolean;
}

export interface RotationStatus {
  mode: RotationMode;
  current_node_id?: string;
  interval_sec: number;
  request_count: number;
  request_threshold: number;
  failover_probe_interval: number;
  failover_threshold: number;
  waf_enabled: boolean;
  waf_threshold: number;
  waf_window_sec: number;
  cooldown_sec: number;
  last_switch_at?: number;
  last_probe_at?: number;
  last_probe_ok: boolean;
  last_probe_error?: string;
  request_seen: number;
  usable_count: number;
  listen_url?: string;
  running: boolean;
  entry_active: boolean;
  llm_enabled: boolean;
  last_error?: string;
  probe_url?: string;
}

export interface ProxyVPVNode {
  id: string;
  subscription_id: string;
  name: string;
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username?: string;
  has_password: boolean;
  enabled: boolean;
  active: boolean;
  probe?: NodeProbeResult;
}

export interface ProxyVPNPayload {
  config: ProxyVPNConfig;
  subscriptions: ProxyVPNSubscription[];
  nodes: ProxyVPVNode[];
  selected_node_id?: string;
  subscription_id?: string;
  message?: string;
  rotation: RotationStatus;
  probe: ProbeStatus;
  switches: SwitchEvent[];
  probes: Record<string, NodeProbeResult>;
  capabilities: {
    protocols: string[];
    subscription: boolean;
    node_selection: boolean;
    supported_vpn_types: string[];
    note: string;
  };
  openvpn: OpenVPNStatus;
}

export interface ProxyVPNInput {
  mode: "direct" | "proxy";
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username: string;
  password?: string;
  clear_password?: boolean;
}

export interface ProxyProbeResult {
  ok: boolean;
  ip?: string;
  mode: "direct" | "proxy";
  proxy?: string;
  latency_ms: number;
  error?: string;
}

export interface RotationInput {
  mode?: RotationMode;
  interval_sec?: number;
  request_threshold?: number;
  failover_probe_interval?: number;
  failover_threshold?: number;
  waf_enabled?: boolean;
  waf_threshold?: number;
  waf_window_sec?: number;
  cooldown_sec?: number;
  probe_url?: string;
}

export function getProxyVPN(): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn");
}

export function saveProxyVPN(input: ProxyVPNInput): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn", { method: "PUT", body: JSON.stringify(input) });
}

export function createOpenVPNProfile(input: {
  name: string;
  content: string;
  allow_no_server_identity: boolean;
}): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn/openvpn/profiles", { method: "POST", body: JSON.stringify(input) });
}

export function saveOpenVPNAccount(
  profileId: string,
  input: { account_id?: string; username: string; password?: string; clear_password?: boolean },
): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>(`/proxyvpn/openvpn/profiles/${encodeURIComponent(profileId)}/accounts`, {
    method: "PUT",
    body: JSON.stringify(input),
  });
}

export function startOpenVPNAccount(profileId: string, accountId: string): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>(
    `/proxyvpn/openvpn/profiles/${encodeURIComponent(profileId)}/accounts/${encodeURIComponent(accountId)}/start`,
    { method: "POST", body: "{}" },
  );
}

export function stopOpenVPN(): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn/openvpn/stop", { method: "POST", body: "{}" });
}

export function deleteOpenVPNProfile(profileId: string): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>(`/proxyvpn/openvpn/profiles/${encodeURIComponent(profileId)}`, {
    method: "DELETE",
  });
}

export function deleteOpenVPNAccount(profileId: string, accountId: string): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>(
    `/proxyvpn/openvpn/profiles/${encodeURIComponent(profileId)}/accounts/${encodeURIComponent(accountId)}`,
    { method: "DELETE" },
  );
}

export function testProxyVPN(input: ProxyVPNInput): Promise<ProxyProbeResult> {
  return http<ProxyProbeResult>("/proxyvpn/test", { method: "POST", body: JSON.stringify(input) });
}

export function createProxyVPNSubscription(input: {
  name: string;
  url: string;
  content?: string;
  refresh_sec?: number;
}): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn/subscriptions", { method: "POST", body: JSON.stringify(input) });
}

export function refreshProxyVPNSubscription(id: string, content?: string): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>(`/proxyvpn/subscriptions/${encodeURIComponent(id)}/refresh`, {
    method: "POST",
    body: JSON.stringify(content === undefined ? {} : { content }),
  });
}

export function updateProxyVPNSubscription(
  id: string,
  input: { name?: string; url?: string; refresh_sec?: number },
): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>(`/proxyvpn/subscriptions/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify(input),
  });
}

export function toggleProxyVPNSubscription(id: string, enabled: boolean): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>(`/proxyvpn/subscriptions/${encodeURIComponent(id)}/toggle`, {
    method: "POST",
    body: JSON.stringify({ enabled }),
  });
}

export function deleteProxyVPNSubscription(id: string): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>(`/proxyvpn/subscriptions/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function selectProxyVPVNode(id: string): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>(`/proxyvpn/nodes/${encodeURIComponent(id)}/select`, {
    method: "POST",
    body: "{}",
  });
}

export function testProxyVPVNode(id: string): Promise<ProxyProbeResult> {
  return http<ProxyProbeResult>(`/proxyvpn/nodes/${encodeURIComponent(id)}/test`, {
    method: "POST",
    body: "{}",
  });
}

export function saveProxyVPNRotation(input: RotationInput): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn/rotation", { method: "PUT", body: JSON.stringify(input) });
}

export function setProxyVPNEntry(enabled: boolean): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn/rotation/entry", {
    method: "POST",
    body: JSON.stringify({ enabled }),
  });
}

export function setProxyVPNLLMRoute(enabled: boolean): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn/rotation/llm", {
    method: "POST",
    body: JSON.stringify({ enabled }),
  });
}

export function switchProxyVPNNext(): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn/rotation/switch", { method: "POST", body: "{}" });
}

export function startProxyVPNProbe(input?: {
  timeout?: number;
  concurrency?: number;
  subscription_id?: string;
}): Promise<ProbeStatus> {
  return http<ProbeStatus>("/proxyvpn/nodes/probe", {
    method: "POST",
    body: JSON.stringify(input ?? {}),
  });
}

export function getProxyVPNProbe(): Promise<ProbeStatus> {
  return http<ProbeStatus>("/proxyvpn/nodes/probe");
}

export function cancelProxyVPNProbe(): Promise<{
  canceled: boolean;
  done: number;
  total: number;
  status: ProbeStatus;
}> {
  return http("/proxyvpn/nodes/probe/cancel", { method: "POST", body: "{}" });
}

export function deleteProxyVPNNodes(input: { ids?: string[]; scope?: "unavailable" }): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn/nodes/delete", { method: "POST", body: JSON.stringify(input) });
}

export function toggleProxyVPNNode(id: string, enabled: boolean): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>(`/proxyvpn/nodes/${encodeURIComponent(id)}/toggle`, {
    method: "POST",
    body: JSON.stringify({ enabled }),
  });
}

export function clearProxyVPNSwitches(): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn/switches/clear", { method: "POST", body: "{}" });
}

export function deleteProxyVPNSwitches(ids: string[]): Promise<ProxyVPNPayload> {
  return http<ProxyVPNPayload>("/proxyvpn/switches/delete", {
    method: "POST",
    body: JSON.stringify({ ids }),
  });
}
