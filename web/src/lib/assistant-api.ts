import { http, sseUrl } from "@/lib/api";
import { AUTH_TOKEN_KEY, syncAuthCookie } from "@/lib/auth-cookie";

export type AssistantCatalogItem = {
  key: string;
  label: string;
  description: string;
  supported: boolean;
  risk?: string;
  reason?: string;
};

export type AssistantProfile = {
  id: number;
  name: string;
  model: string;
  format: string;
  active: boolean;
  configured: boolean;
};

export type AssistantConfig = {
  enabled: boolean;
  realtime: boolean;
  quiet: boolean;
  profile_id: number;
  notifications: Record<string, boolean>;
  min_severity: "" | "low" | "medium" | "high" | "critical";
  authorized_actions: string[];
  auto_approve: boolean;
  approval_policy: "deny" | "model";
  approval_tools: string[];
  auto_resume: boolean;
  resume_task_ids: string[];
  auto_honeypot: boolean;
  honeypot_subtypes: string[];
  honeypot_min_confidence: number;
};

export type AssistantSettingsResponse = {
  config: AssistantConfig;
  profiles: AssistantProfile[];
  events: AssistantCatalogItem[];
  actions: AssistantCatalogItem[];
  storage: string;
};

export type AssistantTask = {
  id: string;
  name: string;
  status: string;
  paused: boolean;
  queued: boolean;
  llm_failover_state?: string;
  llm_failover_reason?: string;
};

export type AssistantPendingApproval = {
  id: number;
  task_id?: string | null;
  agent_name: string;
  tool_name: string;
  status: string;
  reason: string;
  created_at: string;
};

export type AssistantHoneypotSignal = {
  id: number;
  subtype: string;
  title: string;
  asset: string;
  confidence: number;
  status: string;
  task_id: string;
  created_at: string;
};

export type AssistantStatus = {
  enabled: boolean;
  realtime: boolean;
  last_poll_at?: string;
  last_error?: string;
  task_counts: Record<string, number>;
  tasks: AssistantTask[];
  pending_approvals: AssistantPendingApproval[];
  honeypot_pending: AssistantHoneypotSignal[];
};

export type AssistantRecord = {
  id: string;
  kind: string;
  title: string;
  detail?: string;
  status: "observed" | "succeeded" | "failed" | "skipped";
  source: "event" | "manual" | "auto";
  target_id?: string;
  task_id?: string;
  created_at: string;
  data?: Record<string, unknown>;
};

export type AssistantActionResult = {
  action: string;
  target: string;
  status: string;
  detail: string;
  warnings?: string[];
};

export const assistantApi = {
  settings: () => http<AssistantSettingsResponse>("/assistant/settings"),
  saveSettings: (config: AssistantConfig) =>
    http<{ config: AssistantConfig }>("/assistant/settings", {
      method: "PUT",
      body: JSON.stringify(config),
    }),
  status: () => http<AssistantStatus>("/assistant/status"),
  records: () => http<{ items: AssistantRecord[] }>("/assistant/records?limit=100"),
  clearRecords: () =>
    http<{ ok: boolean }>("/assistant/records", {
      method: "DELETE",
    }),
  chat: (messages: { role: "user" | "assistant"; content: string }[]) =>
    http<{ reply: string; profile_id: number }>("/assistant/chat", {
      method: "POST",
      body: JSON.stringify({ messages }),
    }),
  execute: (action: string, targetID: string) =>
    http<{ ok: boolean; result: AssistantActionResult; recorded: boolean; warning?: string }>(
      "/assistant/actions/execute",
      {
        method: "POST",
        body: JSON.stringify({ action, target_id: targetID, confirm: true }),
      },
    ),
};

export type AssistantConnection = "connecting" | "open" | "closed";

/**
 * Opens the authenticated SSE stream with fetch rather than EventSource. This
 * preserves the existing Bearer auth in Next development (where the stream is
 * direct to :8787) without adding a query-token exception to shared auth code.
 */
export function openAssistantEvents(
  onRecord: (record: AssistantRecord) => void,
  onConnection: (state: AssistantConnection) => void,
): () => void {
  let closed = false;
  let controller: AbortController | null = null;
  let reconnect: ReturnType<typeof setTimeout> | null = null;

  const connect = async () => {
    if (closed) return;
    onConnection("connecting");
    controller = new AbortController();
    const target = new URL(sseUrl("/api/assistant/events"), window.location.href);
    // Bearer is used instead; never put a JWT in this URL or its logs.
    target.searchParams.delete("token");
    const token = localStorage.getItem(AUTH_TOKEN_KEY);
    if (token) syncAuthCookie(token, window.location.port);
    try {
      const response = await fetch(target, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        signal: controller.signal,
      });
      if (!response.ok || !response.body) throw new Error(`实时频道连接失败 (${response.status})`);
      onConnection("open");
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (!closed) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const frames = buffer.split(/\r?\n\r?\n/);
        buffer = frames.pop() ?? "";
        for (const frame of frames) {
          if (!frame.includes("event: assistant")) continue;
          const data = frame
            .split(/\r?\n/)
            .filter((line) => line.startsWith("data:"))
            .map((line) => line.slice(5).trimStart())
            .join("\n");
          if (!data) continue;
          try {
            onRecord(JSON.parse(data) as AssistantRecord);
          } catch {
            // Ignore a malformed event without pretending it was recorded.
          }
        }
      }
    } catch {
      // Abort during teardown is expected; all other failures reconnect below.
    }
    if (!closed) {
      onConnection("closed");
      reconnect = setTimeout(() => void connect(), 5000);
    }
  };

  void connect();
  return () => {
    closed = true;
    if (reconnect) clearTimeout(reconnect);
    controller?.abort();
    onConnection("closed");
  };
}
