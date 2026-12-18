"use client";

import * as React from "react";

import {
  BotIcon,
  CheckIcon,
  Loader2Icon,
  PlayIcon,
  RefreshCwIcon,
  SaveIcon,
  SendIcon,
  ShieldAlertIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { AssistantPersonaSettings } from "@/components/assistant-persona";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import AgentsPage from "../agents/page";
import {
  type AssistantActionResult,
  type AssistantCatalogItem,
  type AssistantConfig,
  type AssistantConnection,
  type AssistantRecord,
  type AssistantSettingsResponse,
  type AssistantStatus,
  assistantApi,
  openAssistantEvents,
} from "@/lib/assistant-api";

function SettingSwitch({
  checked,
  onChange,
  title,
  description,
  disabled,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  title: string;
  description: string;
  disabled?: boolean;
}) {
  return (
    <div className="flex items-start justify-between gap-4 rounded-lg border p-3">
      <div className="min-w-0">
        <Label className="text-sm">{title}</Label>
        <p className="mt-1 text-muted-foreground text-xs leading-5">{description}</p>
      </div>
      <Switch checked={checked} onCheckedChange={onChange} disabled={disabled} />
    </div>
  );
}

function splitList(value: string): string[] {
  return [
    ...new Set(
      value
        .split(/[\s,，]+/)
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  ];
}

function statusVariant(status: string): "default" | "secondary" | "destructive" | "outline" {
  if (status === "failed") return "destructive";
  if (status === "succeeded") return "default";
  if (status === "observed") return "secondary";
  return "outline";
}

export default function AssistantSettingsPage() {
  const [meta, setMeta] = React.useState<AssistantSettingsResponse | null>(null);
  const [config, setConfig] = React.useState<AssistantConfig | null>(null);
  const [status, setStatus] = React.useState<AssistantStatus | null>(null);
  const [records, setRecords] = React.useState<AssistantRecord[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [busyAction, setBusyAction] = React.useState("");
  const [connection, setConnection] = React.useState<AssistantConnection>("closed");
  const [approvalTools, setApprovalTools] = React.useState("");
  const [resumeTaskIDs, setResumeTaskIDs] = React.useState("");
  const [honeypotSubtypes, setHoneypotSubtypes] = React.useState("");
  const [chatInput, setChatInput] = React.useState("");
  const [chatBusy, setChatBusy] = React.useState(false);
  const [messages, setMessages] = React.useState<{ id: string; role: "user" | "assistant"; content: string }[]>([]);

  const refreshStatus = React.useCallback(async () => {
    try {
      setStatus(await assistantApi.status());
    } catch (error) {
      toast.error(`读取助手状态失败：${(error as Error).message}`);
    }
  }, []);

  const refreshRecords = React.useCallback(async () => {
    try {
      const result = await assistantApi.records();
      setRecords(result.items ?? []);
    } catch (error) {
      toast.error(`读取助手记录失败：${(error as Error).message}`);
    }
  }, []);

  const load = React.useCallback(async () => {
    setLoading(true);
    setLoadError("");
    try {
      const [settings, currentStatus, history] = await Promise.all([
        assistantApi.settings(),
        assistantApi.status(),
        assistantApi.records(),
      ]);
      setMeta(settings);
      setConfig(settings.config);
      setApprovalTools((settings.config.approval_tools ?? []).join(", "));
      setResumeTaskIDs((settings.config.resume_task_ids ?? []).join(", "));
      setHoneypotSubtypes((settings.config.honeypot_subtypes ?? []).join(", "));
      setStatus(currentStatus);
      setRecords(history.items ?? []);
    } catch (error) {
      setLoadError((error as Error).message);
      toast.error(`加载助手设置失败：${(error as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (!config?.enabled || !config.realtime || config.quiet) {
      setConnection("closed");
      return;
    }
    let refreshTimer: ReturnType<typeof setTimeout> | null = null;
    const close = openAssistantEvents((record) => {
      setRecords((current) => [record, ...current.filter((item) => item.id !== record.id)].slice(0, 100));
      if (refreshTimer) clearTimeout(refreshTimer);
      refreshTimer = setTimeout(() => void refreshStatus(), 500);
    }, setConnection);
    return () => {
      if (refreshTimer) clearTimeout(refreshTimer);
      close();
    };
  }, [config?.enabled, config?.realtime, config?.quiet, refreshStatus]);

  if (loading || !meta || !config) {
    if (loadError && !loading) {
      return (
        <div className="flex flex-1 items-center justify-center p-6">
          <Alert variant="destructive" className="max-w-xl">
            <ShieldAlertIcon />
            <AlertTitle>助手功能加载失败</AlertTitle>
            <AlertDescription>{loadError}</AlertDescription>
            <Button className="mt-3 w-fit" size="sm" variant="outline" onClick={() => void load()}>
              <RefreshCwIcon /> 重试
            </Button>
          </Alert>
        </div>
      );
    }
    return (
      <div className="flex flex-1 items-center justify-center gap-2 p-6 text-muted-foreground">
        <Loader2Icon className="size-4 animate-spin" /> 正在读取助手配置…
      </div>
    );
  }

  const authorized = new Set(config.authorized_actions ?? []);
  const update = (patch: Partial<AssistantConfig>) =>
    setConfig((current) => (current ? { ...current, ...patch } : current));
  const toggleAction = (item: AssistantCatalogItem, enabled: boolean) => {
    if (!item.supported) return;
    const next = new Set(authorized);
    if (enabled) next.add(item.key);
    else next.delete(item.key);
    update({ authorized_actions: [...next] });
  };

  async function save() {
    if (!config) return;
    setSaving(true);
    const payload: AssistantConfig = {
      ...config,
      approval_tools: splitList(approvalTools),
      resume_task_ids: splitList(resumeTaskIDs),
      honeypot_subtypes: splitList(honeypotSubtypes),
    };
    try {
      const result = await assistantApi.saveSettings(payload);
      setConfig(result.config);
      setApprovalTools(result.config.approval_tools.join(", "));
      setResumeTaskIDs(result.config.resume_task_ids.join(", "));
      setHoneypotSubtypes(result.config.honeypot_subtypes.join(", "));
      toast.success("助手配置已保存到 PostgreSQL；后台下一轮巡检起生效");
      await refreshStatus();
    } catch (error) {
      toast.error(`保存失败：${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function execute(action: string, targetID: string, warning: string) {
    if (!window.confirm(warning)) return;
    setBusyAction(`${action}:${targetID}`);
    try {
      const response = await assistantApi.execute(action, targetID);
      const result: AssistantActionResult = response.result;
      toast.success(result.detail);
      if (response.warning) toast.warning(response.warning);
      await Promise.all([refreshStatus(), refreshRecords()]);
    } catch (error) {
      toast.error(`动作未成功：${(error as Error).message}`);
      await Promise.all([refreshStatus(), refreshRecords()]);
    } finally {
      setBusyAction("");
    }
  }

  async function sendChat() {
    const content = chatInput.trim();
    if (!content || chatBusy || !config?.enabled) return;
    const next = [...messages, { id: crypto.randomUUID(), role: "user" as const, content }];
    setMessages(next);
    setChatInput("");
    setChatBusy(true);
    try {
      const result = await assistantApi.chat(next.slice(-24));
      setMessages((current) => [...current, { id: crypto.randomUUID(), role: "assistant", content: result.reply }]);
    } catch (error) {
      toast.error(`助手回答失败：${(error as Error).message}`);
      setChatInput(content);
      setMessages(messages);
    } finally {
      setChatBusy(false);
    }
  }

  const canAutoApprove =
    config.approval_policy === "deny"
      ? authorized.has("approval.deny")
      : authorized.has("approval.allow") && authorized.has("approval.deny");
  const connectionLabel: Record<AssistantConnection, string> = {
    open: "已连接",
    connecting: "连接中",
    closed: "未连接",
  };

  return (
    <Tabs defaultValue="assistant" className="flex min-w-0 flex-1 flex-col gap-0">
      <div className="border-b px-4 pt-4 sm:px-6">
        <TabsList variant="line">
          <TabsTrigger value="assistant">助手设置</TabsTrigger>
          <TabsTrigger value="agents">Agent</TabsTrigger>
        </TabsList>
      </div>
      <TabsContent value="assistant" className="mt-0">
    <div className="flex min-w-0 flex-1 flex-col gap-4 p-4 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
            <BotIcon className="size-5" /> 助手设置
          </h1>
          <p className="mt-1 text-muted-foreground text-sm">
            持久化值守策略、只读态势问答、实时事件与可审计的授权动作。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant={config.enabled ? "default" : "outline"}>{config.enabled ? "助手已启用" : "助手已停用"}</Badge>
          <Badge variant={connection === "open" ? "secondary" : "outline"}>
            实时频道：{connectionLabel[connection]}
          </Badge>
          <Button onClick={() => void save()} disabled={saving}>
            {saving ? <Loader2Icon className="size-4 animate-spin" /> : <SaveIcon className="size-4" />} 保存配置
          </Button>
        </div>
      </div>

      <AssistantPersonaSettings />

      <Alert>
        <ShieldAlertIcon />
        <AlertTitle>默认只读，所有高风险动作均关闭</AlertTitle>
        <AlertDescription>
          启用助手不会自动审批或续跑。自动审批仅限精确工具名；自动续跑仅限显式任务 ID；蜜罐自动确认需同时满足 subtype
          白名单和置信度门槛。页面聊天没有工具调用权限。
        </AlertDescription>
      </Alert>

      {status?.last_error ? (
        <Alert variant="destructive">
          <ShieldAlertIcon />
          <AlertTitle>后台巡检异常</AlertTitle>
          <AlertDescription>{status.last_error}</AlertDescription>
        </Alert>
      ) : null}

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>助手与模型</CardTitle>
            <CardDescription>配置保存在 {meta.storage}；模型复用 LLM profiles，不复制 API Key。</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <SettingSwitch
                checked={config.enabled}
                onChange={(enabled) => update({ enabled })}
                title="启用助手"
                description="控制问答和自动动作；关闭时不执行任何自动动作。"
              />
              <SettingSwitch
                checked={config.realtime}
                onChange={(realtime) => update({ realtime })}
                title="实时事件处理"
                description="后台 3 秒巡检任务、发现、审批与蜜罐信号。"
              />
              <SettingSwitch
                checked={config.quiet}
                onChange={(quiet) => update({ quiet })}
                title="安静模式"
                description="仍写入事件记录，但不向前端实时弹送。"
                disabled={!config.realtime}
              />
              <div className="space-y-2 rounded-lg border p-3">
                <Label>最低发现级别</Label>
                <Select
                  value={config.min_severity || "all"}
                  onValueChange={(value) =>
                    update({ min_severity: value === "all" ? "" : (value as AssistantConfig["min_severity"]) })
                  }
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">全部级别</SelectItem>
                    <SelectItem value="low">低危及以上</SelectItem>
                    <SelectItem value="medium">中危及以上</SelectItem>
                    <SelectItem value="high">高危及以上</SelectItem>
                    <SelectItem value="critical">仅严重</SelectItem>
                  </SelectContent>
                </Select>
                <p className="text-muted-foreground text-xs">只过滤新发现提醒，不影响其他事件。</p>
              </div>
            </div>
            <div className="text-muted-foreground rounded-lg border p-3 text-xs">
              问答和模型自动审批固定使用当前激活的 LLM 配置；在「LLM 配置」页切换激活项即可生效。动作仍由 SISRC 内部方法执行。
            </div>
            <div className="text-muted-foreground text-xs">
              最近巡检：{status?.last_poll_at ? new Date(status.last_poll_at).toLocaleString() : "尚未完成"}
              <Button className="ml-2" size="xs" variant="ghost" onClick={() => void refreshStatus()}>
                <RefreshCwIcon className="size-3" /> 刷新状态
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>通知策略</CardTitle>
            <CardDescription>
              普通事件未勾选则不写记录；动作结果始终保留审计记录，勾选仅控制其实时弹送。
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3 sm:grid-cols-2">
            {meta.events.map((event) => (
              <SettingSwitch
                key={event.key}
                checked={config.notifications[event.key] === true}
                onChange={(checked) => update({ notifications: { ...config.notifications, [event.key]: checked } })}
                title={event.label}
                description={event.description}
                disabled={!config.realtime}
              />
            ))}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>授权动作与自动策略</CardTitle>
          <CardDescription>授权只开放对应能力，不代表已执行。无后端能力的项目始终禁用。</CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {meta.actions.map((action) => (
              <SettingSwitch
                key={action.key}
                checked={action.supported && authorized.has(action.key)}
                onChange={(checked) => toggleAction(action, checked)}
                title={`${action.label}${action.risk ? ` · ${action.risk}` : ""}`}
                description={action.supported ? action.description : `${action.description}：${action.reason}`}
                disabled={!action.supported}
              />
            ))}
          </div>
          <Separator />
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="space-y-3 rounded-lg border p-4">
              <SettingSwitch
                checked={config.auto_approve}
                onChange={(auto_approve) => update({ auto_approve })}
                title="自动审批"
                description="只处理下方精确工具名；模型异常或格式错误时保持待人工审批。"
                disabled={!canAutoApprove}
              />
              <Label>审批策略</Label>
              <Select
                value={config.approval_policy}
                onValueChange={(approval_policy) =>
                  update({ approval_policy: approval_policy as "deny" | "model", auto_approve: false })
                }
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="deny">自动拒绝（不需模型）</SelectItem>
                  <SelectItem value="model">模型裁决（允许和拒绝均需授权）</SelectItem>
                </SelectContent>
              </Select>
              <Label htmlFor="assistant-approval-tools">精确工具名（逗号分隔，禁止 *）</Label>
              <Textarea
                id="assistant-approval-tools"
                value={approvalTools}
                onChange={(event) => setApprovalTools(event.target.value)}
                placeholder="例如：http_request, discover_assets"
              />
            </div>
            <div className="space-y-3 rounded-lg border p-4">
              <SettingSwitch
                checked={config.auto_resume}
                onChange={(auto_resume) => update({ auto_resume })}
                title="自动续跑"
                description="只续跑当前处于 paused 且 ID 在清单中的任务，仍受并发和运行窗口约束。"
                disabled={!authorized.has("task.resume")}
              />
              <Label htmlFor="assistant-resume-tasks">允许自动续跑的任务 ID</Label>
              <Textarea
                id="assistant-resume-tasks"
                value={resumeTaskIDs}
                onChange={(event) => setResumeTaskIDs(event.target.value)}
                placeholder="例如：12, 18"
              />
              <p className="text-muted-foreground text-xs">空清单无法保存自动续跑；不支持终态任务复活。</p>
            </div>
            <div className="space-y-3 rounded-lg border p-4">
              <SettingSwitch
                checked={config.auto_honeypot}
                onChange={(auto_honeypot) => update({ auto_honeypot })}
                title="自动确认蜜罐信号"
                description="实际调用现有研判逻辑，可能写任务 deny 约束；不会宣称执行网络封禁。"
                disabled={!authorized.has("honeypot.confirm")}
              />
              <Label htmlFor="assistant-honeypot-subtypes">subtype 白名单</Label>
              <Textarea
                id="assistant-honeypot-subtypes"
                value={honeypotSubtypes}
                onChange={(event) => setHoneypotSubtypes(event.target.value)}
                placeholder="例如：canary_leak, sensitive_exfil"
              />
              <Label htmlFor="assistant-honeypot-confidence">最低置信度（90–100）</Label>
              <Input
                id="assistant-honeypot-confidence"
                type="number"
                min={90}
                max={100}
                value={config.honeypot_min_confidence}
                onChange={(event) => update({ honeypot_min_confidence: Number(event.target.value) })}
              />
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>实时处置台</CardTitle>
            <CardDescription>按钮只出现在有真实后端方法的对象上；未授权或已处理时不可执行。</CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            <div>
              <h3 className="mb-2 font-medium text-sm">待审批（{status?.pending_approvals.length ?? 0}）</h3>
              <div className="space-y-2">
                {(status?.pending_approvals ?? []).slice(0, 10).map((item) => (
                  <div key={item.id} className="rounded-lg border p-3 text-sm">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <b>
                        #{item.id} · {item.tool_name}
                      </b>
                      <div className="flex gap-2">
                        <Button
                          size="xs"
                          variant="outline"
                          disabled={!config.enabled || !authorized.has("approval.deny") || busyAction !== ""}
                          onClick={() =>
                            void execute("approval.deny", String(item.id), `确认拒绝审批 #${item.id} 的工具调用？`)
                          }
                        >
                          <XIcon className="size-3" /> 拒绝
                        </Button>
                        <Button
                          size="xs"
                          variant="destructive"
                          disabled={!config.enabled || !authorized.has("approval.allow") || busyAction !== ""}
                          onClick={() =>
                            void execute(
                              "approval.allow",
                              String(item.id),
                              `高风险：确认允许审批 #${item.id} 的 ${item.tool_name} 原调用继续执行？`,
                            )
                          }
                        >
                          <CheckIcon className="size-3" /> 允许
                        </Button>
                      </div>
                    </div>
                    <p className="mt-1 break-words text-muted-foreground text-xs">
                      任务 {item.task_id || "会话"} · {item.agent_name} · {item.reason}
                    </p>
                  </div>
                ))}
                {!status?.pending_approvals.length ? (
                  <p className="text-muted-foreground text-sm">没有待审批请求。</p>
                ) : null}
              </div>
            </div>
            <div>
              <h3 className="mb-2 font-medium text-sm">暂停任务</h3>
              <div className="space-y-2">
                {(status?.tasks ?? [])
                  .filter((task) => task.paused)
                  .slice(0, 10)
                  .map((task) => (
                    <div
                      key={task.id}
                      className="flex items-center justify-between gap-3 rounded-lg border p-3 text-sm"
                    >
                      <span>
                        任务 {task.id} · {task.name || "未命名"}
                      </span>
                      <Button
                        size="xs"
                        disabled={!config.enabled || !authorized.has("task.resume") || busyAction !== ""}
                        onClick={() =>
                          void execute("task.resume", task.id, `确认通过现有任务控制续跑任务 ${task.id}？`)
                        }
                      >
                        {busyAction === `task.resume:${task.id}` ? (
                          <Loader2Icon className="size-3 animate-spin" />
                        ) : (
                          <PlayIcon className="size-3" />
                        )}{" "}
                        续跑
                      </Button>
                    </div>
                  ))}
                {!status?.tasks.some((task) => task.paused) ? (
                  <p className="text-muted-foreground text-sm">没有暂停任务。</p>
                ) : null}
              </div>
            </div>
            <div>
              <h3 className="mb-2 font-medium text-sm">待确认蜜罐信号</h3>
              <div className="space-y-2">
                {(status?.honeypot_pending ?? []).slice(0, 10).map((signal) => (
                  <div key={signal.id} className="rounded-lg border p-3 text-sm">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <b>
                        #{signal.id} · {signal.title}
                      </b>
                      <div className="flex gap-2">
                        <Button
                          size="xs"
                          variant="outline"
                          disabled={!config.enabled || !authorized.has("honeypot.dismiss") || busyAction !== ""}
                          onClick={() =>
                            void execute("honeypot.dismiss", String(signal.id), `确认排除蜜罐信号 #${signal.id}？`)
                          }
                        >
                          排除
                        </Button>
                        <Button
                          size="xs"
                          variant="destructive"
                          disabled={!config.enabled || !authorized.has("honeypot.confirm") || busyAction !== ""}
                          onClick={() =>
                            void execute(
                              "honeypot.confirm",
                              String(signal.id),
                              `确认蜜罐信号 #${signal.id}？这会按现有逻辑加入确认资产，并可能写任务 deny 约束。`,
                            )
                          }
                        >
                          确认
                        </Button>
                      </div>
                    </div>
                    <p className="mt-1 text-muted-foreground text-xs">
                      {signal.subtype} · {signal.asset || "无资产"} · 置信度 {signal.confidence.toFixed(0)}%
                    </p>
                  </div>
                ))}
                {!status?.honeypot_pending.length ? (
                  <p className="text-muted-foreground text-sm">没有待确认信号。</p>
                ) : null}
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="min-h-[420px]">
          <CardHeader>
            <CardTitle>只读态势问答</CardTitle>
            <CardDescription>回答基于实时任务、发现、审批和蜜罐摘要；聊天本身不能执行动作。</CardDescription>
          </CardHeader>
          <CardContent className="flex min-h-[340px] flex-col gap-3">
            <div className="max-h-[380px] min-h-[220px] flex-1 space-y-3 overflow-y-auto rounded-lg border p-3">
              {!messages.length ? (
                <p className="text-muted-foreground text-sm">可以询问“现在有哪些暂停任务？”或“最近发现了什么？”。</p>
              ) : null}
              {messages.map((message) => (
                <div key={message.id} className={message.role === "user" ? "text-right" : "text-left"}>
                  <div
                    className={`inline-block max-w-[90%] whitespace-pre-wrap rounded-lg px-3 py-2 text-sm ${message.role === "user" ? "bg-primary text-primary-foreground" : "bg-muted"}`}
                  >
                    {message.content}
                  </div>
                </div>
              ))}
              {chatBusy ? (
                <div className="flex items-center gap-2 text-muted-foreground text-sm">
                  <Loader2Icon className="size-4 animate-spin" /> 模型正在回答…
                </div>
              ) : null}
            </div>
            <div className="flex gap-2">
              <Textarea
                value={chatInput}
                onChange={(event) => setChatInput(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" && !event.shiftKey) {
                    event.preventDefault();
                    void sendChat();
                  }
                }}
                maxLength={4000}
                placeholder={config.enabled ? "询问当前态势…" : "请先启用并保存助手配置"}
                disabled={!config.enabled || chatBusy}
              />
              <Button
                className="self-end"
                disabled={!config.enabled || chatBusy || !chatInput.trim()}
                onClick={() => void sendChat()}
              >
                <SendIcon className="size-4" /> 发送
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex flex-row items-start justify-between gap-3">
          <div>
            <CardTitle>状态与执行记录</CardTitle>
            <CardDescription>最多保留 200 条；succeeded 只表示对应内部方法已接受，不冒充后续工具结果。</CardDescription>
          </div>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" onClick={() => void refreshRecords()}>
              <RefreshCwIcon className="size-4" /> 刷新
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                if (!window.confirm("清空助手事件与动作记录？这不会撤销已执行动作。")) return;
                void assistantApi
                  .clearRecords()
                  .then(() => setRecords([]))
                  .catch((error) => toast.error((error as Error).message));
              }}
            >
              清空记录
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>时间</TableHead>
                <TableHead>事件 / 动作</TableHead>
                <TableHead>来源</TableHead>
                <TableHead>状态</TableHead>
                <TableHead>目标 / 任务</TableHead>
                <TableHead>实际结果或摘要</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {records.map((record) => (
                <TableRow key={record.id}>
                  <TableCell className="text-muted-foreground text-xs">
                    {new Date(record.created_at).toLocaleString()}
                  </TableCell>
                  <TableCell>{record.title}</TableCell>
                  <TableCell>
                    <Badge variant="outline">{record.source}</Badge>
                  </TableCell>
                  <TableCell>
                    <Badge variant={statusVariant(record.status)}>{record.status}</Badge>
                  </TableCell>
                  <TableCell>
                    {record.target_id || "—"}
                    {record.task_id ? ` / ${record.task_id}` : ""}
                  </TableCell>
                  <TableCell className="max-w-[520px] whitespace-normal break-words text-muted-foreground text-xs">
                    {record.detail || "—"}
                  </TableCell>
                </TableRow>
              ))}
              {!records.length ? (
                <TableRow>
                  <TableCell colSpan={6} className="h-20 text-center text-muted-foreground">
                    暂无记录
                  </TableCell>
                </TableRow>
              ) : null}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
      </TabsContent>
      <TabsContent value="agents" className="mt-0">
        <AgentsPage />
      </TabsContent>
    </Tabs>
  );
}
