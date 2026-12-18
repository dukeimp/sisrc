"use client";

import * as React from "react";

import {
  ArrowRightIcon,
  CheckIcon,
  ClockIcon,
  GlobeIcon,
  Loader2Icon,
  PencilIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldCheckIcon,
  ShuffleIcon,
  SquareIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { OpenVPNPanel } from "@/components/openvpn-panel";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  cancelProxyVPNProbe,
  clearProxyVPNSwitches,
  createProxyVPNSubscription,
  deleteProxyVPNNodes,
  deleteProxyVPNSubscription,
  getProxyVPN,
  getProxyVPNProbe,
  type NodeProbeResult,
  type ProbeStatus,
  type ProxyProbeResult,
  type ProxyProtocol,
  type ProxyVPNPayload,
  type ProxyVPNSubscription,
  type ProxyVPVNode,
  type RotationMode,
  type RotationStatus,
  refreshProxyVPNSubscription,
  saveProxyVPNRotation,
  selectProxyVPVNode,
  setProxyVPNEntry,
  setProxyVPNLLMRoute,
  startProxyVPNProbe,
  switchProxyVPNNext,
  testProxyVPVNode,
  toggleProxyVPNSubscription,
  updateProxyVPNSubscription,
} from "@/lib/proxyvpn-api";

interface RotationDraft {
  mode: RotationMode;
  interval_sec: number;
  request_threshold: number;
  failover_probe_interval: number;
  failover_threshold: number;
  waf_enabled: boolean;
  waf_threshold: number;
  waf_window_sec: number;
  cooldown_sec: number;
  probe_url: string;
}

const defaultRotationDraft: RotationDraft = {
  mode: "manual",
  interval_sec: 300,
  request_threshold: 50,
  failover_probe_interval: 30,
  failover_threshold: 3,
  waf_enabled: false,
  waf_threshold: 3,
  waf_window_sec: 120,
  cooldown_sec: 15,
  probe_url: "",
};

const MODE_OPTIONS: Array<{ value: Exclude<RotationMode, "manual">; label: string; description: string }> = [
  { value: "rotate", label: "时间轮换", description: "每隔固定秒数自动换一个可用节点" },
  { value: "count", label: "次数轮换", description: "经轮换入口发出 N 个目标请求后自动换节点" },
  { value: "failover", label: "防封切换", description: "命中 WAF 响应头特征或连续探测失败后自动换 IP" },
];

const REASON_LABELS: Record<string, string> = {
  manual: "手动切换",
  manual_select: "手动选择",
  rotate: "时间轮换",
  count: "次数轮换",
  failover: "故障切换",
  request_error: "请求连续失败",
  waf_challenge: "WAF 质询",
  waf_header: "WAF 拦截头",
  skip_no_usable: "跳过·无可用节点",
  start: "启动选中",
  sync: "节点同步",
};

const REFRESH_OPTIONS = [
  { value: "0", label: "关闭定时更新" },
  { value: "1800", label: "每 30 分钟" },
  { value: "3600", label: "每 1 小时" },
  { value: "21600", label: "每 6 小时" },
  { value: "43200", label: "每 12 小时" },
  { value: "86400", label: "每 24 小时" },
];

function formatTime(seconds?: number): string {
  if (!seconds) return "尚未更新";
  return new Date(seconds * 1000).toLocaleString("zh-CN", { hour12: false });
}

function protocolLabel(protocol: ProxyProtocol): string {
  switch (protocol) {
    case "socks5":
      return "SOCKS5";
    case "socks4":
      return "SOCKS4";
    case "shadowsocks":
      return "Shadowsocks";
    case "hysteria2":
      return "Hysteria2";
    case "vless":
      return "VLESS";
    case "vmess":
      return "VMess";
    case "trojan":
      return "Trojan";
    default:
      return protocol.toUpperCase();
  }
}

function reasonLabel(reason: string): string {
  if (reason.startsWith("waf_")) return REASON_LABELS.waf_header;
  return REASON_LABELS[reason] ?? reason;
}

function refreshLabel(seconds?: number): string {
  if (!seconds) return "关闭";
  const match = REFRESH_OPTIONS.find((item) => Number(item.value) === seconds);
  if (match) return match.label.replace("每 ", "");
  if (seconds % 3600 === 0) return `${seconds / 3600} 小时`;
  return `${Math.round(seconds / 60)} 分钟`;
}

function rotationDraftFromStatus(status?: RotationStatus): RotationDraft {
  if (!status) return { ...defaultRotationDraft };
  return {
    mode: status.mode ?? "manual",
    interval_sec: status.interval_sec || defaultRotationDraft.interval_sec,
    request_threshold: status.request_threshold || defaultRotationDraft.request_threshold,
    failover_probe_interval: status.failover_probe_interval || defaultRotationDraft.failover_probe_interval,
    failover_threshold: status.failover_threshold || defaultRotationDraft.failover_threshold,
    waf_enabled: Boolean(status.waf_enabled),
    waf_threshold: status.waf_threshold || defaultRotationDraft.waf_threshold,
    waf_window_sec: status.waf_window_sec || defaultRotationDraft.waf_window_sec,
    cooldown_sec: status.cooldown_sec ?? defaultRotationDraft.cooldown_sec,
    probe_url: status.probe_url ?? "",
  };
}

function validateRotationDraft(draft: RotationDraft): string {
  if (draft.interval_sec < 10 || draft.interval_sec > 86400) return "轮换间隔必须在 10 到 86400 秒之间";
  if (draft.request_threshold < 1 || draft.request_threshold > 10000) return "次数阈值必须在 1 到 10000 之间";
  if (draft.failover_probe_interval < 10 || draft.failover_probe_interval > 86400)
    return "故障探测间隔必须在 10 到 86400 秒之间";
  if (draft.failover_threshold < 1 || draft.failover_threshold > 1000) return "连续失败阈值必须在 1 到 1000 之间";
  if (draft.waf_threshold < 1 || draft.waf_threshold > 1000) return "WAF 命中阈值必须在 1 到 1000 之间";
  if (draft.waf_window_sec < 1 || draft.waf_window_sec > 86400) return "判定窗口必须在 1 到 86400 秒之间";
  if (draft.cooldown_sec < 0 || draft.cooldown_sec > 86400) return "冷却时间必须在 0 到 86400 秒之间";
  if (draft.probe_url.trim()) {
    try {
      const parsed = new URL(draft.probe_url.trim());
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:")
        return "探测 URL 必须是 http:// 或 https:// 链接";
    } catch {
      return "探测 URL 格式无效";
    }
  }
  return "";
}

export default function ProxyVPNPage() {
  const [payload, setPayload] = React.useState<ProxyVPNPayload | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");

  const [pageTab, setPageTab] = React.useState("control");
  const [modePanel, setModePanel] = React.useState<Exclude<RotationMode, "manual">>("rotate");
  const [addOpen, setAddOpen] = React.useState(false);
  const [sourceTab, setSourceTab] = React.useState("link");
  const [subscriptionName, setSubscriptionName] = React.useState("");
  const [subscriptionURL, setSubscriptionURL] = React.useState("");
  const [subscriptionContent, setSubscriptionContent] = React.useState("");
  const [subscriptionRefresh, setSubscriptionRefresh] = React.useState("0");
  const [adding, setAdding] = React.useState(false);
  const [subscriptionBusy, setSubscriptionBusy] = React.useState<string | null>(null);
  const [nodeBusy, setNodeBusy] = React.useState<string | null>(null);
  const [nodeResults, setNodeResults] = React.useState<Record<string, ProxyProbeResult>>({});
  const [nodeQuery, setNodeQuery] = React.useState("");

  const [rotation, setRotation] = React.useState<RotationDraft>(defaultRotationDraft);
  const [rotationSaving, setRotationSaving] = React.useState(false);
  const [entryBusy, setEntryBusy] = React.useState(false);
  const [llmBusy, setLlmBusy] = React.useState(false);
  const [switchBusy, setSwitchBusy] = React.useState(false);
  const rotationRef = React.useRef<RotationDraft>(defaultRotationDraft);
  const savedRotationRef = React.useRef<string>(JSON.stringify(defaultRotationDraft));
  const rotationSaveSeq = React.useRef(0);
  const [probeStatus, setProbeStatus] = React.useState<ProbeStatus | null>(null);
  const [probeBusy, setProbeBusy] = React.useState<string | null>(null);
  const probeCanceledRef = React.useRef(false);

  const [editing, setEditing] = React.useState<ProxyVPNSubscription | null>(null);
  const [editName, setEditName] = React.useState("");
  const [editURL, setEditURL] = React.useState("");
  const [editRefresh, setEditRefresh] = React.useState("0");
  const [editBusy, setEditBusy] = React.useState(false);

  const applyPayload = React.useCallback((next: ProxyVPNPayload, opts?: { syncRotation?: boolean }) => {
    setPayload(next);
    setProbeStatus(next.probe ?? null);
    if (opts?.syncRotation) {
      setModePanel(next.rotation.mode === "manual" ? "rotate" : next.rotation.mode);
      const draft = rotationDraftFromStatus(next.rotation);
      rotationRef.current = draft;
      savedRotationRef.current = JSON.stringify(draft);
      setRotation(draft);
    }
  }, []);

  const load = React.useCallback(async () => {
    setLoading(true);
    setLoadError("");
    try {
      applyPayload(await getProxyVPN(), { syncRotation: true });
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : "读取代理配置失败");
    } finally {
      setLoading(false);
    }
  }, [applyPayload]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const probeRunning = Boolean(probeStatus?.running);

  // Poll the batch-probe progress while a run is active; refresh the full
  // payload once it finishes so availability tags, ordering and the
  // "delete unavailable" action reflect the final result.
  React.useEffect(() => {
    if (!probeRunning) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      if (stopped) return;
      try {
        const status = await getProxyVPNProbe();
        if (stopped) return;
        setProbeStatus(status);
        if (status.running) {
          timer = setTimeout(tick, 1200);
          return;
        }
        if (probeCanceledRef.current) {
          probeCanceledRef.current = false;
          toast(`检测已取消：已检测 ${status.done}/${status.total} 个节点，其中可用 ${status.ok} 个`);
        } else {
          toast.success(`检测完成：可用 ${status.ok} 个 · 不可用 ${status.bad} 个`);
        }
        try {
          applyPayload(await getProxyVPN());
        } catch {
          // Keep the live result; the next manual refresh will resync.
        }
      } catch {
        // Stop polling on a network hiccup; the next manual action resyncs.
      }
    };
    timer = setTimeout(tick, 500);
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
    };
  }, [probeRunning, applyPayload]);

  async function addSubscription() {
    const isPaste = sourceTab === "paste";
    if (isPaste && !subscriptionContent.trim()) {
      toast.error("请粘贴订阅内容");
      return;
    }
    if (!isPaste && !subscriptionURL.trim()) {
      toast.error("请填写订阅 URL");
      return;
    }
    setAdding(true);
    try {
      const next = await createProxyVPNSubscription({
        name: subscriptionName.trim(),
        url: isPaste ? "" : subscriptionURL.trim(),
        content: isPaste ? subscriptionContent : undefined,
        refresh_sec: isPaste ? 0 : Number(subscriptionRefresh) || 0,
      });
      applyPayload(next);
      const failed = next.subscriptions.find((item) => item.id === next.subscription_id)?.last_error;
      if (failed) {
        toast.error(next.message || failed);
        return;
      }
      setSubscriptionName("");
      setSubscriptionURL("");
      setSubscriptionContent("");
      setSubscriptionRefresh("0");
      setAddOpen(false);
      toast.success(next.message || "订阅已导入");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "订阅添加失败");
    } finally {
      setAdding(false);
    }
  }

  async function refreshSubscription(id: string) {
    setSubscriptionBusy(id);
    try {
      const next = await refreshProxyVPNSubscription(id);
      applyPayload(next);
      const failed = next.subscriptions.find((item) => item.id === id)?.last_error;
      if (failed) toast.error(next.message || failed);
      else toast.success(next.message || "订阅已更新");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "订阅更新失败");
    } finally {
      setSubscriptionBusy(null);
    }
  }

  async function removeSubscription(id: string, name: string) {
    if (!window.confirm(`删除订阅“${name}”及其全部节点？`)) return;
    setSubscriptionBusy(id);
    try {
      const next = await deleteProxyVPNSubscription(id);
      applyPayload(next);
      toast.success(next.message || "订阅已删除");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "订阅删除失败");
    } finally {
      setSubscriptionBusy(null);
    }
  }

  async function toggleSubscription(subscription: ProxyVPNSubscription, enabled: boolean) {
    setSubscriptionBusy(subscription.id);
    try {
      const next = await toggleProxyVPNSubscription(subscription.id, enabled);
      applyPayload(next);
      toast.success(next.message || (enabled ? "订阅已启用" : "订阅已停用"));
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "订阅状态切换失败");
    } finally {
      setSubscriptionBusy(null);
    }
  }

  function openEditSubscription(subscription: ProxyVPNSubscription) {
    setEditing(subscription);
    setEditName(subscription.name);
    setEditURL(subscription.url);
    setEditRefresh(String(subscription.refresh_sec || 0));
  }

  async function saveSubscriptionEdit() {
    if (!editing) return;
    const isPaste = editing.url.startsWith("paste://");
    setEditBusy(true);
    try {
      const next = await updateProxyVPNSubscription(editing.id, {
        name: editName.trim(),
        ...(isPaste ? {} : { url: editURL.trim() }),
        refresh_sec: isPaste ? 0 : Number(editRefresh) || 0,
      });
      applyPayload(next);
      setEditing(null);
      toast.success(next.message || "订阅已更新");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "订阅编辑失败");
    } finally {
      setEditBusy(false);
    }
  }

  async function selectNode(id: string) {
    setNodeBusy(id);
    try {
      const next = await selectProxyVPVNode(id);
      applyPayload(next);
      toast.success(next.message || "已切换当前节点");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "节点选择失败");
    } finally {
      setNodeBusy(null);
    }
  }

  async function testNode(id: string) {
    setNodeBusy(id);
    try {
      const result = await testProxyVPVNode(id);
      setNodeResults((current) => ({ ...current, [id]: result }));
      if (result.ok) toast.success(`节点可用，出口 IP：${result.ip}`);
      else toast.error(result.error || "节点测试失败");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "节点测试失败");
    } finally {
      setNodeBusy(null);
    }
  }

  async function deleteNode(node: ProxyVPVNode) {
    if (!window.confirm(`删除节点“${node.name}”？重新更新或解析订阅才能恢复。`)) return;
    setNodeBusy(node.id);
    try {
      const next = await deleteProxyVPNNodes({ ids: [node.id] });
      applyPayload(next);
      toast.success(next.message || "节点已删除");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "节点删除失败");
    } finally {
      setNodeBusy(null);
    }
  }

  function patchRotation(patch: Partial<RotationDraft>): RotationDraft {
    const next = { ...rotationRef.current, ...patch };
    rotationRef.current = next;
    setRotation(next);
    return next;
  }

  // Settings apply immediately: there is no save button. Returns false (after
  // showing a toast) when validation or the request fails.
  async function commitRotation(next: RotationDraft, opts?: { silent?: boolean }): Promise<boolean> {
    const problem = validateRotationDraft(next);
    if (problem) {
      toast.error(problem);
      return false;
    }
    const serialized = JSON.stringify(next);
    rotationRef.current = next;
    setRotation(next);
    if (serialized === savedRotationRef.current) return true;
    const seq = ++rotationSaveSeq.current;
    setRotationSaving(true);
    try {
      const updated = await saveProxyVPNRotation({
        mode: next.mode,
        interval_sec: Number(next.interval_sec),
        request_threshold: Number(next.request_threshold),
        failover_probe_interval: Number(next.failover_probe_interval),
        failover_threshold: Number(next.failover_threshold),
        waf_enabled: next.waf_enabled,
        waf_threshold: Number(next.waf_threshold),
        waf_window_sec: Number(next.waf_window_sec),
        cooldown_sec: Number(next.cooldown_sec),
        probe_url: next.probe_url.trim(),
      });
      if (seq === rotationSaveSeq.current) {
        savedRotationRef.current = JSON.stringify(rotationDraftFromStatus(updated.rotation));
        applyPayload(updated);
        if (!opts?.silent) toast.success("轮换设置已生效");
      }
      return true;
    } catch (error) {
      if (seq === rotationSaveSeq.current) {
        toast.error(error instanceof Error ? error.message : "轮换设置生效失败");
      }
      return false;
    } finally {
      if (seq === rotationSaveSeq.current) setRotationSaving(false);
    }
  }

  async function toggleEntry(enabled: boolean) {
    setEntryBusy(true);
    try {
      if (enabled) {
        const saved = await commitRotation(rotationRef.current, { silent: true });
        if (!saved) return;
      }
      const next = await setProxyVPNEntry(enabled);
      applyPayload(next);
      toast.success(next.message || (enabled ? "代理开关已开启" : "代理开关已关闭"));
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "代理开关操作失败");
    } finally {
      setEntryBusy(false);
    }
  }

  async function toggleLLM(enabled: boolean) {
    setLlmBusy(true);
    try {
      if (enabled) {
        const saved = await commitRotation(rotationRef.current, { silent: true });
        if (!saved) return;
      }
      const next = await setProxyVPNLLMRoute(enabled);
      applyPayload(next);
      toast.success(next.message || (enabled ? "大模型走代理已开启" : "大模型走代理已关闭"));
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "大模型代理开关操作失败");
    } finally {
      setLlmBusy(false);
    }
  }

  async function switchNext() {
    setSwitchBusy(true);
    try {
      const next = await switchProxyVPNNext();
      applyPayload(next);
      toast.success(next.message || "已切换到下一个可用节点");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "切换节点失败");
    } finally {
      setSwitchBusy(false);
    }
  }

  async function startProbe(subscriptionId?: string) {
    setProbeBusy(subscriptionId ?? "all");
    try {
      const targetNodes = subscriptionId
        ? (payload?.nodes ?? []).filter((node) => node.subscription_id === subscriptionId)
        : (payload?.nodes ?? []);
      const count = targetNodes.length;
      if (count === 0) {
        toast.error("没有可检测的节点");
        return;
      }
      const concurrency = Math.max(32, Math.min(256, count));
      probeCanceledRef.current = false;
      const status = await startProxyVPNProbe({
        timeout: 5,
        concurrency,
        ...(subscriptionId ? { subscription_id: subscriptionId } : {}),
      });
      setProbeStatus(status);
      if (status.total === 0) toast.error("没有可检测的节点");
      else toast.success(`开始检测 ${count} 个节点（并发 ${status.concurrency || concurrency}）`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "启动节点检测失败");
    } finally {
      setProbeBusy(null);
    }
  }

  async function cancelProbe() {
    try {
      const result = await cancelProxyVPNProbe();
      if (!result.canceled) {
        toast("当前没有正在进行的检测");
        return;
      }
      probeCanceledRef.current = true;
      toast(`正在取消…已完成 ${result.done || 0} 个节点`);
      if (result.status) setProbeStatus(result.status);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "取消检测失败");
    }
  }

  const liveProbes = React.useMemo(() => {
    const map: Record<string, NodeProbeResult> = {};
    for (const result of probeStatus?.results ?? []) map[result.node_id] = result;
    return map;
  }, [probeStatus?.results]);

  const probeOf = React.useCallback(
    (node: ProxyVPVNode): NodeProbeResult | undefined => liveProbes[node.id] ?? node.probe,
    [liveProbes],
  );

  const unavailableNodes = React.useMemo(() => {
    return (payload?.nodes ?? []).filter((node) => {
      const probe = probeOf(node);
      return Boolean(probe && probe.node_id && !probe.ok);
    });
  }, [payload?.nodes, probeOf]);

  async function deleteUnavailable() {
    const count = unavailableNodes.length;
    if (count === 0) return;
    if (!window.confirm(`删除检测判定为不可用的 ${count} 个节点？当前节点若在其中会自动改选其他可用节点。`)) return;
    setProbeBusy("delete");
    try {
      const next = await deleteProxyVPNNodes({ scope: "unavailable" });
      applyPayload(next);
      toast.success(next.message || `已删除 ${count} 个不可用节点`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "删除不可用节点失败");
    } finally {
      setProbeBusy(null);
    }
  }

  async function clearSwitches() {
    if (!window.confirm("清空全部出口切换记录？此操作不可恢复。")) return;
    try {
      const next = await clearProxyVPNSwitches();
      applyPayload(next);
      toast.success(next.message || "出口切换记录已清空");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "清空记录失败");
    }
  }

  const allNodes = payload?.nodes ?? [];
  const rotationStatus: RotationStatus | undefined = payload?.rotation;
  const proxyEnabled = Boolean(rotationStatus?.entry_active);
  const llmEnabled = Boolean(rotationStatus?.llm_enabled);
  const enabledNodeCount = allNodes.filter((node) => node.enabled).length;

  const nodeName = React.useCallback(
    (id?: string): string => {
      if (!id) return "—";
      const found = allNodes.find((node) => node.id === id);
      return found ? found.name : `#${id.slice(0, 6)}`;
    },
    [allNodes],
  );

  const nodes = React.useMemo(() => {
    const query = nodeQuery.trim().toLowerCase();
    const tierOf = (node: ProxyVPVNode) => {
      if (!node.enabled) return 3;
      const probe = probeOf(node);
      if (!probe) return 1;
      return probe.ok ? 0 : 2;
    };
    return [...allNodes]
      .filter((node) => {
        if (!query) return true;
        return `${node.name} ${node.host} ${node.protocol} ${protocolLabel(node.protocol)}`
          .toLowerCase()
          .includes(query);
      })
      .sort((a, b) => {
        const ta = tierOf(a);
        const tb = tierOf(b);
        if (ta !== tb) return ta - tb;
        if (ta === 0) {
          const pa = probeOf(a)?.latency_ms ?? 0;
          const pb = probeOf(b)?.latency_ms ?? 0;
          if (pa !== pb) return pa - pb;
        }
        return a.name.localeCompare(b.name, "zh-CN");
      });
  }, [allNodes, nodeQuery, probeOf]);

  const rotationModeMeta = MODE_OPTIONS.find((item) => item.value === modePanel) ?? MODE_OPTIONS[0];
  const vpnRunning = Boolean(payload?.openvpn?.active || payload?.openvpn?.running);
  const vpnProfileName = payload?.openvpn?.profiles?.find(
    (profile) => profile.id === payload?.openvpn?.active_profile_id,
  )?.name;
  const switches = payload?.switches ?? [];
  const visibleSwitches = switches.slice(0, 120);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
            <GlobeIcon className="size-5" />
            代理 / VPN
          </h1>
          <p className="mt-1 text-muted-foreground text-sm">
            管理 SISRC 全局目标流量出口、代理订阅、节点与自动更换 IP（轮换）。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {rotationStatus?.running ? (
            <Badge variant="outline">
              <CheckIcon />
              本地监听运行中
            </Badge>
          ) : (
            <Badge variant="outline" className="text-muted-foreground">
              本地监听未运行
            </Badge>
          )}
          {rotationStatus?.listen_url && (
            <span className="font-mono text-muted-foreground text-xs">{rotationStatus.listen_url}</span>
          )}
          {vpnRunning ? (
            <Badge>
              <ShieldCheckIcon />
              {vpnProfileName ? `专线 · ${vpnProfileName}` : "专线"}
            </Badge>
          ) : proxyEnabled ? (
            <Badge>
              <ClockIcon />
              代理已开启
            </Badge>
          ) : (
            <Badge variant="secondary">直连</Badge>
          )}
          {llmEnabled && <Badge variant="secondary">大模型走代理</Badge>}
        </div>
      </div>

      {loadError && (
        <Alert variant="destructive">
          <XIcon />
          <AlertTitle>读取配置失败</AlertTitle>
          <AlertDescription className="flex flex-wrap items-center gap-3">
            <span>{loadError}</span>
            <Button variant="outline" size="sm" onClick={() => void load()}>
              重试
            </Button>
          </AlertDescription>
        </Alert>
      )}

        <Tabs value={pageTab} onValueChange={setPageTab} className="gap-4">
        <TabsList variant="line" className="w-full justify-start gap-4 border-b">
          <TabsTrigger value="openvpn" className="flex-none px-1">
            OpenVPN 专线
          </TabsTrigger>
          <TabsTrigger value="control" className="flex-none px-1">
            代理池
          </TabsTrigger>
          <TabsTrigger value="switches" className="flex-none px-1">
            出口切换记录
          </TabsTrigger>
        </TabsList>
        <TabsContent value="openvpn" className="flex flex-col gap-4 md:gap-6">
          {payload?.openvpn ? (
            <OpenVPNPanel status={payload.openvpn} onUpdated={applyPayload} />
          ) : (
            <div className="rounded-lg border border-dashed p-6 text-center text-muted-foreground text-sm">
              正在读取 OpenVPN 专线状态…
            </div>
          )}
        </TabsContent>
        <TabsContent value="control" className="flex flex-col gap-4 md:gap-6">
          {/* 代理开关 / 自动轮换 */}
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <ShuffleIcon className="size-4" />
                    代理开关与自动更换 IP
                  </CardTitle>
                  <CardDescription>
                    服务启动后自动监听本地代理入口；节点切换在监听内部瞬时完成，不改变调用方看到的代理地址。打开下方开关即走代理，关闭即直连。
                  </CardDescription>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {rotationSaving && (
                    <span className="flex items-center gap-1 text-muted-foreground text-xs">
                      <Loader2Icon className="animate-spin" />
                      正在应用…
                    </span>
                  )}
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={switchBusy || loading || !rotationStatus?.running}
                    title={rotationStatus?.running ? "跳到下一个可用节点" : "本地监听未运行"}
                    onClick={() => void switchNext()}
                  >
                    {switchBusy ? <Loader2Icon className="animate-spin" /> : <ArrowRightIcon />}
                    立即切换
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-3 md:grid-cols-2">
                <div className="flex items-start justify-between gap-4 rounded-lg border p-3">
                  <div>
                    <Label htmlFor="proxy-switch" className="text-sm">
                      代理开关
                    </Label>
                    <p className="mt-1 text-muted-foreground text-xs">
                      打开后 SISRC
                      全局目标流量经本地轮换入口出网；关闭即恢复直连。本地监听始终运行，开关只控制流量是否走它。
                    </p>
                  </div>
                  <Switch
                    id="proxy-switch"
                    checked={proxyEnabled}
                    disabled={entryBusy || loading}
                    onCheckedChange={(checked) => void toggleEntry(checked)}
                  />
                </div>
                <div className="flex items-start justify-between gap-4 rounded-lg border p-3">
                  <div>
                    <Label htmlFor="llm-switch" className="text-sm">
                      大模型走代理
                    </Label>
                    <p className="mt-1 text-muted-foreground text-xs">
                      打开后所有大模型 API 请求也经同一本地轮换入口发出；关闭则使用各 LLM 配置自身的代理或直连。
                    </p>
                  </div>
                  <Switch
                    id="llm-switch"
                    checked={llmEnabled}
                    disabled={llmBusy || loading}
                    onCheckedChange={(checked) => void toggleLLM(checked)}
                  />
                </div>
              </div>

              <div className="grid gap-3 text-sm sm:grid-cols-2">
                <div className="rounded-lg border bg-muted/20 p-3">
                  <div className="text-muted-foreground text-xs">可用节点池</div>
                  <div className="mt-1 font-medium">
                    {rotationStatus?.usable_count ?? 0} / {enabledNodeCount}
                  </div>
                  <div className="mt-1 text-muted-foreground text-xs">
                    仅 30 分钟内真实回显成功的启用节点参与轮换；池子为空时本次切换跳过并记录。
                  </div>
                </div>
                <div className="rounded-lg border bg-muted/20 p-3">
                  <div className="text-muted-foreground text-xs">请求与切换</div>
                  <div className="mt-1 font-medium">累计 {rotationStatus?.request_count ?? 0} 个请求</div>
                  <div className="mt-1 text-muted-foreground text-xs">
                    {rotation.mode === "count"
                      ? `本轮 ${rotationStatus?.request_seen ?? 0} / ${rotationStatus?.request_threshold ?? 0}`
                      : `上次切换：${formatTime(rotationStatus?.last_switch_at)}`}
                  </div>
                </div>
              </div>

              {rotationStatus?.last_error && (
                <Alert variant="destructive">
                  <XIcon />
                  <AlertTitle>最近一次轮换异常</AlertTitle>
                  <AlertDescription>{rotationStatus.last_error}</AlertDescription>
                </Alert>
              )}

              <div className="space-y-2">
                <Label>代理模式</Label>
                <div className="flex flex-wrap gap-2">
                  {MODE_OPTIONS.map((option) => (
                    <Button
                      key={option.value}
                      type="button"
                      size="sm"
                      variant={modePanel === option.value ? "default" : "outline"}
                      onClick={() => {
                        setModePanel(option.value);
                        const next = patchRotation({ mode: option.value });
                        void commitRotation(next);
                      }}
                    >
                      {option.label}
                    </Button>
                  ))}
                </div>
                <p className="text-muted-foreground text-xs">{rotationModeMeta.description}</p>
                <p className="text-muted-foreground text-xs">
                  修改模式或参数会立即生效，无需保存；是否走代理由上方「代理开关」和「大模型走代理」控制。
                </p>
              </div>

              {modePanel === "rotate" && (
                <div className="grid gap-4 md:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="rotation-interval">轮换间隔（秒）</Label>
                    <Input
                      id="rotation-interval"
                      type="number"
                      min={10}
                      max={86400}
                      value={rotation.interval_sec}
                      onChange={(event) => patchRotation({ interval_sec: Number(event.target.value) || 0 })}
                      onBlur={() => void commitRotation(rotationRef.current)}
                    />
                    <p className="text-muted-foreground text-xs">
                      范围 10–86400 秒。到达间隔后切换到下一个 30 分钟内可用的启用节点。
                    </p>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="rotation-cooldown-rotate">失败切换冷却（秒）</Label>
                    <Input
                      id="rotation-cooldown-rotate"
                      type="number"
                      min={0}
                      max={86400}
                      value={rotation.cooldown_sec}
                      onChange={(event) => patchRotation({ cooldown_sec: Number(event.target.value) || 0 })}
                      onBlur={() => void commitRotation(rotationRef.current)}
                    />
                    <p className="text-muted-foreground text-xs">
                      只限制 WAF/连续失败等被动触发的切换；时间轮换与次数轮换不受此冷却影响。
                    </p>
                  </div>
                </div>
              )}

              {modePanel === "count" && (
                <div className="grid gap-4 md:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="rotation-count">每 N 个请求换一次节点</Label>
                    <Input
                      id="rotation-count"
                      type="number"
                      min={1}
                      max={10000}
                      value={rotation.request_threshold}
                      onChange={(event) => patchRotation({ request_threshold: Number(event.target.value) || 0 })}
                      onBlur={() => void commitRotation(rotationRef.current)}
                    />
                    <p className="text-muted-foreground text-xs">
                      只统计经轮换入口发出的目标请求；SISRC 自身的出口探测与订阅拉取不计入次数。当前本轮已计数{" "}
                      {rotationStatus?.request_seen ?? 0} 次。
                    </p>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="rotation-cooldown-count">失败切换冷却（秒）</Label>
                    <Input
                      id="rotation-cooldown-count"
                      type="number"
                      min={0}
                      max={86400}
                      value={rotation.cooldown_sec}
                      onChange={(event) => patchRotation({ cooldown_sec: Number(event.target.value) || 0 })}
                      onBlur={() => void commitRotation(rotationRef.current)}
                    />
                    <p className="text-muted-foreground text-xs">
                      只限制 WAF/连续失败等被动触发的切换；次数轮换按请求预算触发。
                    </p>
                  </div>
                </div>
              )}

              {modePanel === "failover" && (
                <div className="space-y-4 rounded-lg border p-3">
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <Label htmlFor="rotation-waf" className="text-sm">
                        WAF 封禁检测
                      </Label>
                      <p className="mt-1 text-muted-foreground text-xs">
                        只认响应头里的 WAF 特征（cf-mitigated / x-waf 等）；不看 403/429/503
                        状态码，也不看响应体。命中阈值后自动换节点。
                      </p>
                    </div>
                    <Switch
                      id="rotation-waf"
                      checked={rotation.waf_enabled}
                      onCheckedChange={(checked) => {
                        const next = patchRotation({ waf_enabled: checked });
                        void commitRotation(next);
                      }}
                    />
                  </div>
                  <div className="grid gap-4 md:grid-cols-3">
                    <div className="space-y-2">
                      <Label htmlFor="rotation-waf-threshold">WAF 命中阈值（次）</Label>
                      <Input
                        id="rotation-waf-threshold"
                        type="number"
                        min={1}
                        max={1000}
                        value={rotation.waf_threshold}
                        onChange={(event) => patchRotation({ waf_threshold: Number(event.target.value) || 0 })}
                        onBlur={() => void commitRotation(rotationRef.current)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="rotation-waf-window">判定窗口（秒）</Label>
                      <Input
                        id="rotation-waf-window"
                        type="number"
                        min={1}
                        max={86400}
                        value={rotation.waf_window_sec}
                        onChange={(event) => patchRotation({ waf_window_sec: Number(event.target.value) || 0 })}
                        onBlur={() => void commitRotation(rotationRef.current)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="rotation-cooldown">切换冷却（秒）</Label>
                      <Input
                        id="rotation-cooldown"
                        type="number"
                        min={0}
                        max={86400}
                        value={rotation.cooldown_sec}
                        onChange={(event) => patchRotation({ cooldown_sec: Number(event.target.value) || 0 })}
                        onBlur={() => void commitRotation(rotationRef.current)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="rotation-probe-interval">故障探测间隔（秒）</Label>
                      <Input
                        id="rotation-probe-interval"
                        type="number"
                        min={10}
                        max={86400}
                        value={rotation.failover_probe_interval}
                        onChange={(event) =>
                          patchRotation({ failover_probe_interval: Number(event.target.value) || 0 })
                        }
                        onBlur={() => void commitRotation(rotationRef.current)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="rotation-fail-threshold">连续失败阈值（次）</Label>
                      <Input
                        id="rotation-fail-threshold"
                        type="number"
                        min={1}
                        max={1000}
                        value={rotation.failover_threshold}
                        onChange={(event) => patchRotation({ failover_threshold: Number(event.target.value) || 0 })}
                        onBlur={() => void commitRotation(rotationRef.current)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="rotation-probe-url">探测 URL（可选）</Label>
                      <Input
                        id="rotation-probe-url"
                        value={rotation.probe_url}
                        onChange={(event) => patchRotation({ probe_url: event.target.value })}
                        onBlur={() => void commitRotation(rotationRef.current)}
                        placeholder="留空使用 https://api.ipify.org?format=json"
                      />
                    </div>
                  </div>
                  {rotationStatus?.last_probe_at ? (
                    <p className="text-muted-foreground text-xs">
                      上次探测：{formatTime(rotationStatus.last_probe_at)} ·{" "}
                      {rotationStatus.last_probe_ok ? (
                        <span className="text-emerald-600 dark:text-emerald-400">正常</span>
                      ) : (
                        <span className="text-destructive">{rotationStatus.last_probe_error || "失败"}</span>
                      )}
                      {rotationStatus.last_probe_error && rotationStatus.last_probe_ok
                        ? ` · ${rotationStatus.last_probe_error}`
                        : ""}
                    </p>
                  ) : (
                    <p className="text-muted-foreground text-xs">尚未执行故障探测。</p>
                  )}
                </div>
              )}
            </CardContent>
          </Card>

          {/* 订阅列表 */}
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <CardTitle className="text-base">订阅列表</CardTitle>
                <Button size="sm" onClick={() => setAddOpen(true)}>
                  <PlusIcon />
                  添加代理订阅
                </Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              {!payload?.subscriptions.length ? (
                <p className="py-4 text-center text-muted-foreground text-sm">尚未添加订阅</p>
              ) : (
                payload.subscriptions.map((subscription) => (
                  <div key={subscription.id} className="rounded-lg border p-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-sm">{subscription.name}</span>
                          <Badge variant="secondary">{subscription.node_count} 节点</Badge>
                          {subscription.enabled ? <Badge>启用</Badge> : <Badge variant="secondary">停用</Badge>}
                          {subscription.refresh_sec ? (
                            <Badge variant="outline">
                              <ClockIcon />
                              {refreshLabel(subscription.refresh_sec)}自动更新
                            </Badge>
                          ) : null}
                        </div>
                        <p className="mt-1 break-all font-mono text-muted-foreground text-xs">{subscription.url}</p>
                        <p className="mt-1 text-muted-foreground text-xs">
                          最近更新：{formatTime(subscription.last_fetch_at)}
                        </p>
                      </div>
                      <div className="flex shrink-0 flex-wrap gap-2">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={subscriptionBusy !== null}
                          onClick={() => void toggleSubscription(subscription, !subscription.enabled)}
                        >
                          {subscription.enabled ? "停用" : "启用"}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={probeBusy !== null || probeRunning || subscription.node_count === 0}
                          onClick={() => void startProbe(subscription.id)}
                        >
                          {probeBusy === subscription.id ? (
                            <Loader2Icon className="animate-spin" />
                          ) : (
                            <ShieldCheckIcon />
                          )}
                          检测
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={subscriptionBusy !== null}
                          onClick={() => void refreshSubscription(subscription.id)}
                        >
                          {subscriptionBusy === subscription.id ? (
                            <Loader2Icon className="animate-spin" />
                          ) : (
                            <RefreshCwIcon />
                          )}
                          更新
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={subscriptionBusy !== null}
                          onClick={() => openEditSubscription(subscription)}
                        >
                          <PencilIcon />
                          编辑
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={subscriptionBusy !== null}
                          onClick={() => void removeSubscription(subscription.id, subscription.name)}
                        >
                          <Trash2Icon />
                          删除
                        </Button>
                      </div>
                    </div>
                    {subscription.last_error && (
                      <p className="mt-2 text-destructive text-xs">{subscription.last_error}</p>
                    )}
                  </div>
                ))
              )}
            </CardContent>
          </Card>

          {/* 节点管理 */}
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <CardTitle className="text-base">节点管理</CardTitle>
                  <CardDescription>
                    共 {allNodes.length} 个节点 · 可用池 {rotationStatus?.usable_count ?? 0}{" "}
                    个。节点检测逐个节点真实出网回显，与当前出口隔离，不会打断在途请求；检测后可用节点自动排到前面，不可用节点可一键删除。
                  </CardDescription>
                </div>
                <div className="flex flex-wrap gap-2">
                  {unavailableNodes.length > 0 && (
                    <Button
                      variant="destructive"
                      size="sm"
                      disabled={probeBusy !== null}
                      onClick={() => void deleteUnavailable()}
                    >
                      <Trash2Icon />
                      删除不可用（{unavailableNodes.length}）
                    </Button>
                  )}
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={probeBusy !== null || probeRunning || allNodes.length === 0}
                    onClick={() => void startProbe()}
                  >
                    {probeBusy === "all" ? <Loader2Icon className="animate-spin" /> : <PlayIcon />}
                    检测全部节点
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              {probeRunning && probeStatus && (
                <div className="space-y-2 rounded-md border p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span>
                      正在检测节点：{probeStatus.done}/{probeStatus.total}（可用 {probeStatus.ok} · 不可用{" "}
                      {probeStatus.bad}）{probeStatus.concurrency ? ` · 并发 ${probeStatus.concurrency}` : ""}
                    </span>
                    <Button variant="outline" size="sm" onClick={() => void cancelProbe()}>
                      <SquareIcon />
                      取消检测
                    </Button>
                  </div>
                  <Progress
                    value={probeStatus.total ? Math.round((probeStatus.done / probeStatus.total) * 100) : 0}
                    aria-label="节点检测进度"
                  />
                </div>
              )}
              <div className="relative max-w-md">
                <SearchIcon className="absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  aria-label="筛选节点"
                  className="pl-9"
                  value={nodeQuery}
                  onChange={(event) => setNodeQuery(event.target.value)}
                  placeholder="按名称、地址或协议筛选"
                />
              </div>
              {!allNodes.length ? (
                <p className="py-4 text-center text-muted-foreground text-sm">
                  暂无节点。添加并更新订阅后可在此检测与选择。
                </p>
              ) : (
                <div className="max-h-[36rem] overflow-auto rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>节点</TableHead>
                        <TableHead>协议</TableHead>
                        <TableHead>地址</TableHead>
                        <TableHead>可用性</TableHead>
                        <TableHead>测试 / 操作</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {nodes.map((node) => {
                        const result = nodeResults[node.id];
                        const probe = probeOf(node);
                        return (
                          <React.Fragment key={node.id}>
                            <TableRow data-state={node.active ? "selected" : undefined}>
                              <TableCell className="max-w-64 whitespace-normal">
                                <span className="font-medium">{node.name}</span>
                                {node.active && <Badge className="ml-2">当前</Badge>}
                              </TableCell>
                              <TableCell>{protocolLabel(node.protocol)}</TableCell>
                              <TableCell className="font-mono text-xs">
                                {node.host}:{node.port}
                              </TableCell>
                              <TableCell className="whitespace-normal">
                                {probe ? (
                                  probe.ok ? (
                                    <span
                                      className="inline-flex items-center gap-1 text-emerald-600 text-xs dark:text-emerald-400"
                                      title={`出口 ${probe.exit_ip || "未知"} · ${probe.latency_ms ?? 0} ms`}
                                    >
                                      <CheckIcon className="size-3" />
                                      可用 · {probe.latency_ms ?? 0} ms
                                    </span>
                                  ) : (
                                    <span className="text-destructive text-xs" title={probe.reason || "探测失败"}>
                                      不可用
                                    </span>
                                  )
                                ) : (
                                  <span className="text-muted-foreground text-xs">未检测</span>
                                )}
                              </TableCell>
                              <TableCell>
                                <div className="flex flex-wrap gap-2">
                                  <Button
                                    variant="outline"
                                    size="sm"
                                    disabled={nodeBusy !== null}
                                    onClick={() => void testNode(node.id)}
                                  >
                                    {nodeBusy === node.id ? <Loader2Icon className="animate-spin" /> : <GlobeIcon />}
                                    测试
                                  </Button>
                                  <Button
                                    size="sm"
                                    variant={node.active ? "secondary" : "default"}
                                    disabled={node.active || nodeBusy !== null || !node.enabled}
                                    onClick={() => void selectNode(node.id)}
                                  >
                                    {node.active ? "已选中" : "使用"}
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="icon-sm"
                                    disabled={nodeBusy !== null}
                                    title="删除节点"
                                    onClick={() => void deleteNode(node)}
                                  >
                                    <Trash2Icon />
                                  </Button>
                                </div>
                              </TableCell>
                            </TableRow>
                            {result && (
                              <TableRow>
                                <TableCell colSpan={5} className="whitespace-normal bg-muted/30 py-2">
                                  <span
                                    className={
                                      result.ok ? "text-emerald-600 dark:text-emerald-400" : "text-destructive"
                                    }
                                  >
                                    {result.ok
                                      ? `出口 ${result.ip} · ${result.latency_ms} ms`
                                      : `测试失败：${result.error || "未知错误"}`}
                                  </span>
                                </TableCell>
                              </TableRow>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </TableBody>
                  </Table>
                  {nodes.length === 0 && <p className="p-4 text-center text-muted-foreground text-sm">没有匹配节点</p>}
                </div>
              )}
              <p className="text-muted-foreground text-xs">
                单次检测默认 5 秒超时、并发数按节点数在 32–256 之间自动取值；检测取消后已完成的结果保留。只有 30
                分钟内真实回显成功且处于启用状态的节点会进入轮换可用池。
              </p>
            </CardContent>
          </Card>
        </TabsContent>

        {/* 出口切换记录 */}
        <TabsContent value="switches">
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <CardTitle className="text-base">出口切换记录</CardTitle>
                  <CardDescription>
                    记录每次节点切换（手动、时间轮换、次数轮换、WAF/故障切换与跳过）的原因、前后节点、目标与出口 IP。
                    {switches.length > visibleSwitches.length
                      ? ` 显示最近 ${visibleSwitches.length} 条（共 ${switches.length} 条）。`
                      : ""}
                  </CardDescription>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={switches.length === 0}
                  onClick={() => void clearSwitches()}
                >
                  <Trash2Icon />
                  清空记录
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {visibleSwitches.length === 0 ? (
                <p className="py-4 text-center text-muted-foreground text-sm">
                  暂无切换记录。节点切换（手动或自动轮换）都会在这里留痕。
                </p>
              ) : (
                <div className="max-h-[28rem] overflow-auto rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>时间</TableHead>
                        <TableHead>原因</TableHead>
                        <TableHead>节点</TableHead>
                        <TableHead>目标</TableHead>
                        <TableHead>出口 IP（上次 → 本次）</TableHead>
                        <TableHead>说明</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {visibleSwitches.map((event) => (
                        <TableRow key={event.id}>
                          <TableCell className="whitespace-nowrap font-mono text-xs">
                            {formatTime(event.time)}
                          </TableCell>
                          <TableCell>
                            <Badge variant={event.skip_no_usable ? "destructive" : "secondary"}>
                              {reasonLabel(event.reason)}
                            </Badge>
                          </TableCell>
                          <TableCell className="whitespace-normal text-xs">
                            <span className="inline-flex flex-wrap items-center gap-1">
                              {nodeName(event.from_node_id)}
                              <ArrowRightIcon className="size-3 text-muted-foreground" />
                              {nodeName(event.to_node_id)}
                            </span>
                          </TableCell>
                          <TableCell className="max-w-48 break-all font-mono text-xs">{event.host || "—"}</TableCell>
                          <TableCell className="whitespace-nowrap font-mono text-xs">
                            {event.from_exit_ip || "—"} → {event.to_exit_ip || event.exit_ip || "未验证"}
                          </TableCell>
                          <TableCell className="max-w-64 whitespace-normal text-muted-foreground text-xs">
                            {event.detail || "—"}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* 添加代理订阅 */}
      <Dialog
        open={addOpen}
        onOpenChange={(open) => {
          if (!adding) setAddOpen(open);
        }}
      >
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>添加代理订阅</DialogTitle>
            <DialogDescription>
              支持 vless://、vmess://、trojan://、ss://、hysteria2:// 链接，Base64 订阅，JSON 代理列表，以及 host:port
              与 host:port:user:pass；链接拉取最长 15 秒，内容最大 4 MiB。GitHub/GitLab 文件页会尽量转换为 Raw 地址。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="grid gap-4 md:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="subscription-name">名称（可选）</Label>
                <Input
                  id="subscription-name"
                  value={subscriptionName}
                  onChange={(event) => setSubscriptionName(event.target.value)}
                  placeholder="我的代理列表"
                />
              </div>
              {sourceTab === "link" && (
                <div className="space-y-2">
                  <Label>定时更新</Label>
                  <Select value={subscriptionRefresh} onValueChange={setSubscriptionRefresh}>
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {REFRESH_OPTIONS.map((option) => (
                        <SelectItem key={option.value} value={option.value}>
                          {option.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
            </div>
            <Tabs value={sourceTab} onValueChange={setSourceTab}>
              <TabsList>
                <TabsTrigger value="link">链接订阅</TabsTrigger>
                <TabsTrigger value="paste">粘贴导入</TabsTrigger>
              </TabsList>
              <TabsContent value="link" className="pt-3">
                <Label htmlFor="subscription-url">HTTP(S) 订阅地址</Label>
                <Input
                  id="subscription-url"
                  className="mt-2"
                  value={subscriptionURL}
                  onChange={(event) => setSubscriptionURL(event.target.value)}
                  placeholder="https://example.com/proxies.json"
                />
                <p className="mt-2 text-muted-foreground text-xs">
                  开启定时更新后，后台每分钟扫描一次到期订阅并整份替换该订阅的节点；新节点会自动抽样检测，不必手动刷新。
                </p>
              </TabsContent>
              <TabsContent value="paste" className="pt-3">
                <Label htmlFor="subscription-content">订阅原文</Label>
                <Textarea
                  id="subscription-content"
                  className="mt-2 min-h-32 font-mono text-xs"
                  value={subscriptionContent}
                  onChange={(event) => setSubscriptionContent(event.target.value)}
                  placeholder={"socks5://192.0.2.10:1080\nhttp://user:pass@192.0.2.20:8080"}
                />
              </TabsContent>
            </Tabs>
          </div>
          <DialogFooter>
            <Button disabled={adding} onClick={() => void addSubscription()}>
              {adding ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}
              {sourceTab === "link" ? "添加并更新" : "解析并导入"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 订阅编辑 */}
      <Dialog
        open={editing !== null}
        onOpenChange={(open) => {
          if (!open) setEditing(null);
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>编辑订阅</DialogTitle>
            <DialogDescription>
              修改名称、订阅地址与定时更新间隔；地址变更后需要点击「更新」重新拉取节点。粘贴型订阅不支持定时更新。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="edit-sub-name">名称</Label>
              <Input id="edit-sub-name" value={editName} onChange={(event) => setEditName(event.target.value)} />
            </div>
            {!editing?.url.startsWith("paste://") && (
              <>
                <div className="space-y-2">
                  <Label htmlFor="edit-sub-url">订阅地址</Label>
                  <Input
                    id="edit-sub-url"
                    className="font-mono text-xs"
                    value={editURL}
                    onChange={(event) => setEditURL(event.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="edit-sub-refresh">定时更新</Label>
                  <Select value={editRefresh} onValueChange={setEditRefresh}>
                    <SelectTrigger id="edit-sub-refresh" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {REFRESH_OPTIONS.map((option) => (
                        <SelectItem key={option.value} value={option.value}>
                          {option.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </>
            )}
          </div>
          <DialogFooter showCloseButton>
            <Button disabled={editBusy} onClick={() => void saveSubscriptionEdit()}>
              {editBusy ? <Loader2Icon className="animate-spin" /> : <CheckIcon />}
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
