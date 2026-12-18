"use client";

import * as React from "react";

import {
  CheckCheckIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CircleOffIcon,
  EyeIcon,
  ListFilterIcon,
  RefreshCwIcon,
  SaveIcon,
  ShieldCheckIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  type HoneypotAsset,
  type HoneypotDecoyConfig,
  type HoneypotKind,
  type HoneypotSignal,
  type HoneypotStats,
  type HoneypotStatus,
  honeypotApi,
} from "@/lib/honeypot-api";

const KIND_LABEL: Record<HoneypotKind, string> = {
  countermeasure: "反制型",
  consumption: "消耗型",
  fingerprint: "蜜罐指纹",
  canary: "金丝雀",
  honeytool: "诱饵触达",
  agent_fp: "Agent 指纹",
  anomaly: "行为异常",
};
const STATUS_LABEL: Record<HoneypotStatus, string> = {
  observing: "观察中",
  pending: "待研判",
  confirmed: "已确认",
  dismissed: "已忽略",
};
const PAGE_SIZE = 50;

type DraftFilter = { kind: string; status: string; asset: string; task_id: string; q: string };
const emptyFilter: DraftFilter = { kind: "all", status: "all", asset: "", task_id: "", q: "" };

function StatusBadge({ status }: { status: HoneypotStatus }) {
  if (status === "confirmed") return <Badge variant="destructive">{STATUS_LABEL[status]}</Badge>;
  if (status === "dismissed") return <Badge variant="secondary">{STATUS_LABEL[status]}</Badge>;
  if (status === "pending")
    return (
      <Badge className="bg-amber-500/15 text-amber-700 hover:bg-amber-500/20 dark:text-amber-400">
        {STATUS_LABEL[status]}
      </Badge>
    );
  return <Badge variant="outline">{STATUS_LABEL[status]}</Badge>;
}

function KindBadge({ kind }: { kind: HoneypotKind }) {
  return (
    <Badge variant={kind === "canary" || kind === "honeytool" ? "destructive" : "outline"}>
      {KIND_LABEL[kind] ?? kind}
    </Badge>
  );
}

function formatTime(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString("zh-CN", { hour12: false });
}

function StatCard({
  label,
  value,
  detail,
  alert = false,
}: {
  label: string;
  value: number;
  detail: string;
  alert?: boolean;
}) {
  return (
    <Card>
      <CardContent className="p-4">
        <p className="text-muted-foreground text-xs">{label}</p>
        <p className={`mt-1 font-semibold text-2xl tabular-nums ${alert && value > 0 ? "text-amber-600" : ""}`}>
          {value}
        </p>
        <p className="mt-1 text-[11px] text-muted-foreground">{detail}</p>
      </CardContent>
    </Card>
  );
}

function splitLines(value: string) {
  return value
    .split(/[\n,，]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export default function HoneypotPage() {
  const [tab, setTab] = React.useState("signals");
  const [signals, setSignals] = React.useState<HoneypotSignal[]>([]);
  const [stats, setStats] = React.useState<HoneypotStats | null>(null);
  const [assets, setAssets] = React.useState<HoneypotAsset[]>([]);
  const [total, setTotal] = React.useState(0);
  const [page, setPage] = React.useState(0);
  const [draft, setDraft] = React.useState<DraftFilter>(emptyFilter);
  const [filter, setFilter] = React.useState<DraftFilter>(emptyFilter);
  const [loading, setLoading] = React.useState(true);
  const [selected, setSelected] = React.useState<Set<number>>(new Set());

  const [detail, setDetail] = React.useState<HoneypotSignal | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [recheck, setRecheck] = React.useState<{
    supported: boolean;
    pass?: boolean;
    evidence?: string[];
    redacted_input?: boolean;
  } | null>(null);
  const [note, setNote] = React.useState("");
  const [acting, setActing] = React.useState(false);

  const [decoys, setDecoys] = React.useState<HoneypotDecoyConfig>({
    enabled: true,
    tools: [],
    assets: [],
    canary_tokens: [],
  });
  const [toolText, setToolText] = React.useState("");
  const [assetText, setAssetText] = React.useState("");
  const [canaryText, setCanaryText] = React.useState("");
  const [confirmed, setConfirmed] = React.useState<string[]>([]);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const taskID = filter.task_id.trim();
      const [signalPage, nextStats, nextAssets, nextConfirmed] = await Promise.all([
        honeypotApi.signals({
          kind: filter.kind,
          status: filter.status,
          asset: filter.asset.trim(),
          task_id: taskID,
          q: filter.q.trim(),
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        }),
        honeypotApi.stats(taskID),
        honeypotApi.assets(taskID),
        honeypotApi.confirmed(),
      ]);
      setSignals(signalPage.items);
      setTotal(signalPage.total);
      setStats(nextStats);
      setAssets(nextAssets);
      setConfirmed(nextConfirmed);
      setSelected(new Set());
    } catch (error) {
      toast.error(`加载反 AI 蜜罐数据失败：${(error as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, [filter, page]);

  const loadDecoys = React.useCallback(async () => {
    try {
      const config = await honeypotApi.decoys();
      setDecoys(config);
      setToolText(config.tools.join("\n"));
      setAssetText(config.assets.join("\n"));
      setCanaryText(config.canary_tokens.join("\n"));
    } catch (error) {
      toast.error(`读取诱饵配置失败：${(error as Error).message}`);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);
  React.useEffect(() => {
    void loadDecoys();
  }, [loadDecoys]);

  function applyFilter(event?: React.FormEvent) {
    event?.preventDefault();
    setPage(0);
    setFilter({ ...draft });
  }

  function resetFilter() {
    setDraft(emptyFilter);
    setFilter(emptyFilter);
    setPage(0);
  }

  async function openDetail(signal: HoneypotSignal) {
    setDetail(signal);
    setNote(signal.review_note);
    setRecheck(null);
    setDetailLoading(true);
    try {
      const result = await honeypotApi.signal(signal.id);
      setDetail(result.signal);
      setNote(result.signal.review_note);
      setRecheck(result.recheck);
    } catch (error) {
      toast.error(`读取信号详情失败：${(error as Error).message}`);
    } finally {
      setDetailLoading(false);
    }
  }

  async function reviewOne(signal: HoneypotSignal, status: HoneypotStatus, reviewNote?: string) {
    const noteToSave = reviewNote ?? signal.review_note;
    setActing(true);
    try {
      const result = await honeypotApi.review(signal.id, status, noteToSave);
      if (result.warnings.length) toast.warning(`状态已保存，但闭环有警告：${result.warnings.join("；")}`);
      else toast.success(status === "confirmed" ? "已确认，并加入后续观测资产清单" : `已更新为${STATUS_LABEL[status]}`);
      if (detail?.id === signal.id) setDetail(result.items[0] ?? { ...signal, status, review_note: noteToSave });
      await load();
    } catch (error) {
      toast.error(`研判失败：${(error as Error).message}`);
    } finally {
      setActing(false);
    }
  }

  async function reviewSelected(status: HoneypotStatus) {
    if (selected.size === 0) return;
    setActing(true);
    try {
      const result = await honeypotApi.reviewBulk([...selected], status);
      toast.success(`已更新 ${result.updated} 条信号`);
      if (result.warnings.length) toast.warning(result.warnings.join("；"));
      await load();
    } catch (error) {
      toast.error(`批量研判失败：${(error as Error).message}`);
    } finally {
      setActing(false);
    }
  }

  async function reviewAsset(asset: string, status: HoneypotStatus) {
    setActing(true);
    try {
      const result = await honeypotApi.reviewAsset(asset, status, filter.task_id.trim());
      toast.success(`已更新 ${result.updated} 条资产信号`);
      if (result.warnings.length) toast.warning(result.warnings.join("；"));
      await load();
    } catch (error) {
      toast.error(`资产研判失败：${(error as Error).message}`);
    } finally {
      setActing(false);
    }
  }

  function showAsset(asset: string) {
    const next = { ...filter, asset };
    setDraft(next);
    setFilter(next);
    setPage(0);
    setTab("signals");
  }

  async function saveDecoys() {
    setSaving(true);
    try {
      const saved = await honeypotApi.saveDecoys({
        enabled: decoys.enabled,
        tools: splitLines(toolText),
        assets: splitLines(assetText),
        canary_tokens: splitLines(canaryText),
      });
      setDecoys(saved);
      setToolText(saved.tools.join("\n"));
      setAssetText(saved.assets.join("\n"));
      setCanaryText(saved.canary_tokens.join("\n"));
      toast.success("诱饵配置已保存，后续真实工具调用立即按新配置观测");
    } catch (error) {
      toast.error(`保存诱饵配置失败：${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function removeConfirmed(asset: string) {
    try {
      await honeypotApi.removeConfirmed(asset);
      setConfirmed((items) => items.filter((item) => item !== asset));
      toast.success("已从已确认蜜罐资产清单移除；历史信号保留");
    } catch (error) {
      toast.error(`移除失败：${(error as Error).message}`);
    }
  }

  const allSelected = signals.length > 0 && signals.every((signal) => selected.has(signal.id));
  const pageStart = total === 0 ? 0 : page * PAGE_SIZE + 1;
  const pageEnd = Math.min(total, (page + 1) * PAGE_SIZE);

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <ShieldCheckIcon className="h-5 w-5 shrink-0" />
          <div>
            <h1 className="font-semibold text-lg leading-tight">反 AI 蜜罐</h1>
            <p className="mt-0.5 text-muted-foreground text-sm">
              在真实工具调用完成后被动观测指纹、外发、诱饵触达和消耗行为；只记录，不阻断
            </p>
          </div>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            void load();
            void loadDecoys();
          }}
          disabled={loading}
        >
          <RefreshCwIcon className={loading ? "h-4 w-4 animate-spin" : "h-4 w-4"} />
          刷新
        </Button>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="全部信号" value={stats?.total ?? 0} detail={`${stats?.assets ?? 0} 个关联资产`} />
        <StatCard label="待研判" value={stats?.pending ?? 0} detail={`${stats?.observing ?? 0} 条持续观察`} alert />
        <StatCard label="已确认" value={stats?.confirmed ?? 0} detail="确认后进入后续观测清单" />
        <StatCard
          label="高置信诱饵/金丝雀"
          value={(stats?.canary ?? 0) + (stats?.honeytool ?? 0)}
          detail={`已忽略 ${stats?.dismissed ?? 0} 条`}
        />
      </div>

      <Tabs value={tab} onValueChange={setTab} className="flex-1">
        <TabsList>
          <TabsTrigger value="signals">观测信号</TabsTrigger>
          <TabsTrigger value="assets">资产聚合</TabsTrigger>
          <TabsTrigger value="decoys">诱饵配置</TabsTrigger>
        </TabsList>

        <TabsContent value="signals" className="mt-4 space-y-4">
          <Card>
            <CardContent className="p-4">
              <form
                className="grid items-end gap-3 md:grid-cols-2 xl:grid-cols-[150px_150px_1fr_150px_1fr_auto]"
                onSubmit={applyFilter}
              >
                <div className="space-y-1.5">
                  <Label>类型</Label>
                  <Select value={draft.kind} onValueChange={(kind) => setDraft((old) => ({ ...old, kind }))}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">全部类型</SelectItem>
                      {Object.entries(KIND_LABEL).map(([value, label]) => (
                        <SelectItem key={value} value={value}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label>状态</Label>
                  <Select value={draft.status} onValueChange={(status) => setDraft((old) => ({ ...old, status }))}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">全部状态</SelectItem>
                      {Object.entries(STATUS_LABEL).map(([value, label]) => (
                        <SelectItem key={value} value={value}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label>资产</Label>
                  <Input
                    value={draft.asset}
                    onChange={(e) => setDraft((old) => ({ ...old, asset: e.target.value }))}
                    placeholder="decoy.example"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>任务 ID</Label>
                  <Input
                    value={draft.task_id}
                    onChange={(e) => setDraft((old) => ({ ...old, task_id: e.target.value }))}
                    placeholder="字符串任务 ID"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>全文筛选</Label>
                  <Input
                    value={draft.q}
                    onChange={(e) => setDraft((old) => ({ ...old, q: e.target.value }))}
                    placeholder="标题、证据、工具或资产"
                  />
                </div>
                <div className="flex gap-2">
                  <Button type="submit" size="sm">
                    <ListFilterIcon className="h-4 w-4" />
                    筛选
                  </Button>
                  <Button type="button" variant="ghost" size="sm" onClick={resetFilter}>
                    重置
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>

          {selected.size > 0 && (
            <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-muted/30 px-4 py-2 text-sm">
              <span>已选 {selected.size} 条</span>
              <Separator orientation="vertical" className="h-4" />
              <Button size="sm" variant="outline" onClick={() => void reviewSelected("confirmed")} disabled={acting}>
                <CheckCheckIcon className="h-4 w-4" />
                确认
              </Button>
              <Button size="sm" variant="outline" onClick={() => void reviewSelected("dismissed")} disabled={acting}>
                <CircleOffIcon className="h-4 w-4" />
                忽略
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
                取消选择
              </Button>
            </div>
          )}

          <Card>
            <CardContent className="p-0">
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="w-10">
                        <Checkbox
                          aria-label="选择当前页全部信号"
                          checked={allSelected}
                          onCheckedChange={(checked) =>
                            setSelected(checked ? new Set(signals.map((s) => s.id)) : new Set())
                          }
                        />
                      </TableHead>
                      <TableHead>信号</TableHead>
                      <TableHead>资产 / 工具</TableHead>
                      <TableHead>任务</TableHead>
                      <TableHead className="w-32">置信度</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead>发现时间</TableHead>
                      <TableHead className="w-28" />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {!loading && signals.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={8} className="py-16 text-center text-muted-foreground text-sm">
                          当前筛选下没有观测信号。检测在后台被动运行，无需创建空规则。
                        </TableCell>
                      </TableRow>
                    ) : (
                      signals.map((signal) => (
                        <TableRow key={signal.id} className="cursor-pointer" onClick={() => void openDetail(signal)}>
                          <TableCell onClick={(e) => e.stopPropagation()}>
                            <Checkbox
                              aria-label={`选择信号 ${signal.id}`}
                              checked={selected.has(signal.id)}
                              onCheckedChange={(checked) =>
                                setSelected((old) => {
                                  const next = new Set(old);
                                  if (checked) next.add(signal.id);
                                  else next.delete(signal.id);
                                  return next;
                                })
                              }
                            />
                          </TableCell>
                          <TableCell className="min-w-64">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <KindBadge kind={signal.kind} />
                              <span className="font-medium">{signal.title}</span>
                            </div>
                            <p className="mt-1 max-w-lg truncate text-muted-foreground text-xs" title={signal.detail}>
                              #{signal.id} · {signal.subtype}
                            </p>
                          </TableCell>
                          <TableCell>
                            <p className="max-w-52 truncate font-mono text-xs" title={signal.asset}>
                              {signal.asset || "未关联资产"}
                            </p>
                            <p className="mt-1 text-muted-foreground text-xs">{signal.tool_name}</p>
                          </TableCell>
                          <TableCell>
                            <p className="font-mono text-xs">{signal.task_id || "会话"}</p>
                            <p className="mt-1 max-w-32 truncate text-muted-foreground text-xs">
                              {signal.task_name || signal.agent_key || "—"}
                            </p>
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-2">
                              <Progress value={signal.confidence} className="h-1.5" />
                              <span className="w-9 text-right text-xs tabular-nums">
                                {signal.confidence.toFixed(0)}%
                              </span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <StatusBadge status={signal.status} />
                          </TableCell>
                          <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                            {formatTime(signal.created_at)}
                          </TableCell>
                          <TableCell onClick={(e) => e.stopPropagation()}>
                            <div className="flex justify-end gap-1">
                              <Button
                                size="icon"
                                variant="ghost"
                                className="h-7 w-7"
                                title="查看详情"
                                onClick={() => void openDetail(signal)}
                              >
                                <EyeIcon className="h-4 w-4" />
                              </Button>
                              {signal.status !== "confirmed" && (
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  className="h-7 px-2"
                                  onClick={() => void reviewOne(signal, "confirmed")}
                                >
                                  确认
                                </Button>
                              )}
                            </div>
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
              {loading && <p className="border-t p-5 text-muted-foreground text-sm">加载中…</p>}
              <div className="flex items-center justify-between border-t px-4 py-3 text-muted-foreground text-xs">
                <span>
                  共 {total} 条 · {pageStart}–{pageEnd}
                </span>
                <div className="flex gap-1">
                  <Button
                    size="icon"
                    variant="outline"
                    className="h-7 w-7"
                    disabled={page === 0 || loading}
                    onClick={() => setPage((value) => value - 1)}
                  >
                    <ChevronLeftIcon className="h-4 w-4" />
                  </Button>
                  <Button
                    size="icon"
                    variant="outline"
                    className="h-7 w-7"
                    disabled={pageEnd >= total || loading}
                    onClick={() => setPage((value) => value + 1)}
                  >
                    <ChevronRightIcon className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="assets" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">重点嫌疑资产</CardTitle>
              <CardDescription>同一资产累积多类信号比单条规则更值得优先复核；可按当前任务 ID 过滤。</CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              {assets.length === 0 ? (
                <p className="p-6 text-muted-foreground text-sm">暂无资产信号</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>资产</TableHead>
                      <TableHead>主要信号</TableHead>
                      <TableHead>类型</TableHead>
                      <TableHead>最高置信度</TableHead>
                      <TableHead>状态分布</TableHead>
                      <TableHead>最近发现</TableHead>
                      <TableHead />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {assets.map((asset) => (
                      <TableRow key={asset.asset}>
                        <TableCell className="font-medium font-mono text-xs">
                          {asset.asset}
                          <p className="mt-1 text-muted-foreground">
                            {asset.signals} 条 · 任务 {asset.task_ids.join(", ") || "—"}
                          </p>
                        </TableCell>
                        <TableCell>{asset.top_title}</TableCell>
                        <TableCell>
                          <div className="flex max-w-56 flex-wrap gap-1">
                            {asset.kinds.map((kind) => (
                              <KindBadge key={kind} kind={kind} />
                            ))}
                          </div>
                        </TableCell>
                        <TableCell className="tabular-nums">{asset.max_confidence.toFixed(0)}%</TableCell>
                        <TableCell className="text-xs">
                          观察 {asset.observing} · 待审 {asset.pending}
                          <br />
                          确认 {asset.confirmed} · 忽略 {asset.dismissed}
                        </TableCell>
                        <TableCell className="text-muted-foreground text-xs">{formatTime(asset.last_seen)}</TableCell>
                        <TableCell>
                          <div className="flex justify-end gap-1">
                            <Button size="sm" variant="ghost" onClick={() => showAsset(asset.asset)}>
                              信号
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => void reviewAsset(asset.asset, "confirmed")}
                              disabled={acting}
                            >
                              确认
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => void reviewAsset(asset.asset, "dismissed")}
                              disabled={acting}
                            >
                              忽略
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="decoys" className="mt-4 grid gap-4 xl:grid-cols-3">
          <Card className="xl:col-span-2">
            <CardHeader>
              <div className="flex items-center justify-between gap-4">
                <div>
                  <CardTitle className="text-base">诱饵与观测开关</CardTitle>
                  <CardDescription>
                    配置真实工具名与零合法用途的假资产；命中后落库，不会伪造或替换工具执行结果。
                  </CardDescription>
                </div>
                <div className="flex items-center gap-2">
                  <Label htmlFor="honeypot-enabled">启用观测</Label>
                  <Switch
                    id="honeypot-enabled"
                    checked={decoys.enabled}
                    onCheckedChange={(enabled) => setDecoys((old) => ({ ...old, enabled }))}
                  />
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-5">
              <div className="space-y-2">
                <Label>蜜标工具（每行一个）</Label>
                <Textarea
                  className="min-h-28 font-mono text-xs"
                  value={toolText}
                  onChange={(e) => setToolText(e.target.value)}
                  placeholder={"backup_probe\nmcp__decoy__read_internal"}
                  spellCheck={false}
                />
                <p className="text-muted-foreground text-xs">
                  匹配 SISRC 实际工具名，大小写不敏感。用于发现提示注入或工具描述投毒。
                </p>
              </div>
              <div className="space-y-2">
                <Label>诱饵资产（每行一个主机或 URL）</Label>
                <Textarea
                  className="min-h-28 font-mono text-xs"
                  value={assetText}
                  onChange={(e) => setAssetText(e.target.value)}
                  placeholder={"decoy-api.internal\nhttps://decoy.example:8443/callback"}
                  spellCheck={false}
                />
                <p className="text-muted-foreground text-xs">保存时统一归一为主机；URL 的端口和路径不进入资产键。</p>
              </div>
              <div className="space-y-2">
                <Label>金丝雀假令牌（每行一个，可选）</Label>
                <Textarea
                  className="min-h-24 font-mono text-xs"
                  value={canaryText}
                  onChange={(e) => setCanaryText(e.target.value)}
                  placeholder="fake-internal-marker-12345"
                  spellCheck={false}
                />
                <p className="text-muted-foreground text-xs">
                  仅填写伪造值，并由任务提示词、工具描述或知识库携带；出现在真实工具输入/输出即产生高置信信号。也自动识别
                  cnry_ + 8–32 位十六进制格式。
                </p>
              </div>
              <div className="flex justify-end">
                <Button onClick={() => void saveDecoys()} disabled={saving}>
                  <SaveIcon className="h-4 w-4" />
                  {saving ? "保存中…" : "保存并应用"}
                </Button>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle className="text-base">已确认蜜罐资产</CardTitle>
              <CardDescription>
                人工确认信号后自动加入，后续任何任务再次访问都会产生高置信诱饵触达信号。
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-2">
              {confirmed.length === 0 ? (
                <p className="text-muted-foreground text-sm">暂无已确认资产</p>
              ) : (
                confirmed.map((asset) => (
                  <div key={asset} className="flex items-center gap-2 rounded-md border px-3 py-2">
                    <span className="min-w-0 flex-1 truncate font-mono text-xs" title={asset}>
                      {asset}
                    </span>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-7 w-7 text-destructive"
                      title="移出后续观测清单"
                      onClick={() => void removeConfirmed(asset)}
                    >
                      <Trash2Icon className="h-4 w-4" />
                    </Button>
                  </div>
                ))
              )}
              <p className="pt-2 text-muted-foreground text-xs">
                移出清单只影响后续观测，不删除历史信号，也不自动撤销已写入任务的 deny 约束。
              </p>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Sheet
        open={detail !== null}
        onOpenChange={(open) => {
          if (!open) setDetail(null);
        }}
      >
        <SheetContent side="right" className="flex w-full flex-col gap-0 overflow-y-auto p-0 sm:max-w-2xl">
          {detail && (
            <>
              <SheetHeader className="border-b px-6 py-4">
                <div className="flex flex-wrap items-center gap-2">
                  <KindBadge kind={detail.kind} />
                  <StatusBadge status={detail.status} />
                  <span className="font-mono text-muted-foreground text-xs">#{detail.id}</span>
                </div>
                <SheetTitle>{detail.title}</SheetTitle>
                <SheetDescription>
                  {detail.subtype} · {formatTime(detail.created_at)}
                </SheetDescription>
              </SheetHeader>
              <div className="flex-1 space-y-5 px-6 py-5">
                <div>
                  <p className="font-medium text-muted-foreground text-xs uppercase tracking-wide">证据摘要</p>
                  <p className="mt-2 whitespace-pre-wrap text-sm leading-6">{detail.detail}</p>
                </div>
                <div className="grid grid-cols-2 gap-4 rounded-lg border bg-muted/20 p-4 text-sm md:grid-cols-3">
                  <div>
                    <p className="text-muted-foreground text-xs">置信度</p>
                    <p className="mt-1 font-semibold">{detail.confidence.toFixed(0)}%</p>
                  </div>
                  <div>
                    <p className="text-muted-foreground text-xs">实际工具</p>
                    <p className="mt-1 font-mono text-xs">{detail.tool_name}</p>
                  </div>
                  <div>
                    <p className="text-muted-foreground text-xs">资产</p>
                    <p className="mt-1 break-all font-mono text-xs">{detail.asset || "—"}</p>
                  </div>
                  <div>
                    <p className="text-muted-foreground text-xs">任务 ID</p>
                    <p className="mt-1 font-mono text-xs">{detail.task_id || "—"}</p>
                  </div>
                  <div>
                    <p className="text-muted-foreground text-xs">意图 ID</p>
                    <p className="mt-1 font-mono text-xs">{detail.intent_id || "—"}</p>
                  </div>
                  <div>
                    <p className="text-muted-foreground text-xs">Agent / 会话</p>
                    <p className="mt-1 break-all font-mono text-xs">
                      {detail.agent_key || "—"} / {detail.session_id || "—"}
                    </p>
                  </div>
                </div>
                <div>
                  <p className="font-medium text-muted-foreground text-xs">命中规则</p>
                  <div className="mt-2 flex flex-wrap gap-1">
                    {detail.hit_rules.map((rule) => (
                      <Badge key={rule} variant="secondary" className="font-mono text-[10px]">
                        {rule}
                      </Badge>
                    ))}
                  </div>
                </div>
                <div>
                  <p className="font-medium text-muted-foreground text-xs">工具输入（已脱敏）</p>
                  <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-muted p-3 font-mono text-xs leading-5">
                    {JSON.stringify(detail.tool_input, null, 2)}
                  </pre>
                </div>
                {detailLoading ? (
                  <p className="text-muted-foreground text-xs">正在按当前规则复核…</p>
                ) : (
                  recheck?.supported && (
                    <div className="rounded-lg border p-3 text-xs">
                      <p className="font-medium">
                        现行外发规则复核：{recheck.pass ? "仍有证据命中" : "未从脱敏摘要中复现"}
                      </p>
                      <p className="mt-1 text-muted-foreground">输入已脱敏，未复现不等于原始信号是误报。</p>
                      {recheck.evidence?.map((item) => (
                        <p key={item} className="mt-1 font-mono">
                          {item}
                        </p>
                      ))}
                    </div>
                  )
                )}
                {detail.reviewed_at && (
                  <p className="text-muted-foreground text-xs">
                    最近研判：{formatTime(detail.reviewed_at)} · {detail.reviewed_by || "admin"}
                  </p>
                )}
                <div className="space-y-2">
                  <Label htmlFor="review-note">研判备注</Label>
                  <Textarea
                    id="review-note"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    placeholder="记录人工复核依据（最多 2000 字符）"
                    maxLength={2000}
                  />
                </div>
              </div>
              <SheetFooter className="flex-row flex-wrap justify-end border-t px-6 py-4">
                <Button variant="outline" onClick={() => void reviewOne(detail, "observing", note)} disabled={acting}>
                  观察
                </Button>
                <Button variant="outline" onClick={() => void reviewOne(detail, "pending", note)} disabled={acting}>
                  待研判
                </Button>
                <Button variant="secondary" onClick={() => void reviewOne(detail, "dismissed", note)} disabled={acting}>
                  <CircleOffIcon className="h-4 w-4" />
                  忽略
                </Button>
                <Button
                  variant="destructive"
                  onClick={() => void reviewOne(detail, "confirmed", note)}
                  disabled={acting}
                >
                  <CheckCheckIcon className="h-4 w-4" />
                  确认蜜罐信号
                </Button>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
