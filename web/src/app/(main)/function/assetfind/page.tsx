"use client";

import * as React from "react";

import Link from "next/link";

import {
  DatabaseIcon,
  EyeIcon,
  Globe2Icon,
  Loader2Icon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldCheckIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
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
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import AssetsPage from "../assets/page";
import AssetSyncPage from "../sync/page";
import {
  type AssetFindItem,
  type AssetFindJob,
  type AssetFindProvider,
  type AssetFindTaskOption,
  createAssetFindJob,
  createAssetFindTask,
  deleteAssetFindJob,
  getAssetFindItems,
  getAssetFindJob,
  getAssetFindProviders,
  importAssetFindItems,
  listAssetFindJobs,
  listAssetFindTaskOptions,
} from "@/lib/assetfind-api";
import { cn } from "@/lib/utils";

const kindLabels = { root_domain: "根域名", subdomain: "子域名", ip: "IP", web: "Web" } as const;
const statusLabels = {
  queued: "等待运行",
  running: "运行中",
  completed: "已完成",
  failed: "失败",
  interrupted: "已中断",
} as const;
const phaseLabels: Record<string, string> = {
  queued: "等待调度",
  providers: "查询提供商",
  dns: "收集 DNS 证据",
  web: "受限 Web 探测",
  completed: "完成",
  failed: "失败",
  interrupted: "服务重启后中断",
};

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

function activeJob(job?: AssetFindJob) {
  return job?.status === "queued" || job?.status === "running";
}

function itemObservationSummary(item: AssetFindItem) {
  if (item.kind === "web") return `HTTP ${String(item.http?.status_code ?? "—")}`;
  if (Array.isArray(item.dns?.addresses) && item.dns.addresses.length > 0) return `${item.dns.addresses.length} 个地址`;
  if (item.kind === "ip") return "DNS 关联";
  return "—";
}

function EvidenceDialog({ item, onClose }: { item: AssetFindItem | null; onClose: () => void }) {
  return (
    <Dialog open={item !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[85dvh] sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>证据详情</DialogTitle>
          <DialogDescription>
            {item ? `${kindLabels[item.kind]} · ${item.value}` : "发现结果的原始结构化证据"}
          </DialogDescription>
        </DialogHeader>
        {item && (
          <div className="space-y-4 overflow-y-auto pr-1">
            <div className="flex flex-wrap gap-2">
              {item.providers.map((provider) => (
                <Badge key={provider} variant="outline">
                  {provider}
                </Badge>
              ))}
              {item.imported_at && <Badge variant="secondary">已入库 · 资产 ID {item.asset_id}</Badge>}
            </div>
            <div>
              <h3 className="mb-2 font-medium">DNS 证据</h3>
              <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded-lg bg-muted p-3 text-xs">
                {JSON.stringify(item.dns ?? {}, null, 2)}
              </pre>
            </div>
            <div>
              <h3 className="mb-2 font-medium">HTTP/HTTPS 证据</h3>
              <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded-lg bg-muted p-3 text-xs">
                {JSON.stringify(item.http ?? {}, null, 2)}
              </pre>
            </div>
            <div>
              <h3 className="mb-2 font-medium">来源与观测记录</h3>
              <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-lg bg-muted p-3 text-xs">
                {JSON.stringify(item.evidence, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

export default function AssetFindPage() {
  const [providers, setProviders] = React.useState<AssetFindProvider[]>([]);
  const [providerMessage, setProviderMessage] = React.useState("");
  const [jobs, setJobs] = React.useState<AssetFindJob[]>([]);
  const [selectedJobID, setSelectedJobID] = React.useState("");
  const [items, setItems] = React.useState<AssetFindItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [creating, setCreating] = React.useState(false);
  const [name, setName] = React.useState("");
  const [targets, setTargets] = React.useState("");
  const [kindFilter, setKindFilter] = React.useState("all");
  const [providerFilter, setProviderFilter] = React.useState("all");
  const [query, setQuery] = React.useState("");
  const [importedFilter, setImportedFilter] = React.useState("all");
  const [selectedItems, setSelectedItems] = React.useState<Set<number>>(new Set());
  const [evidenceItem, setEvidenceItem] = React.useState<AssetFindItem | null>(null);
  const [mutating, setMutating] = React.useState(false);
  const [taskDialogOpen, setTaskDialogOpen] = React.useState(false);
  const [taskMode, setTaskMode] = React.useState<"new" | "existing">("new");
  const [taskOptions, setTaskOptions] = React.useState<AssetFindTaskOption[]>([]);
  const [existingTaskID, setExistingTaskID] = React.useState("");
  const [taskName, setTaskName] = React.useState("");
  const [taskGoal, setTaskGoal] = React.useState("");
  const [authorizationScopes, setAuthorizationScopes] = React.useState("");
  const [authorizationConfirmed, setAuthorizationConfirmed] = React.useState(false);
  const [createdTaskID, setCreatedTaskID] = React.useState("");

  const selectedJob = jobs.find((job) => job.id === selectedJobID);
  const selectedJobStatus = selectedJob?.status;

  const loadJobs = React.useCallback(async () => {
    const response = await listAssetFindJobs();
    setJobs(response.jobs);
    setSelectedJobID((current) => {
      if (current && response.jobs.some((job) => job.id === current)) return current;
      return response.jobs[0]?.id ?? "";
    });
  }, []);

  const initialize = React.useCallback(async () => {
    setLoading(true);
    try {
      const [providerResponse, jobResponse] = await Promise.all([getAssetFindProviders(), listAssetFindJobs()]);
      setProviders(providerResponse.providers);
      setProviderMessage(providerResponse.message);
      setJobs(jobResponse.jobs);
      setSelectedJobID(jobResponse.jobs[0]?.id ?? "");
    } catch (error) {
      toast.error(`加载资产发现失败：${errorMessage(error)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void initialize();
  }, [initialize]);

  const refreshSelected = React.useCallback(async () => {
    if (!selectedJobID) {
      setItems([]);
      return;
    }
    try {
      const [job, result] = await Promise.all([getAssetFindJob(selectedJobID), getAssetFindItems(selectedJobID)]);
      setItems(result.items);
      setJobs((current) => current.map((candidate) => (candidate.id === job.id ? job : candidate)));
    } catch (error) {
      toast.error(`刷新任务失败：${errorMessage(error)}`);
    }
  }, [selectedJobID]);

  React.useEffect(() => {
    setSelectedItems(new Set());
    setEvidenceItem(null);
    void refreshSelected();
    if (selectedJobStatus !== "queued" && selectedJobStatus !== "running") return;
    const interval = window.setInterval(() => void refreshSelected(), 1600);
    return () => window.clearInterval(interval);
  }, [refreshSelected, selectedJobStatus]);

  const filteredItems = React.useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    return items.filter((item) => {
      if (kindFilter !== "all" && item.kind !== kindFilter) return false;
      if (providerFilter !== "all" && !item.providers.includes(providerFilter)) return false;
      if (importedFilter === "yes" && !item.imported_at) return false;
      if (importedFilter === "no" && item.imported_at) return false;
      if (normalizedQuery && !`${item.value} ${JSON.stringify(item.evidence)}`.toLowerCase().includes(normalizedQuery))
        return false;
      return true;
    });
  }, [items, kindFilter, providerFilter, query, importedFilter]);

  // 系统已配置并启用的提供商：自动全部调用，不再由用户手动勾选。
  const readyProviders = React.useMemo(
    () => providers.filter((provider) => provider.configured && provider.enabled).map((provider) => provider.id),
    [providers],
  );

  const submitJob = async () => {
    if (!targets.trim()) {
      toast.error("请输入目标");
      return;
    }
    if (readyProviders.length === 0) {
      toast.error("尚未配置并启用任何网络空间搜索引擎，请先在系统设置中配置");
      return;
    }
    setCreating(true);
    try {
      const job = await createAssetFindJob({
        name,
        targets: targets.split(/\n|，|,/),
        providers: readyProviders,
      });
      toast.success("发现任务已创建并持久化");
      setSelectedJobID(job.id);
      await loadJobs();
    } catch (error) {
      toast.error(`创建失败：${errorMessage(error)}`);
    } finally {
      setCreating(false);
    }
  };

  const removeJob = async () => {
    if (!selectedJobID) return;
    try {
      await deleteAssetFindJob(selectedJobID);
      toast.success("任务及其发现证据已删除；已入库资产不受影响");
      setSelectedJobID("");
      setItems([]);
      await loadJobs();
    } catch (error) {
      toast.error(`删除失败：${errorMessage(error)}`);
    }
  };

  const importSelected = async () => {
    if (!selectedJobID || selectedItems.size === 0) return;
    setMutating(true);
    try {
      const response = await importAssetFindItems(selectedJobID, Array.from(selectedItems));
      toast.success(`已去重入库 ${response.imported} 条结果`);
      setSelectedItems(new Set());
      await refreshSelected();
    } catch (error) {
      toast.error(`入库失败：${errorMessage(error)}`);
    } finally {
      setMutating(false);
    }
  };

  const openTaskDialog = () => {
    if (!selectedJob) return;
    setTaskDialogOpen(true);
    setAuthorizationConfirmed(false);
    setCreatedTaskID("");
    setAuthorizationScopes(selectedJob.targets.join("\n"));
    setTaskName(`授权测试 · ${selectedJob.name}`);
    void listAssetFindTaskOptions()
      .then(setTaskOptions)
      .catch((error: unknown) => toast.error(`读取现有任务失败：${errorMessage(error)}`));
  };

  const submitTask = async () => {
    if (!selectedJobID || selectedItems.size === 0 || !authorizationConfirmed) return;
    if (taskMode === "existing" && !existingTaskID) {
      toast.error("请选择要加入的现有任务");
      return;
    }
    setMutating(true);
    try {
      const response = await createAssetFindTask(selectedJobID, {
        item_ids: Array.from(selectedItems),
        task_id: taskMode === "existing" ? Number(existingTaskID) : undefined,
        name: taskName,
        goal: taskGoal,
        authorization_confirmed: authorizationConfirmed,
        authorization_scopes: authorizationScopes.split("\n").filter((line) => line.trim()),
      });
      setCreatedTaskID(response.task_id);
      toast.success(response.created ? "授权测试任务已创建" : "选择资产已加入现有任务范围");
      await refreshSelected();
    } catch (error) {
      toast.error(`操作失败：${errorMessage(error)}`);
    } finally {
      setMutating(false);
    }
  };

  const allFilteredSelected = filteredItems.length > 0 && filteredItems.every((item) => selectedItems.has(item.id));
  const providerFilters = Array.from(new Set(items.flatMap((item) => item.providers))).sort();
  const progress =
    selectedJob && selectedJob.total > 0 ? Math.min(100, Math.round((selectedJob.done / selectedJob.total) * 100)) : 0;

  return (
    <Tabs defaultValue="discover" className="gap-0">
      <div className="border-b px-6 pt-4">
        <TabsList variant="line">
          <TabsTrigger value="discover">资产发现</TabsTrigger>
          <TabsTrigger value="assets">资产</TabsTrigger>
          <TabsTrigger value="sync">资产同步</TabsTrigger>
        </TabsList>
      </div>
      <TabsContent value="discover" className="mt-0">
        <div className="space-y-6 p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-2xl">
            <Globe2Icon className="size-6" /> 资产发现
          </h1>
          <p className="mt-1 max-w-3xl text-muted-foreground text-sm">
            使用现有 8 个网络空间提供商进行被动子域名发现，补充 DNS 证据，并只对发现域名执行标准 80/443 HTTP/HTTPS
            首页探测。不执行端口扫描或子域爆破。
          </p>
        </div>
        <Button variant="outline" onClick={() => void initialize()} disabled={loading}>
          <RefreshCwIcon className={cn(loading && "animate-spin")} /> 刷新
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>新建发现</CardTitle>
          <CardDescription>
            每行一个根域名，最多 10 个。提供商未配置时任务仍可持久化，但不会伪造查询结果。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {providerMessage && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-amber-700 text-sm dark:text-amber-400">
              {providerMessage}{" "}
              <Link className="underline" href="/system/cyberspace-search">
                前往配置
              </Link>
            </div>
          )}
          <div className="grid gap-4 lg:grid-cols-[1fr_2fr]">
            <div className="space-y-2">
              <Label htmlFor="assetfind-name">任务名称（可选）</Label>
              <Input
                id="assetfind-name"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="本月外部资产盘点"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="assetfind-targets">目标根域名</Label>
              <Textarea
                id="assetfind-targets"
                value={targets}
                onChange={(event) => setTargets(event.target.value)}
                placeholder={"example.com\nexample.org"}
                rows={3}
              />
            </div>
          </div>
          <Button onClick={() => void submitJob()} disabled={creating || !targets.trim() || readyProviders.length === 0}>
            {creating ? <Loader2Icon className="animate-spin" /> : <PlusIcon />} 开始被动发现
          </Button>
        </CardContent>
      </Card>

      <div className="grid gap-6 xl:grid-cols-[320px_1fr]">
        <Card className="min-w-0">
          <CardHeader>
            <CardTitle>发现任务</CardTitle>
            <CardDescription>进度与结果均保存在 PostgreSQL</CardDescription>
          </CardHeader>
          <CardContent>
            {jobs.length === 0 ? (
              <p className="py-8 text-center text-muted-foreground text-sm">尚无发现任务</p>
            ) : (
              <div className="space-y-2">
                {jobs.map((job) => (
                  <button
                    type="button"
                    key={job.id}
                    onClick={() => setSelectedJobID(job.id)}
                    className={cn(
                      "w-full rounded-lg border p-3 text-left transition-colors hover:bg-muted/50",
                      selectedJobID === job.id && "border-primary bg-primary/5",
                    )}
                  >
                    <span className="flex items-center justify-between gap-2">
                      <span className="truncate font-medium text-sm">{job.name}</span>
                      <Badge variant="outline">{statusLabels[job.status]}</Badge>
                    </span>
                    <span className="mt-1 block truncate text-muted-foreground text-xs">{job.targets.join("、")}</span>
                    <span className="mt-2 flex justify-between text-muted-foreground text-xs">
                      <span>{job.item_count} 条结果</span>
                      <span>
                        {job.done}/{job.total}
                      </span>
                    </span>
                  </button>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="min-w-0">
          <CardHeader>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <CardTitle>{selectedJob?.name ?? "任务进度与结果"}</CardTitle>
                <CardDescription>
                  {selectedJob
                    ? `${phaseLabels[selectedJob.phase] ?? selectedJob.phase} · ${selectedJob.item_count} 条去重结果`
                    : "选择左侧任务"}
                </CardDescription>
              </div>
              {selectedJob && (
                <AlertDialog>
                  <AlertDialogTrigger asChild>
                    <Button variant="ghost" size="sm">
                      <Trash2Icon /> 删除任务
                    </Button>
                  </AlertDialogTrigger>
                  <AlertDialogContent>
                    <AlertDialogHeader>
                      <AlertDialogTitle>删除发现任务？</AlertDialogTitle>
                      <AlertDialogDescription>
                        将删除任务进度和未入库证据，已入库资产及已创建的测试任务不会删除。
                      </AlertDialogDescription>
                    </AlertDialogHeader>
                    <AlertDialogFooter>
                      <AlertDialogCancel>取消</AlertDialogCancel>
                      <AlertDialogAction onClick={() => void removeJob()}>确认删除</AlertDialogAction>
                    </AlertDialogFooter>
                  </AlertDialogContent>
                </AlertDialog>
              )}
            </div>
          </CardHeader>
          <CardContent className="space-y-5">
            {selectedJob ? (
              <>
                <div>
                  <div className="mb-2 flex justify-between text-sm">
                    <span>{statusLabels[selectedJob.status]}</span>
                    <span>{progress}%</span>
                  </div>
                  <Progress value={progress} />
                  {selectedJob.last_error && <p className="mt-2 text-destructive text-sm">{selectedJob.last_error}</p>}
                  {selectedJob.warnings.length > 0 && (
                    <details className="mt-3 rounded-lg border p-3 text-xs">
                      <summary className="cursor-pointer">运行提示（{selectedJob.warnings.length}）</summary>
                      <ul className="mt-2 max-h-32 space-y-1 overflow-auto text-muted-foreground">
                        {selectedJob.warnings.map((warning) => (
                          <li key={warning}>{warning}</li>
                        ))}
                      </ul>
                    </details>
                  )}
                </div>

                <div className="grid gap-2 md:grid-cols-2 2xl:grid-cols-4">
                  <Select value={kindFilter} onValueChange={setKindFilter}>
                    <SelectTrigger aria-label="结果类型">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">全部类型</SelectItem>
                      {Object.entries(kindLabels).map(([value, label]) => (
                        <SelectItem key={value} value={value}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Select value={providerFilter} onValueChange={setProviderFilter}>
                    <SelectTrigger aria-label="来源筛选">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">全部来源</SelectItem>
                      {providerFilters.map((provider) => (
                        <SelectItem key={provider} value={provider}>
                          {provider}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Select value={importedFilter} onValueChange={setImportedFilter}>
                    <SelectTrigger aria-label="入库状态">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">全部入库状态</SelectItem>
                      <SelectItem value="no">未入库</SelectItem>
                      <SelectItem value="yes">已入库</SelectItem>
                    </SelectContent>
                  </Select>
                  <div className="relative">
                    <SearchIcon className="absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
                    <Input
                      className="pl-8"
                      value={query}
                      onChange={(event) => setQuery(event.target.value)}
                      placeholder="筛选结果或证据"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void importSelected()}
                    disabled={mutating || selectedItems.size === 0}
                  >
                    <DatabaseIcon /> 选择入库（{selectedItems.size}）
                  </Button>
                  <Button size="sm" onClick={openTaskDialog} disabled={mutating || selectedItems.size === 0}>
                    <ShieldCheckIcon /> 授权后创建/加入测试任务
                  </Button>
                </div>

                <div className="overflow-x-auto rounded-lg border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-10">
                          <Checkbox
                            checked={allFilteredSelected}
                            onCheckedChange={() =>
                              setSelectedItems(
                                allFilteredSelected ? new Set() : new Set(filteredItems.map((item) => item.id)),
                              )
                            }
                          />
                        </TableHead>
                        <TableHead>类型</TableHead>
                        <TableHead>结果</TableHead>
                        <TableHead>来源</TableHead>
                        <TableHead>DNS / HTTP</TableHead>
                        <TableHead>状态</TableHead>
                        <TableHead className="w-16">证据</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredItems.length === 0 ? (
                        <TableRow>
                          <TableCell colSpan={7} className="h-28 text-center text-muted-foreground">
                            {activeJob(selectedJob) ? "任务运行中，结果将逐条出现" : "没有匹配结果"}
                          </TableCell>
                        </TableRow>
                      ) : (
                        filteredItems.map((item) => {
                          return (
                            <TableRow key={item.id}>
                              <TableCell>
                                <Checkbox
                                  checked={selectedItems.has(item.id)}
                                  onCheckedChange={() =>
                                    setSelectedItems((current) => {
                                      const next = new Set(current);
                                      if (next.has(item.id)) next.delete(item.id);
                                      else next.add(item.id);
                                      return next;
                                    })
                                  }
                                />
                              </TableCell>
                              <TableCell>
                                <Badge variant="outline">{kindLabels[item.kind]}</Badge>
                              </TableCell>
                              <TableCell className="max-w-80 break-all font-mono text-xs">{item.value}</TableCell>
                              <TableCell className="max-w-40">
                                <span className="line-clamp-2 text-xs">{item.providers.join("、") || "输入目标"}</span>
                              </TableCell>
                              <TableCell className="text-xs">{itemObservationSummary(item)}</TableCell>
                              <TableCell>
                                {item.imported_at ? (
                                  <Badge variant="secondary">已入库</Badge>
                                ) : (
                                  <span className="text-muted-foreground text-xs">未入库</span>
                                )}
                              </TableCell>
                              <TableCell>
                                <Button
                                  variant="ghost"
                                  size="icon-sm"
                                  aria-label={`查看 ${item.value} 证据`}
                                  onClick={() => setEvidenceItem(item)}
                                >
                                  <EyeIcon />
                                </Button>
                              </TableCell>
                            </TableRow>
                          );
                        })
                      )}
                    </TableBody>
                  </Table>
                </div>
                <p className="text-muted-foreground text-xs">
                  显示 {filteredItems.length} / {items.length} 条。单任务 API 最多返回 500 条；域名 DNS 上限 100，Web
                  探测上限 40 个域名。
                </p>
              </>
            ) : (
              <p className="py-16 text-center text-muted-foreground">创建或选择一个发现任务后查看进度、结果和证据。</p>
            )}
          </CardContent>
        </Card>
      </div>

      <EvidenceDialog item={evidenceItem} onClose={() => setEvidenceItem(null)} />

      <Dialog open={taskDialogOpen} onOpenChange={setTaskDialogOpen}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>明确授权后创建测试任务</DialogTitle>
            <DialogDescription>
              将先对所选 {selectedItems.size}{" "}
              条结果去重入库，再创建新测试任务或加入现有任务范围。此操作不会自动启动端口扫描。
            </DialogDescription>
          </DialogHeader>
          {createdTaskID ? (
            <div className="space-y-4 rounded-lg border border-emerald-500/40 bg-emerald-500/5 p-4">
              <p className="font-medium text-emerald-700 dark:text-emerald-400">操作完成，任务 ID：{createdTaskID}</p>
              <Button asChild>
                <Link href={`/function/tasks/detail?id=${encodeURIComponent(createdTaskID)}`}>打开测试任务</Link>
              </Button>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-2">
                <Button
                  type="button"
                  variant={taskMode === "new" ? "default" : "outline"}
                  onClick={() => setTaskMode("new")}
                >
                  创建新任务
                </Button>
                <Button
                  type="button"
                  variant={taskMode === "existing" ? "default" : "outline"}
                  onClick={() => setTaskMode("existing")}
                >
                  加入现有任务
                </Button>
              </div>
              {taskMode === "new" ? (
                <>
                  <div className="space-y-2">
                    <Label htmlFor="assetfind-task-name">测试任务名称</Label>
                    <Input
                      id="assetfind-task-name"
                      value={taskName}
                      onChange={(event) => setTaskName(event.target.value)}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="assetfind-task-goal">测试目标</Label>
                    <Textarea
                      id="assetfind-task-goal"
                      value={taskGoal}
                      onChange={(event) => setTaskGoal(event.target.value)}
                      placeholder="仅测试明确授权的资产范围"
                      rows={2}
                    />
                  </div>
                </>
              ) : (
                <div className="space-y-2">
                  <Label>现有任务</Label>
                  <Select value={existingTaskID} onValueChange={setExistingTaskID}>
                    <SelectTrigger>
                      <SelectValue placeholder="选择任务" />
                    </SelectTrigger>
                    <SelectContent>
                      {taskOptions.map((task) => (
                        <SelectItem key={task.id} value={task.id}>
                          {task.name || task.description} · {task.status}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
              <div className="space-y-2">
                <Label htmlFor="assetfind-scopes">确认的授权范围（每行域名、IP 或 CIDR）</Label>
                <Textarea
                  id="assetfind-scopes"
                  value={authorizationScopes}
                  onChange={(event) => setAuthorizationScopes(event.target.value)}
                  rows={4}
                />
                <p className="text-muted-foreground text-xs">所选 IP、根域名及其子域名的根范围会由后端补充并去重。</p>
              </div>
              <label
                htmlFor="assetfind-authorization-confirmed"
                className="flex cursor-pointer items-start gap-3 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3"
              >
                <Checkbox
                  id="assetfind-authorization-confirmed"
                  checked={authorizationConfirmed}
                  onCheckedChange={(checked) => setAuthorizationConfirmed(checked === true)}
                />
                <span className="text-sm">
                  我确认已获得对上述范围及所选资产进行测试的明确授权，并承担本次操作责任。
                </span>
              </label>
            </div>
          )}
          <DialogFooter>
            {!createdTaskID && (
              <Button
                onClick={() => void submitTask()}
                disabled={mutating || !authorizationConfirmed || selectedItems.size === 0}
              >
                {mutating ? <Loader2Icon className="animate-spin" /> : <ShieldCheckIcon />}确认授权并执行
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
        </div>
      </TabsContent>
      <TabsContent value="assets" className="mt-0">
        <AssetsPage />
      </TabsContent>
      <TabsContent value="sync" className="mt-0">
        <AssetSyncPage />
      </TabsContent>
    </Tabs>
  );
}
