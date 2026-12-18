"use client";

import * as React from "react";

import {
  Loader2Icon,
  PencilIcon,
  PlayIcon,
  PlusIcon,
  SaveIcon,
  ShieldAlertIcon,
  SquareIcon,
  Trash2Icon,
  UploadIcon,
  UsersIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import {
  createOpenVPNProfile,
  deleteOpenVPNAccount,
  deleteOpenVPNProfile,
  type OpenVPNAccount,
  type OpenVPNProfile,
  type OpenVPNStatus,
  type ProxyVPNPayload,
  saveOpenVPNAccount,
  startOpenVPNAccount,
  stopOpenVPN,
} from "@/lib/proxyvpn-api";
import { cn } from "@/lib/utils";

const MAX_PROFILE_BYTES = 1024 * 1024;

type BusyAction =
  | "upload"
  | "save-account"
  | "stop"
  | `delete-profile:${string}`
  | `start:${string}`
  | `delete-account:${string}`
  | null;

function isIPv4(value: string): boolean {
  const parts = value.split(".");
  return (
    parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255)
  );
}

function isIPAddress(value: string): boolean {
  const host = value.startsWith("[") && value.endsWith("]") ? value.slice(1, -1) : value;
  return isIPv4(host) || host.includes(":");
}

function needsCAOnlyWarning(content: string): boolean {
  let hasServerIdentityCheck = false;
  let hasIPRemote = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    if (/^verify-x509-name(?:\s|$)/i.test(line)) hasServerIdentityCheck = true;
    const remote = line.match(/^remote\s+(\S+)/i)?.[1];
    if (remote && isIPAddress(remote)) hasIPRemote = true;
  }

  return hasIPRemote && !hasServerIdentityCheck;
}

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

export function OpenVPNPanel({
  status,
  onUpdated,
}: {
  status: OpenVPNStatus;
  onUpdated: (payload: ProxyVPNPayload) => void;
}) {
  const profiles = status.profiles;
  let initialProfileId = "";
  if (status.active_profile_id) initialProfileId = status.active_profile_id;
  else if (profiles.length > 0) initialProfileId = profiles[0].id;
  const [selectedProfileId, setSelectedProfileId] = React.useState(initialProfileId);
  const [profileDialogOpen, setProfileDialogOpen] = React.useState(false);
  const [accountDialogOpen, setAccountDialogOpen] = React.useState(false);
  const [uploadName, setUploadName] = React.useState("");
  const [uploadContent, setUploadContent] = React.useState<string | undefined>(undefined);
  const [uploadFileName, setUploadFileName] = React.useState("");
  const [uploadAllowNoServerIdentity, setUploadAllowNoServerIdentity] = React.useState(false);
  const [uploadCAOnlyWarning, setUploadCAOnlyWarning] = React.useState(false);
  const [editingAccount, setEditingAccount] = React.useState<OpenVPNAccount | null>(null);
  const [accountUsername, setAccountUsername] = React.useState("");
  const [accountPassword, setAccountPassword] = React.useState("");
  const [busy, setBusy] = React.useState<BusyAction>(null);
  const fileInputRef = React.useRef<HTMLInputElement>(null);

  const isBusy = busy !== null;
  const selectedProfile: OpenVPNProfile | undefined =
    profiles.find((profile) => profile.id === selectedProfileId) ?? profiles[0];
  const accounts = selectedProfile?.accounts ?? [];
  // Keep a stop/reset action available for a persisted active selection even
  // when the tunnel has just exited and running has already become false.
  const isActive = status.active || status.running || Boolean(status.active_profile_id && status.active_account_id);
  const activeProfile = profiles.find((profile) => profile.id === status.active_profile_id);
  const activeAccount = activeProfile?.accounts.find((account) => account.id === status.active_account_id);

  React.useEffect(() => {
    if (profiles.length === 0) {
      if (selectedProfileId) setSelectedProfileId("");
      return;
    }
    if (profiles.some((profile) => profile.id === selectedProfileId)) return;
    setSelectedProfileId(status.active_profile_id ? status.active_profile_id : profiles[0].id);
  }, [profiles, selectedProfileId, status.active_profile_id]);

  function clearUploadDraft() {
    setUploadName("");
    setUploadContent(undefined);
    setUploadFileName("");
    setUploadAllowNoServerIdentity(false);
    setUploadCAOnlyWarning(false);
    if (fileInputRef.current) fileInputRef.current.value = "";
  }

  function openProfileDialog() {
    clearUploadDraft();
    setProfileDialogOpen(true);
  }

  function openAccountDialog(account?: OpenVPNAccount) {
    setEditingAccount(account ?? null);
    setAccountUsername(account?.username ?? "");
    setAccountPassword("");
    setAccountDialogOpen(true);
  }

  async function handleFile(event: React.ChangeEvent<HTMLInputElement>) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    if (!file) return;

    if (!file.name.toLowerCase().endsWith(".ovpn")) {
      input.value = "";
      toast.error("只接受 .ovpn 配置文件");
      return;
    }
    if (file.size > MAX_PROFILE_BYTES) {
      input.value = "";
      toast.error("配置文件不能超过 1 MiB");
      return;
    }

    setBusy("upload");
    try {
      const text = await file.text();
      if (!text.trim()) throw new Error("配置文件不能为空");
      if (new Blob([text]).size > MAX_PROFILE_BYTES) throw new Error("配置文件不能超过 1 MiB");

      const warning = needsCAOnlyWarning(text);
      setUploadName(file.name.slice(0, -".ovpn".length));
      setUploadContent(text);
      setUploadFileName(file.name);
      setUploadCAOnlyWarning(warning);
      if (warning) setUploadAllowNoServerIdentity(true);
      toast.success("已读取 OpenVPN 配置文件");
    } catch (error) {
      input.value = "";
      toast.error(errorMessage(error, "读取 OpenVPN 配置文件失败"));
    } finally {
      setBusy(null);
    }
  }

  async function handleUpload() {
    if (!uploadName.trim()) {
      toast.error("请填写专线名称");
      return;
    }
    if (uploadContent === undefined) {
      toast.error("请选择 .ovpn 配置文件");
      return;
    }
    setBusy("upload");
    try {
      const previousIds = new Set(profiles.map((profile) => profile.id));
      const next = await createOpenVPNProfile({
        name: uploadName.trim(),
        content: uploadContent,
        allow_no_server_identity: uploadAllowNoServerIdentity,
      });
      onUpdated(next);
      const created = next.openvpn.profiles.find((profile) => !previousIds.has(profile.id));
      if (created) setSelectedProfileId(created.id);
      clearUploadDraft();
      setProfileDialogOpen(false);
      toast.success(next.message || "专线配置已保存");
    } catch (error) {
      toast.error(errorMessage(error, "专线配置保存失败"));
    } finally {
      setBusy(null);
    }
  }

  async function handleSaveAccount() {
    if (!selectedProfile) return;
    if (!accountUsername.trim()) {
      toast.error("请填写用户名");
      return;
    }
    setBusy("save-account");
    try {
      const next = await saveOpenVPNAccount(selectedProfile.id, {
        ...(editingAccount ? { account_id: editingAccount.id } : {}),
        username: accountUsername.trim(),
        ...(accountPassword ? { password: accountPassword } : {}),
      });
      onUpdated(next);
      setAccountDialogOpen(false);
      setEditingAccount(null);
      setAccountPassword("");
      toast.success(next.message || "账号已保存");
    } catch (error) {
      toast.error(errorMessage(error, "账号保存失败"));
    } finally {
      setBusy(null);
    }
  }

  async function handleStart(profileId: string, accountId: string) {
    setBusy(`start:${accountId}`);
    try {
      const next = await startOpenVPNAccount(profileId, accountId);
      onUpdated(next);
      setSelectedProfileId(profileId);
      toast.success(next.message || "专线已启用，平台流量已切换到该账号");
    } catch (error) {
      toast.error(errorMessage(error, "专线启用失败"));
    } finally {
      setBusy(null);
    }
  }

  async function handleStop() {
    setBusy("stop");
    try {
      const next = await stopOpenVPN();
      onUpdated(next);
      toast.success(next.message || "专线已停用，已恢复此前的平台出口");
    } catch (error) {
      toast.error(errorMessage(error, "专线停用失败"));
    } finally {
      setBusy(null);
    }
  }

  async function handleDeleteProfile(profile: OpenVPNProfile) {
    if (!window.confirm(`确定删除专线“${profile.name}”及其全部账号？如正在运行将同时停止代理。`)) return;
    setBusy(`delete-profile:${profile.id}`);
    try {
      const next = await deleteOpenVPNProfile(profile.id);
      onUpdated(next);
      if (editingAccount && profile.accounts.some((account) => account.id === editingAccount.id)) {
        setAccountDialogOpen(false);
        setEditingAccount(null);
      }
      toast.success(next.message || "专线配置已删除");
    } catch (error) {
      toast.error(errorMessage(error, "专线配置删除失败"));
    } finally {
      setBusy(null);
    }
  }

  async function handleDeleteAccount(account: OpenVPNAccount) {
    if (!selectedProfile) return;
    if (!window.confirm(`确定删除账号“${account.username || "未命名"}”？如该账号正在运行将同时停止代理。`)) return;
    setBusy(`delete-account:${account.id}`);
    try {
      const next = await deleteOpenVPNAccount(selectedProfile.id, account.id);
      onUpdated(next);
      if (editingAccount?.id === account.id) {
        setAccountDialogOpen(false);
        setEditingAccount(null);
      }
      toast.success(next.message || "账号已删除");
    } catch (error) {
      toast.error(errorMessage(error, "账号删除失败"));
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              OpenVPN 专线
              {isActive && <Badge>运行中</Badge>}
              {!isActive && profiles.length > 0 && <Badge variant="secondary">已配置 {profiles.length}</Badge>}
              {!isActive && profiles.length === 0 && <Badge variant="outline">未配置</Badge>}
              {!status.available && <Badge variant="destructive">当前平台不可用</Badge>}
            </CardTitle>
            <CardDescription>
              配置文件只需上传一次；在专线列表中管理账号，启用账号后平台流量走对应出口。
            </CardDescription>
          </div>
          {isActive && (
            <div className="flex flex-wrap items-center gap-2">
              <Button type="button" variant="outline" disabled={isBusy} onClick={() => void handleStop()}>
                {busy === "stop" ? <Loader2Icon className="animate-spin" /> : <SquareIcon />}
                停止专线
              </Button>
            </div>
          )}
        </div>
        {isActive && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border bg-muted/20 px-3 py-2 text-xs">
            <span className="font-medium">当前出口</span>
            <span>{activeProfile?.name ?? "OpenVPN 专线"}</span>
            {activeAccount && <span className="text-muted-foreground">账号：{activeAccount.username}</span>}
            {status.listen_url && <code className="text-muted-foreground">{status.listen_url}</code>}
          </div>
        )}
      </CardHeader>
      <CardContent className="space-y-5">
        {!status.available && (
          <Alert variant="destructive">
            <ShieldAlertIcon />
            <AlertTitle>OpenVPN 不可用</AlertTitle>
            <AlertDescription>当前运行环境不支持平台内 OpenVPN 拨号，仍可查看或删除已有配置。</AlertDescription>
          </Alert>
        )}

        {status.last_error && (
          <Alert variant="destructive">
            <ShieldAlertIcon />
            <AlertTitle>最近一次连接错误</AlertTitle>
            <AlertDescription>{status.last_error}</AlertDescription>
          </Alert>
        )}

        <section className="space-y-3" aria-label="专线节点列表">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-medium text-sm">专线节点</div>
              <p className="text-muted-foreground text-xs">选择一条专线查看和管理账号。</p>
            </div>
            <Button type="button" variant="outline" disabled={isBusy} onClick={openProfileDialog}>
              <PlusIcon />
              新增专线
            </Button>
          </div>

          {profiles.length === 0 ? (
            <button
              type="button"
              className="flex w-full flex-col items-center gap-2 rounded-lg border border-dashed px-4 py-8 text-center transition-colors hover:bg-muted/30"
              disabled={isBusy}
              onClick={openProfileDialog}
            >
              <UploadIcon className="text-muted-foreground" />
              <span className="font-medium text-sm">添加第一条 OpenVPN 专线</span>
              <span className="text-muted-foreground text-xs">点击后上传 .ovpn 配置文件</span>
            </button>
          ) : (
            <div className="space-y-2">
              {profiles.map((profile) => {
                const selected = selectedProfile?.id === profile.id;
                const running = isActive && status.active_profile_id === profile.id;
                return (
                  <div
                    key={profile.id}
                    className={cn(
                      "flex flex-wrap items-center gap-3 rounded-lg border px-3 py-3 transition-colors",
                      selected ? "border-primary/50 bg-primary/5" : "bg-background hover:bg-muted/20",
                    )}
                  >
                    <button
                      type="button"
                      className="min-w-0 flex-1 text-left"
                      onClick={() => setSelectedProfileId(profile.id)}
                      aria-pressed={selected}
                    >
                      <span className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-sm">{profile.name}</span>
                        {running && <Badge>当前专线</Badge>}
                        {selected && !running && <Badge variant="secondary">已选择</Badge>}
                      </span>
                      <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-muted-foreground text-xs">
                        <code className="text-foreground">{profile.remote}</code>
                        <span className="inline-flex items-center gap-1">
                          <UsersIcon className="size-3" />
                          {profile.accounts.length} 个账号
                        </span>
                        {profile.allow_no_server_identity && <span>仅校验 CA</span>}
                        {profile.legacy_no_tls_auth && <span>无 tls-auth</span>}
                        {profile.legacy_cbc && <span>AES-CBC</span>}
                      </span>
                    </button>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="text-destructive hover:text-destructive"
                      disabled={isBusy}
                      onClick={() => void handleDeleteProfile(profile)}
                    >
                      {busy === `delete-profile:${profile.id}` ? (
                        <Loader2Icon className="animate-spin" />
                      ) : (
                        <Trash2Icon />
                      )}
                      删除
                    </Button>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {selectedProfile && (
          <section className="space-y-3 border-t pt-4" aria-label="专线账号列表">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="truncate font-medium text-sm">账号管理 · {selectedProfile.name}</div>
                <p className="text-muted-foreground text-xs">启用账号即切换出口；当前账号可直接停止。</p>
              </div>
              <Button type="button" variant="outline" disabled={isBusy} onClick={() => openAccountDialog()}>
                <PlusIcon />
                添加账号
              </Button>
            </div>

            {accounts.length === 0 ? (
              <button
                type="button"
                className="w-full rounded-lg border border-dashed px-3 py-6 text-muted-foreground text-xs hover:bg-muted/30"
                disabled={isBusy}
                onClick={() => openAccountDialog()}
              >
                尚未保存账号，点击添加用户名和密码
              </button>
            ) : (
              <div className="space-y-2">
                {accounts.map((account) => {
                  const isCurrent =
                    isActive &&
                    status.active_profile_id === selectedProfile.id &&
                    status.active_account_id === account.id;
                  const isStarting = busy === `start:${account.id}`;
                  const isDeleting = busy === `delete-account:${account.id}`;
                  return (
                    <div
                      key={account.id}
                      className={cn(
                        "flex flex-wrap items-center justify-between gap-3 rounded-lg border px-3 py-2.5",
                        isCurrent && "border-primary/50 bg-primary/5",
                      )}
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate font-medium text-sm">{account.username}</span>
                          {isCurrent && <Badge>当前启用</Badge>}
                          {account.has_password ? (
                            <Badge variant="secondary">已保存密码</Badge>
                          ) : (
                            <Badge variant="outline">未保存密码</Badge>
                          )}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {isCurrent ? (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={isBusy}
                            onClick={() => void handleStop()}
                          >
                            {busy === "stop" ? <Loader2Icon className="animate-spin" /> : <SquareIcon />}
                            停止
                          </Button>
                        ) : (
                          <Button
                            type="button"
                            size="sm"
                            disabled={isBusy || !status.available}
                            onClick={() => void handleStart(selectedProfile.id, account.id)}
                          >
                            {isStarting ? <Loader2Icon className="animate-spin" /> : <PlayIcon />}
                            启用
                          </Button>
                        )}
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={isBusy}
                          onClick={() => openAccountDialog(account)}
                        >
                          <PencilIcon />
                          编辑
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="destructive"
                          disabled={isBusy}
                          onClick={() => void handleDeleteAccount(account)}
                        >
                          {isDeleting ? <Loader2Icon className="animate-spin" /> : <Trash2Icon />}
                          删除
                        </Button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        )}
      </CardContent>

      <Dialog
        open={profileDialogOpen}
        onOpenChange={(open) => {
          if (!isBusy) setProfileDialogOpen(open);
        }}
      >
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>新增 OpenVPN 专线</DialogTitle>
            <DialogDescription>上传一次 .ovpn 配置文件，保存后即可在专线列表中管理账号。</DialogDescription>
          </DialogHeader>
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="openvpn-profile">配置文件（.ovpn，最大 1 MiB）</Label>
              <Input
                ref={fileInputRef}
                id="openvpn-profile"
                type="file"
                accept=".ovpn"
                disabled={isBusy}
                onChange={(event) => void handleFile(event)}
              />
              <p className="text-muted-foreground text-xs">
                {uploadFileName ? `已选择 ${uploadFileName}` : "请选择文本格式的 OpenVPN 配置文件。"}
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="openvpn-name">专线名称</Label>
              <Input
                id="openvpn-name"
                value={uploadName}
                placeholder="例如：分公司专线"
                disabled={isBusy}
                onChange={(event) => setUploadName(event.target.value)}
              />
            </div>
          </div>
          <div className="flex items-start gap-3 rounded-lg border p-3">
            <Checkbox
              id="openvpn-allow-no-server-identity"
              checked={uploadAllowNoServerIdentity}
              disabled={isBusy}
              onCheckedChange={(checked) => setUploadAllowNoServerIdentity(checked === true)}
            />
            <div className="space-y-1">
              <Label htmlFor="openvpn-allow-no-server-identity" className="leading-snug">
                允许仅校验 CA 证书链（不匹配服务器名称）
              </Label>
              <p className="text-muted-foreground text-xs">
                仅在配置没有 verify-x509-name 且远端使用 IP 时考虑启用；这会降低服务器身份校验强度。
              </p>
            </div>
          </div>
          {uploadCAOnlyWarning && (
            <Alert className="border-amber-500/50 bg-amber-500/5">
              <ShieldAlertIcon className="text-amber-600" />
              <AlertTitle>仅校验 CA 链</AlertTitle>
              <AlertDescription>
                当前配置未设置 verify-x509-name 且 remote 使用 IP，已自动选择仅校验 CA 证书链。请确认专线和 CA 均可信。
              </AlertDescription>
            </Alert>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={isBusy} onClick={() => setProfileDialogOpen(false)}>
              取消
            </Button>
            <Button type="button" disabled={isBusy} onClick={() => void handleUpload()}>
              {busy === "upload" ? <Loader2Icon className="animate-spin" /> : <UploadIcon />}
              保存专线
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={accountDialogOpen}
        onOpenChange={(open) => {
          if (!isBusy) setAccountDialogOpen(open);
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{editingAccount ? "编辑账号" : "添加账号"}</DialogTitle>
            <DialogDescription>
              {selectedProfile ? `账号将保存到专线“${selectedProfile.name}”。` : "请先选择一条专线。"}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="openvpn-account-username">用户名</Label>
              <Input
                id="openvpn-account-username"
                value={accountUsername}
                placeholder="请输入用户名"
                autoComplete="username"
                disabled={isBusy}
                onChange={(event) => setAccountUsername(event.target.value)}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="openvpn-account-password">密码</Label>
              <Input
                id="openvpn-account-password"
                type="password"
                value={accountPassword}
                placeholder={editingAccount?.has_password ? "已保存密码，留空则保留" : "请输入密码"}
                autoComplete="new-password"
                disabled={isBusy}
                onChange={(event) => setAccountPassword(event.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={isBusy} onClick={() => setAccountDialogOpen(false)}>
              取消
            </Button>
            <Button type="button" disabled={isBusy || !selectedProfile} onClick={() => void handleSaveAccount()}>
              {busy === "save-account" ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
              保存账号
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
