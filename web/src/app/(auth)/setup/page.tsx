"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { ArrowRight, KeyRound, ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

export default function SetupPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  // 查不到初始化状态时不能默认当成"未初始化"——那样会把初始化表单摆给一个
  // 其实已经设过密码的实例，用户照着填就会覆盖掉原密码。此时关闭入口。
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "无法连接到后端服务");
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError("两次输入的密码不一致");
      return;
    }
    if (password.length < 8) {
      setError("密码长度至少 8 位");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.initPassword(password);
      auth.setToken(token);
      router.replace("/function/tasks");
    } catch (err) {
      setError(err instanceof Error ? err.message : "初始化失败");
    } finally {
      setLoading(false);
    }
  }

  if (checking) {
    return (
      <div className="auth-scene flex items-center justify-center p-6" role="status">
        <span className="size-5 animate-spin rounded-full border-2 border-violet-500/20 border-t-violet-500" />
        <span className="sr-only">正在检查初始化状态</span>
      </div>
    );
  }

  return (
    <div className="auth-scene flex items-center justify-center p-4 sm:p-8">
      <main className="auth-panel glass-panel w-full max-w-md p-6 sm:p-9">
        <div className="mb-9 flex items-center justify-between">
          <div className="flex items-center gap-3">
            {/* biome-ignore lint/performance/noImgElement: 静态导出直接使用内置品牌资源 */}
            <img src="/logo.png" alt="SISRC" width={44} height={44} className="rounded-2xl shadow-lg" />
            <div>
              <div className="font-bold text-lg">SISRC</div>
              <div className="text-[9px] text-muted-foreground tracking-[0.2em]">INTELLIGENCE OS</div>
            </div>
          </div>
          <span className="rounded-full border border-violet-500/15 bg-violet-500/8 px-2.5 py-1 text-[10px] text-violet-600 dark:text-violet-300">
            首次设置
          </span>
        </div>

        <div className="mb-7">
          <div className="mb-5 flex size-12 items-center justify-center rounded-2xl border border-violet-500/15 bg-gradient-to-br from-violet-500/12 to-fuchsia-500/10 text-violet-600 dark:text-violet-300">
            {unavailable ? <ShieldCheck className="size-5" /> : <KeyRound className="size-5" />}
          </div>
          <h1 className="font-semibold text-3xl tracking-tight">{unavailable ? "暂时无法初始化" : "创建访问密码"}</h1>
          <p className="mt-3 text-muted-foreground text-sm leading-relaxed">
            {unavailable
              ? "后端或数据库暂时不可用。为避免覆盖实例上已有的密码，初始化入口已临时关闭，请恢复服务后重试。"
              : "为管理员账户设置一个至少 8 位的登录密码，完成后即可进入控制台。"}
          </p>
        </div>

        {unavailable ? (
          <div className="flex flex-col gap-4">
            {error && (
              <p className="rounded-xl border border-destructive/15 bg-destructive/8 p-3 text-sm text-destructive">
                {error}
              </p>
            )}
            <Button type="button" size="lg" className="h-11 w-full" onClick={() => window.location.reload()}>
              重新检查
            </Button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="flex flex-col gap-5">
            <div className="space-y-2">
              <Label htmlFor="password" className="text-xs font-medium">
                新密码
              </Label>
              <Input
                id="password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="至少 8 位"
                autoFocus
                autoComplete="new-password"
                className="h-11 rounded-xl"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="confirm" className="text-xs font-medium">
                确认密码
              </Label>
              <Input
                id="confirm"
                type="password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="再次输入密码"
                autoComplete="new-password"
                className="h-11 rounded-xl"
              />
            </div>
            {error && (
              <p className="rounded-xl border border-destructive/15 bg-destructive/8 px-3 py-2.5 text-sm text-destructive">
                {error}
              </p>
            )}
            <Button type="submit" size="lg" className="h-11 w-full" disabled={loading || !password || !confirm}>
              {loading ? "保存中..." : "设置密码并登录"}
              {!loading && <ArrowRight data-icon="inline-end" />}
            </Button>
            <p className="flex items-center justify-center gap-1.5 text-center text-[10px] text-muted-foreground">
              <ShieldCheck className="size-3.5" /> 请妥善保管密码，并仅在授权范围内使用系统
            </p>
          </form>
        )}
      </main>
    </div>
  );
}
