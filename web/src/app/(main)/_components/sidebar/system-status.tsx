"use client";

import * as React from "react";

import Link from "next/link";

import { CpuIcon, GlobeIcon, HardDriveIcon, MemoryStickIcon, PinIcon, PinOffIcon, RefreshCwIcon } from "lucide-react";

import { Progress } from "@/components/ui/progress";
import { getSystemStatus, type SystemStatus as SystemStatusData, type SystemUsage } from "@/lib/system-api";

const POLL_INTERVAL_MS = 10_000;
const EXPANDED_STORAGE_KEY = "sisrc.systemStatus.expanded";

function ResourceRow({
  label,
  usage,
  icon,
  error,
}: {
  label: string;
  usage: SystemUsage | null;
  icon: React.ReactNode;
  error?: string;
}) {
  const percent = usage ? Math.round(usage.percent) : null;
  return (
    <div className="space-y-1" title={error ?? (usage ? `${label} ${percent}%` : `${label}暂不可用`)}>
      <div className="flex items-center gap-1.5 text-[11px] text-sidebar-foreground/75">
        {icon}
        <span>{label}</span>
        <span className="ml-auto font-mono tabular-nums">{percent === null ? "—" : `${percent}%`}</span>
      </div>
      <Progress value={percent ?? 0} className={percent === null ? "opacity-35" : undefined} />
    </div>
  );
}

/** Compact live host/egress status for AppSidebar. Collapsed by default; the
 * footer only shows a pin button until the user pins/expands it. */
export function SystemStatus() {
  const [expanded, setExpanded] = React.useState(false);
  const [status, setStatus] = React.useState<SystemStatusData | null>(null);
  const [pollError, setPollError] = React.useState("");

  React.useEffect(() => {
    try {
      setExpanded(window.localStorage.getItem(EXPANDED_STORAGE_KEY) === "1");
    } catch {
      /* localStorage 不可用时保持默认收起 */
    }
  }, []);

  const toggleExpanded = () => {
    setExpanded((current) => {
      const next = !current;
      try {
        window.localStorage.setItem(EXPANDED_STORAGE_KEY, next ? "1" : "0");
      } catch {
        /* 忽略写入失败 */
      }
      return next;
    });
  };

  React.useEffect(() => {
    if (!expanded) return;
    let live = true;
    let inFlight = false;
    async function poll() {
      if (inFlight) return;
      inFlight = true;
      try {
        const next = await getSystemStatus();
        if (!live) return;
        setStatus(next);
        setPollError("");
      } catch (error) {
        if (live) setPollError(error instanceof Error ? error.message : "状态接口不可用");
      } finally {
        inFlight = false;
      }
    }
    void poll();
    const timer = window.setInterval(() => void poll(), POLL_INTERVAL_MS);
    return () => {
      live = false;
      window.clearInterval(timer);
    };
  }, [expanded]);

  const egress = status?.egress;
  const isOpenVPN = egress?.kind === "openvpn";
  const egressText = egress?.ip || (egress?.refreshing ? "检测中…" : "未测得");
  const egressParts = [egress?.country, egress?.region, egress?.city]
    .map((part) => part?.trim())
    .filter((part): part is string => Boolean(part));
  const egressGeo = egressParts.filter((part, index) => egressParts.indexOf(part) === index).join("·");
  const egressTitle =
    pollError ||
    egress?.error ||
    [isOpenVPN ? `OpenVPN 专线${egress?.label ? ` · ${egress.label}` : ""}` : null, egress?.ip, egressGeo, egress?.proxy]
      .filter(Boolean)
      .join(" · ") ||
    "点击查看代理配置";

  return (
    <div className="group-data-[collapsible=icon]:hidden">
      <button
        type="button"
        onClick={toggleExpanded}
        aria-expanded={expanded}
        aria-label={expanded ? "收起系统状态" : "展开系统状态"}
        title={expanded ? "收起系统状态" : "展开系统状态"}
        className="flex w-full items-center justify-between gap-1 rounded-xl border border-transparent px-2 py-1 text-[10px] text-sidebar-foreground/60 transition-colors hover:border-white/50 hover:bg-white/25 hover:text-sidebar-foreground dark:hover:border-white/10 dark:hover:bg-white/5"
      >
        <span>{expanded ? "收起状态" : "系统状态"}</span>
        {expanded ? <PinOffIcon className="size-3.5" /> : <PinIcon className="size-3.5" />}
      </button>
      {expanded && (
    <div
      className="mt-1.5 rounded-2xl border border-white/50 bg-white/25 p-2.5 shadow-sm dark:border-white/10 dark:bg-white/5"
      role="status"
      aria-live="polite"
      aria-label="系统状态"
    >
      <Link
        href="/system/proxyvpn"
        prefetch={false}
        className="mb-2 block min-w-0 rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-sidebar-ring"
        title={egressTitle}
      >
        <div className="flex min-w-0 items-center gap-1 text-[10px]">
          <GlobeIcon className="size-3 shrink-0 text-sidebar-foreground/70" />
          <span className="shrink-0 text-sidebar-foreground/70">出口</span>
          <span className="min-w-0 flex-1 truncate font-medium font-mono text-[10px]">{egressText}</span>
          {egressGeo && (
            <span className="max-w-[55%] shrink-0 truncate text-sidebar-foreground/65" title={egressGeo}>
              {egressGeo}
            </span>
          )}
          {egress?.refreshing ? (
            <RefreshCwIcon className="size-3 shrink-0 animate-spin text-sidebar-foreground/50" />
          ) : (
            <span className="shrink-0 rounded-sm bg-sidebar-accent px-1 py-0.5 text-[9px] text-sidebar-foreground/65">
              {isOpenVPN ? "专线" : egress?.mode === "proxy" ? "代理" : "直连"}
            </span>
          )}
        </div>
      </Link>
      {egress?.stale && <p className="mb-1 text-[10px] text-amber-600 dark:text-amber-400">显示上次成功结果</p>}
      <div className="space-y-1.5">
        <ResourceRow
          label="CPU"
          usage={status?.cpu ?? null}
          error={status?.errors?.cpu}
          icon={<CpuIcon className="size-3" />}
        />
        <ResourceRow
          label="内存"
          usage={status?.memory ?? null}
          error={status?.errors?.memory}
          icon={<MemoryStickIcon className="size-3" />}
        />
        <ResourceRow
          label="磁盘"
          usage={status?.disk ?? null}
          error={status?.errors?.disk}
          icon={<HardDriveIcon className="size-3" />}
        />
      </div>
      {pollError && (
        <p className="mt-2 truncate text-[10px] text-destructive" title={pollError}>
          状态更新失败，保留上次数据
        </p>
      )}
    </div>
      )}
    </div>
  );
}
