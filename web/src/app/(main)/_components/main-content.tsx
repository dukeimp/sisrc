"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";
import { UpdateBadge } from "./update-badge";

// 任务详情页保持原样：它自带头部/Tabs 与内边距，这里不再叠加全局头部和 padding。
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // 静态导出开了 trailingSlash，列表页自身的 pathname 是 "/function/tasks/"，
  // 先去掉尾斜杠再判前缀，否则列表页会被误判成详情页而丢掉全局头部。
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const [version, setVersion] = useState("");

  useEffect(() => {
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, []);

  if (isFullBleed(pathname)) {
    return <>{children}</>;
  }

  return (
    <>
      <header
        className={cn(
          "z-40 shrink-0 px-3 pt-3 md:px-5 md:pt-4",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0",
        )}
      >
        <div className="glass-toolbar flex h-14 items-center justify-between gap-3 px-2.5 sm:px-4">
          <div className="flex min-w-0 items-center gap-1.5 sm:gap-3">
            <SidebarTrigger className="shrink-0" />
            <Separator
              orientation="vertical"
              className="data-[orientation=vertical]:h-5 data-[orientation=vertical]:self-center"
            />
            <SearchDialog />
          </div>
          <div className="flex shrink-0 items-center gap-1 sm:gap-2">
            {version && (
              <span className="mr-1 hidden items-center gap-2 rounded-full border border-white/50 bg-white/35 px-3 py-1.5 font-medium text-muted-foreground text-xs tabular-nums shadow-sm xl:flex dark:border-white/10 dark:bg-white/5">
                <span className="size-1.5 rounded-full bg-emerald-500 shadow-[0_0_8px_oklch(0.7_0.17_155_/_65%)]" />
                {APP_CONFIG.name} · v{version}
              </span>
            )}
            <UpdateBadge />
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      <div className="main-content-body min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0 xl:p-8 xl:has-data-[content-padding=false]:p-0">
        {children}
      </div>
    </>
  );
}
