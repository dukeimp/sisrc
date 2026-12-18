"use client";

import Link from "next/link";

import { useShallow } from "zustand/react/shallow";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { NavMain } from "./nav-main";
import { SystemStatus } from "./system-status";

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const { sidebarVariant, sidebarCollapsible, isSynced } = usePreferencesStore(
    useShallow((s) => ({
      sidebarVariant: s.sidebarVariant,
      sidebarCollapsible: s.sidebarCollapsible,
      isSynced: s.isSynced,
    })),
  );

  const variant = isSynced ? sidebarVariant : props.variant;
  const collapsible = isSynced ? sidebarCollapsible : props.collapsible;

  return (
    <Sidebar {...props} variant={variant} collapsible={collapsible}>
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild size="lg" className="h-14 rounded-2xl px-2 hover:bg-transparent">
              <Link prefetch={false} href="/function/tasks" aria-label="SISRC 首页">
                <span className="flex size-10 shrink-0 items-center justify-center rounded-2xl border border-white/60 bg-white/45 shadow-sm group-data-[collapsible=icon]:size-8 dark:border-white/10 dark:bg-white/5">
                  {/* biome-ignore lint/performance/noImgElement: 静态导出直接使用内置品牌资源 */}
                  <img
                    src="/logo.png"
                    alt=""
                    width={32}
                    height={32}
                    className="shrink-0 rounded-xl group-data-[collapsible=icon]:size-6"
                  />
                </span>
                <span className="flex min-w-0 flex-col group-data-[collapsible=icon]:hidden">
                  <span className="bg-gradient-to-r from-violet-600 via-fuchsia-500 to-sky-500 bg-clip-text font-bold text-lg text-transparent tracking-tight">
                    {APP_CONFIG.name}
                  </span>
                  <span className="font-medium text-[8px] text-muted-foreground tracking-[0.2em]">INTELLIGENCE OS</span>
                </span>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        <NavMain items={sidebarItems} />
        {/* <NavDocuments items={data.documents} /> */}
        {/* <NavSecondary items={data.navSecondary} className="mt-auto" /> */}
      </SidebarContent>
      <SidebarFooter>
        <SystemStatus />
      </SidebarFooter>
    </Sidebar>
  );
}
