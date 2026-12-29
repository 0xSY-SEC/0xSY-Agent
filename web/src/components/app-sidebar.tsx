"use client";

import { usePathname } from "next/navigation";
import * as React from "react";
import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { BrandMark } from "@/components/brand-mark";
import { NavMain } from "@/components/nav-main";
import { NavSessions } from "@/components/nav-sessions";
import { ProjectSwitcher } from "@/components/projects/project-switcher";
import { SidebarFooterPanel } from "@/components/sidebar-footer";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  useSidebar,
} from "@/components/ui/sidebar";
import { cwdBasename } from "@/lib/nav";

export function AppSidebar() {
  const pathname = usePathname();
  const { meta, loading, error } = useAppStore();
  const { isMobile, setOpenMobile } = useSidebar();

  const handleNavigate = React.useCallback(() => {
    if (isMobile) setOpenMobile(false);
  }, [isMobile, setOpenMobile]);

  const subline = meta
    ? [meta.version ? `v${meta.version}` : "", cwdBasename(meta.cwd)].filter(Boolean).join(" · ") || "Agent 控制台"
    : loading
      ? "正在连接…"
      : error
        ? "后端未连接"
        : "Agent 控制台";

  return (
    <Sidebar collapsible="icon" variant="inset">
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton size="lg" asChild tooltip="0xSY Agent">
              <AppLink href="/" onClick={handleNavigate} title="0xSY Agent">
                <div className="flex aspect-square size-icon-lg items-center justify-center rounded-sm bg-sidebar-primary text-sidebar-primary-foreground">
                  <BrandMark className="size-icon" />
                </div>
                <div className="grid min-w-0 flex-1 text-left text-sm leading-tight">
                  <span className="truncate font-semibold tracking-tight">0xSY Agent</span>
                  <span className="truncate text-xs text-muted-foreground">{subline}</span>
                </div>
              </AppLink>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
        <ProjectSwitcher onNavigate={handleNavigate} />
      </SidebarHeader>

      <SidebarContent className="scrollbar-thin gap-0 overflow-x-hidden">
        <NavMain pathname={pathname} onNavigate={handleNavigate} />
        <NavSessions pathname={pathname} onNavigate={handleNavigate} />
      </SidebarContent>

      <SidebarFooter>
        <SidebarFooterPanel onNavigate={handleNavigate} />
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  );
}
