"use client";

import { Search } from "lucide-react";
import { usePathname } from "next/navigation";
import * as React from "react";
import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { EngagementModeBadge } from "@/components/engagement-mode-badge";
import { ProjectBadge } from "@/components/projects/project-badge";
import { ThemeToggle } from "@/components/theme-toggle";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb";
import { Button } from "@/components/ui/button";
import { Kbd } from "@/components/ui/kbd";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { findNavItem, normalizePathname } from "@/lib/nav";

export function SiteHeader({ onOpenCommand }: { onOpenCommand: () => void }) {
  const pathname = usePathname();
  const path = normalizePathname(pathname);
  const isChat = path === "/chat";
  const navItem = findNavItem(path);
  const { sessions, activeChatSessionId, activeProject } = useAppStore();
  const activeSession = isChat && activeChatSessionId ? sessions.find((s) => s.id === activeChatSessionId) : undefined;

  const [shortcut, setShortcut] = React.useState("Ctrl K");
  React.useEffect(() => {
    const platform = typeof navigator === "undefined" ? "" : navigator.platform || navigator.userAgent;
    if (/mac|iphone|ipad|ipod/i.test(platform)) setShortcut("⌘K");
  }, []);

  return (
    <header className="glass-bar sticky top-0 z-20 flex h-14 shrink-0 items-center gap-2 border-b px-3 sm:px-4">
      <SidebarTrigger />
      <Separator orientation="vertical" className="h-icon" />
      <Breadcrumb className="min-w-0 flex-1">
        <BreadcrumbList className="flex-nowrap gap-2 sm:gap-3">
          <BreadcrumbItem className="hidden md:inline-flex">
            <BreadcrumbLink asChild>
              <AppLink href="/">0xSY Agent</AppLink>
            </BreadcrumbLink>
          </BreadcrumbItem>
          <BreadcrumbSeparator className="hidden md:block" />
          {activeSession ? (
            <>
              <BreadcrumbItem className="shrink-0">
                <BreadcrumbLink asChild>
                  <AppLink href="/chat" className="whitespace-nowrap">
                    对话
                  </AppLink>
                </BreadcrumbLink>
              </BreadcrumbItem>
              <BreadcrumbSeparator className="shrink-0" />
              <BreadcrumbItem className="min-w-0 overflow-hidden">
                <BreadcrumbPage className="max-w-[48vw] truncate sm:max-w-xs" title={activeSession.title}>
                  {activeSession.title}
                </BreadcrumbPage>
                <EngagementModeBadge mode={activeSession.engagement_mode} short className="hidden sm:inline-flex" />
              </BreadcrumbItem>
            </>
          ) : (
            <BreadcrumbItem className="min-w-0">
              <BreadcrumbPage className="truncate">{navItem?.title ?? "控制台"}</BreadcrumbPage>
            </BreadcrumbItem>
          )}
        </BreadcrumbList>
      </Breadcrumb>
      {activeProject ? (
        <AppLink
          href="/projects"
          className="inline-flex shrink-0 rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring"
          title={`当前项目：${activeProject.name}${activeProject.cwd ? ` · ${activeProject.cwd}` : ""}（点击管理项目）`}
          data-testid="site-header-project-badge"
        >
          <ProjectBadge project={activeProject} className="max-w-24 bg-card/80 sm:max-w-40" />
        </AppLink>
      ) : null}
      <div className="flex shrink-0 items-center gap-1">
        <Button
          variant="outline"
          size="sm"
          onClick={onOpenCommand}
          aria-label="打开命令面板"
          className="w-control-sm justify-center gap-2 px-0 text-muted-foreground sm:w-auto sm:justify-start sm:px-3"
        >
          <Search className="size-icon" />
          <span className="hidden text-xs sm:inline">搜索或跳转</span>
          <Kbd className="hidden sm:inline-flex">{shortcut}</Kbd>
        </Button>
        <ThemeToggle />
      </div>
    </header>
  );
}
