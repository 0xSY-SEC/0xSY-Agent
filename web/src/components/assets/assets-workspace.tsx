"use client";

import { BookOpen, FolderKanban, LayoutGrid, Loader2, Sparkles } from "lucide-react";
import * as React from "react";
import { AppLink } from "@/components/app-link";
import { AssetDataTab } from "@/components/assets/asset-data-tab";
import { AssetDictionaryTab } from "@/components/assets/asset-dictionary-tab";
import { AssetFullCollectTab } from "@/components/assets/asset-full-collect-tab";
import { PageContainer, PageHeader } from "@/components/page-chrome";
import { Button } from "@/components/ui/button";
import { useFullCollect } from "@/hooks/use-full-collect";
import type { ProjectSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

type AssetsTab = "assets" | "full_collect" | "dictionary";

const TABS: ReadonlyArray<{ value: AssetsTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { value: "assets", label: "资产", icon: LayoutGrid },
  { value: "full_collect", label: "一键收集", icon: Sparkles },
  { value: "dictionary", label: "字典", icon: BookOpen },
];

export interface AssetsWorkspaceProps {
  project: ProjectSummary;
}

/** Project-scoped assets workspace: 资产 / 一键收集 / 字典 tabs with live full-collection updates. */
export function AssetsWorkspace({ project }: AssetsWorkspaceProps) {
  const [tab, setTab] = React.useState<AssetsTab>("assets");
  const [liveTick, setLiveTick] = React.useState(0);
  const handleFullCollectUpdate = React.useCallback(() => {
    setLiveTick((value) => value + 1);
  }, []);
  const fullCollect = useFullCollect({
    projectId: project.id,
    onUpdate: handleFullCollectUpdate,
  });

  const handleStart = React.useCallback(async (targets: string[]) => fullCollect.start({ targets }), [fullCollect]);

  return (
    <PageContainer className="max-w-7xl">
      <PageHeader
        title="资产"
        description="按项目查看域名、IP、证书、接口、企业与人员等资产，执行一键收集并管理爆破字典"
        badge={
          <span
            className="inline-flex items-center gap-1 rounded-md border border-border/70 bg-muted/30 px-2 py-0.5 text-xs text-muted-foreground"
            data-testid="assets-active-project"
          >
            <FolderKanban className="size-icon" aria-hidden="true" />
            {project.name}
          </span>
        }
        actions={
          <Button asChild variant="outline" size="sm" className="h-control-sm text-xs">
            <AppLink href="/projects" data-testid="assets-switch-project-link">
              切换项目
            </AppLink>
          </Button>
        }
      />

      <div
        role="tablist"
        aria-label="资产功能"
        data-testid="assets-tabs"
        className="inline-flex w-fit max-w-full flex-wrap items-center rounded-lg border border-border/70 bg-muted/20 p-1"
      >
        {TABS.map((item) => {
          const Icon = item.icon;
          const active = tab === item.value;
          return (
            <button
              key={item.value}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(item.value)}
              data-testid={`assets-tab-${item.value}`}
              className={cn(
                "inline-flex h-control items-center gap-1.5 rounded-md px-3 text-xs font-medium transition-colors",
                active
                  ? "bg-background text-foreground shadow-sm"
                  : "text-muted-foreground hover:bg-background/60 hover:text-foreground",
              )}
            >
              <Icon className="size-icon" aria-hidden="true" />
              {item.label}
              {item.value === "full_collect" && fullCollect.active ? (
                <Loader2 className="size-icon animate-spin text-sky-500" aria-label="一键收集进行中" />
              ) : null}
              {item.value === "dictionary" ? <span className="sr-only">字典管理</span> : null}
            </button>
          );
        })}
      </div>

      {tab === "assets" ? <AssetDataTab project={project} refreshNonce={liveTick} /> : null}
      {tab === "full_collect" ? (
        <AssetFullCollectTab
          project={project}
          task={fullCollect.task}
          starting={fullCollect.starting}
          cancelling={fullCollect.cancelling}
          active={fullCollect.active}
          error={fullCollect.error}
          onStart={handleStart}
          onCancel={fullCollect.cancel}
          onClearError={fullCollect.clearError}
        />
      ) : null}
      {tab === "dictionary" ? <AssetDictionaryTab projectId={project.id} refreshNonce={liveTick} /> : null}
    </PageContainer>
  );
}
