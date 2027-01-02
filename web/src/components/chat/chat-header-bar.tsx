"use client";

import { Braces, Crosshair, FolderGit2, Globe, Monitor, Network, ShieldCheck, Waypoints, X } from "lucide-react";
import { BLANK_BROWSER_PAGE_TITLE, normalizeBrowserPageTitle } from "@/components/browser-view-sheet";
import { EngagementModeBadge } from "@/components/engagement-mode-badge";
import { ProjectBadge } from "@/components/projects/project-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { BrowserStatus } from "@/lib/browser";
import type { ScopeBadgeSummary } from "@/lib/projects";
import type { EngagementMode, ProjectSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

export interface ChatHeaderBarProps {
  /** True on the dedicated /commander route (conversational 「指挥」 master controller). */
  commander?: boolean;
  activeProject: ProjectSummary | null;
  effectiveCwd: string;
  scopeBadge: ScopeBadgeSummary | null;
  sessionEngagementMode: EngagementMode;
  activeId: string | null;
  detailOutputSchema: Record<string, unknown> | boolean | null;
  pendingClearOutputSchema: boolean;
  outputSchemaSummary: string;
  onOpenClearOutputSchema: () => void;
  onOpenFiles: () => void;
  trafficOpen: boolean;
  onToggleTraffic: () => void;
  sitemapFloatingOpen: boolean;
  onToggleSitemap: () => void;
  currentSessionTrafficCount: number;
  onOpenBrowserView: () => void;
  browserStatus: BrowserStatus | null;
}

function BrowserStatusChip({ status, onOpen }: { status: BrowserStatus | null; onOpen: () => void }) {
  if (!status?.running) return null;
  const normalizedTitle = normalizeBrowserPageTitle(status.title);
  const placeholderTitle = Boolean(status.title && !normalizedTitle);
  const titleLabel = normalizedTitle ?? (placeholderTitle ? BLANK_BROWSER_PAGE_TITLE : "");
  let label = titleLabel || "运行中";
  if (status.url) {
    try {
      label = new URL(status.url).host || status.url;
    } catch {
      label = status.url;
    }
  }
  const tooltip = `${[titleLabel, status.url].filter(Boolean).join("\n") || "浏览器正在运行"}\n点击查看 / 接管实时画面`;
  return (
    <button
      type="button"
      onClick={onOpen}
      title={tooltip}
      data-testid="browser-status-chip"
      aria-label={`浏览器: ${label}（打开实时画面）`}
      className="inline-flex max-w-56 items-center rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
    >
      <Badge
        variant="outline"
        className="max-w-full text-2xs font-normal text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
      >
        <Globe className="size-icon shrink-0 text-sky-500" aria-hidden="true" />
        <span className="shrink-0">浏览器:</span>
        <span className="truncate font-mono">{label}</span>
      </Badge>
    </button>
  );
}

export function ChatHeaderBar({
  commander = false,
  activeProject,
  effectiveCwd,
  scopeBadge,
  sessionEngagementMode,
  activeId,
  detailOutputSchema,
  pendingClearOutputSchema,
  outputSchemaSummary,
  onOpenClearOutputSchema,
  onOpenFiles,
  trafficOpen,
  onToggleTraffic,
  sitemapFloatingOpen,
  onToggleSitemap,
  currentSessionTrafficCount,
  onOpenBrowserView,
  browserStatus,
}: ChatHeaderBarProps) {
  return (
    <div className="glass-bar flex shrink-0 items-center border-b px-4 py-2 md:px-6">
      <div className="chat-measure flex min-w-0 items-center gap-2">
        {commander ? (
          <Badge
            variant="outline"
            className="gap-1 border-amber-500/30 bg-amber-500/10 text-2xs font-normal text-amber-700 dark:text-amber-300"
            data-testid="commander-mode-badge"
          >
            <Crosshair className="size-icon" aria-hidden="true" />
            指挥
          </Badge>
        ) : null}
        <div className="hidden shrink-0 md:block">
          <ProjectBadge
            project={activeProject}
            className="max-w-36 shrink-0 bg-background/70 lg:max-w-40"
            title={effectiveCwd ? `当前对话工作目录：${effectiveCwd}` : undefined}
          />
        </div>
        {scopeBadge ? (
          <Badge
            variant="outline"
            className="max-w-44 min-w-0 shrink border-border/80 bg-background/60 text-2xs font-normal text-muted-foreground sm:max-w-48"
            title={scopeBadge.tooltip}
            data-testid="chat-scope-badge"
          >
            <ShieldCheck className="size-icon shrink-0" aria-hidden="true" />
            <span className="min-w-0 truncate">{scopeBadge.label}</span>
          </Badge>
        ) : null}
        <EngagementModeBadge mode={sessionEngagementMode} className="shrink-0" />
        {activeId && detailOutputSchema !== null && detailOutputSchema !== undefined && !pendingClearOutputSchema ? (
          <div className="inline-flex min-w-0 shrink items-center gap-1" data-testid="chat-output-schema-badge">
            <Badge
              variant="outline"
              className="max-w-28 min-w-0 shrink border-border/80 bg-background/60 text-2xs font-normal text-muted-foreground sm:max-w-48"
              title={`会话级结构化输出 Schema：${outputSchemaSummary}`}
            >
              <Braces className="size-icon shrink-0" aria-hidden="true" />
              <span className="min-w-0 truncate">结构化输出</span>
            </Badge>
            <button
              type="button"
              onClick={() => onOpenClearOutputSchema()}
              aria-label="清除结构化输出格式"
              title="清除结构化输出格式"
              data-testid="clear-output-schema-button"
              className="flex size-control-xs items-center justify-center rounded-sm text-muted-foreground outline-none transition-colors hover:bg-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
            >
              <X className="size-icon" aria-hidden="true" />
            </button>
          </div>
        ) : null}
        {effectiveCwd && !commander ? (
          <button
            type="button"
            onClick={() => onOpenFiles()}
            className="hidden h-control-xs min-w-0 shrink items-center gap-1 rounded-sm border border-border/70 bg-background/70 px-2 font-mono text-2xs font-normal text-muted-foreground outline-none hover:bg-accent/60 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring 2xl:inline-flex"
            title={`当前对话工作目录：${effectiveCwd}（点击查看文件）`}
            data-testid="chat-cwd-chip"
          >
            <FolderGit2 className="size-icon shrink-0" aria-hidden="true" />
            <span className="max-w-36 truncate lg:max-w-64">{effectiveCwd}</span>
          </button>
        ) : null}
        {commander ? null : (
          <div className="ml-auto flex shrink-0 items-center gap-2">
            <Button
              type="button"
              variant={trafficOpen ? "default" : "outline"}
              size="xs"
              onClick={() => onToggleTraffic()}
              aria-pressed={trafficOpen}
              aria-label="流量"
              title="查看当前会话实时流量"
              data-testid="toggle-chat-traffic-btn"
              className={cn("text-2xs font-normal", !trafficOpen && "text-muted-foreground hover:text-foreground")}
            >
              <Network className={cn("size-icon shrink-0", trafficOpen ? "" : "text-sky-500")} aria-hidden="true" />
              <span className="hidden xl:inline">流量</span>
              {currentSessionTrafficCount > 0 ? (
                <span
                  data-testid="chat-traffic-count-badge"
                  className={cn(
                    "inline-flex min-w-4 items-center justify-center rounded-full px-1 font-mono text-2xs leading-4 tabular-nums",
                    trafficOpen
                      ? "bg-primary-foreground/20 text-primary-foreground"
                      : "bg-sky-500/15 text-sky-700 dark:text-sky-300",
                  )}
                >
                  {currentSessionTrafficCount > 99 ? "99+" : currentSessionTrafficCount}
                </span>
              ) : null}
            </Button>
            <Button
              type="button"
              variant={sitemapFloatingOpen ? "default" : "outline"}
              size="xs"
              onClick={() => onToggleSitemap()}
              aria-pressed={sitemapFloatingOpen}
              aria-label="路径图"
              title="打开 JS URL 路径图（可拖动浮窗）"
              data-testid="sitemap-open-btn"
              className={cn(
                "text-2xs font-normal",
                !sitemapFloatingOpen && "text-muted-foreground hover:text-foreground",
              )}
            >
              <Waypoints
                className={cn("size-icon shrink-0", sitemapFloatingOpen ? "" : "text-sky-500")}
                aria-hidden="true"
              />
              <span className="hidden xl:inline">路径图</span>
            </Button>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => onOpenBrowserView()}
              title="浏览器实时画面（查看 / 人机接管）"
              aria-label="浏览器画面"
              data-testid="open-browser-view-btn"
              className="text-2xs font-normal text-muted-foreground hover:text-foreground"
            >
              <Monitor className="size-icon shrink-0 text-sky-500" aria-hidden="true" />
              <span className="hidden xl:inline">浏览器画面</span>
            </Button>
            <BrowserStatusChip status={browserStatus} onOpen={onOpenBrowserView} />
          </div>
        )}
      </div>
    </div>
  );
}
