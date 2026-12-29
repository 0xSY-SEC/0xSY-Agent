"use client";

import { Download, Loader2, Pause, Play, Search, Trash2 } from "lucide-react";
import {
  isProjectFilterAll,
  isUnassignedFilter,
  PROJECT_FILTER_ACTIVE,
  ProjectFilter,
  resolveProjectFilterId,
} from "@/components/projects/project-filter";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  formatTrafficOwnerLabel,
  TRAFFIC_RECENT_LIMIT,
  TRAFFIC_SOURCE_FILTER_OPTIONS,
  type TrafficSourceFilter,
  trafficHarDownloadUrl,
} from "@/lib/traffic";
import { cn } from "@/lib/utils";
import { VULN_CATEGORIES } from "@/lib/vulns";

export type TrafficStatusFilter = "all" | "2xx" | "3xx" | "4xx" | "5xx" | "failed";
export type TrafficVulnFilter = "all" | "confirmed" | "suspected" | "not_vulnerable" | "skipped" | "untested";
export type TrafficConnectionState = "connecting" | "connected" | "reconnecting";

const METHOD_OPTIONS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] as const;

export interface TrafficToolbarProps {
  totalCount: number;
  filteredCount: number;
  connectionState: TrafficConnectionState;
  paused: boolean;
  bufferedCount: number;
  methodFilter: string;
  statusFilter: TrafficStatusFilter;
  sessionFilter: string;
  sessionOptions: string[];
  /** Project scope token (`active` / `all` / `unassigned` / `project:<id>`). */
  projectFilter: string;
  onProjectChange: (value: string) => void;
  activeProjectId: string | null;
  ownerFilter: string;
  ownerOptions: string[];
  sourceFilter: TrafficSourceFilter;
  vulnFilter: TrafficVulnFilter;
  vulnCategoryFilter: string;
  query: string;
  hideStatic: boolean;
  clearing: boolean;
  /** Count of matching entries omitted by the backend `limit` (`skipped` in GET /api/traffic). */
  skippedCount?: number;
  /** Full match count reported by the backend (`total` in GET /api/traffic; null on old backends). */
  serverTotal?: number | null;
  /** True when the backend reports more matching entries than were returned. */
  hasMore?: boolean;
  onMethodChange: (value: string) => void;
  onStatusChange: (value: TrafficStatusFilter) => void;
  onSessionChange: (value: string) => void;
  onOwnerChange: (value: string) => void;
  onSourceChange: (value: TrafficSourceFilter) => void;
  onVulnFilterChange: (value: TrafficVulnFilter) => void;
  onVulnCategoryFilterChange: (value: string) => void;
  onQueryChange: (value: string) => void;
  onHideStaticChange: (value: boolean) => void;
  onTogglePause: () => void;
  onClear: () => void;
}

export function TrafficToolbar({
  totalCount,
  filteredCount,
  connectionState,
  paused,
  bufferedCount,
  methodFilter,
  statusFilter,
  sessionFilter,
  sessionOptions,
  projectFilter,
  onProjectChange,
  activeProjectId,
  ownerFilter,
  ownerOptions,
  sourceFilter,
  vulnFilter,
  vulnCategoryFilter,
  query,
  hideStatic,
  clearing,
  skippedCount = 0,
  serverTotal = null,
  hasMore = false,
  onMethodChange,
  onStatusChange,
  onSessionChange,
  onOwnerChange,
  onSourceChange,
  onVulnFilterChange,
  onVulnCategoryFilterChange,
  onQueryChange,
  onHideStaticChange,
  onTogglePause,
  onClear,
}: TrafficToolbarProps) {
  const live = connectionState === "connected" && !paused;
  const liveLabel = paused ? "实时更新已暂停" : live ? "实时捕获中" : "实时连接未就绪";
  const hasSessionFilter = sessionFilter !== "all";
  const safeSessionSegment = sessionFilter.replace(/[^A-Za-z0-9._-]/g, "_");
  // Project scope for HAR export: concrete project → `project_id`, «未归属» → `unassigned=true`,
  // «全部项目» → no project parameter. All three are supported by `/api/traffic/export.har`.
  const exportProjectId = resolveProjectFilterId(projectFilter, activeProjectId);
  const projectAll = isProjectFilterAll(projectFilter, activeProjectId);
  const projectUnassigned = isUnassignedFilter(projectFilter);
  const sessionHarUrl = hasSessionFilter
    ? trafficHarDownloadUrl({
        sessionId: sessionFilter,
        projectId: exportProjectId,
        unassigned: projectUnassigned,
      })
    : "";
  // Backend export supports session/project/unassigned/owner/source/method/q; status class and hideStatic are client-only filters.
  const filterHarUrl = trafficHarDownloadUrl({
    sessionId: hasSessionFilter ? sessionFilter : null,
    projectId: exportProjectId,
    unassigned: projectUnassigned,
    owner: ownerFilter !== "all" ? ownerFilter : null,
    source: sourceFilter !== "all" ? sourceFilter : null,
    method: methodFilter !== "all" ? methodFilter : null,
    q: query.trim() || null,
  });
  const hasBackendFilter =
    hasSessionFilter ||
    projectFilter !== PROJECT_FILTER_ACTIVE ||
    ownerFilter !== "all" ||
    sourceFilter !== "all" ||
    methodFilter !== "all" ||
    query.trim() !== "";
  const filterHarFilename = hasBackendFilter ? "traffic-filtered.har" : "traffic.har";
  const projectScopeHint = projectAll
    ? "全部项目"
    : projectUnassigned
      ? "未归属"
      : exportProjectId
        ? `项目 ${exportProjectId.slice(0, 8)}`
        : "全部项目";

  return (
    <div className="shrink-0 space-y-3 border-b bg-background px-3 py-3 sm:px-4" data-testid="traffic-toolbar">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
        <div className="flex min-w-0 flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <h1 className="text-base font-semibold tracking-tight">流量</h1>
            <Badge variant="secondary" className="font-mono text-[11px] tabular-nums" data-testid="traffic-count-badge">
              {filteredCount === totalCount ? totalCount : `${filteredCount}/${totalCount}`}
            </Badge>
          </div>
          <span className="inline-flex items-center gap-2 text-xs text-muted-foreground" title={liveLabel}>
            <span
              className={cn(
                "size-2 rounded-full",
                live
                  ? "bg-emerald-500 shadow-[0_0_0_3px_rgb(16_185_129/0.15)]"
                  : paused
                    ? "bg-amber-500"
                    : connectionState === "reconnecting"
                      ? "animate-pulse bg-amber-500"
                      : "bg-muted-foreground/40",
              )}
              data-testid="traffic-live-dot"
              data-live={live ? "true" : "false"}
            />
            <span className="hidden sm:inline">{paused ? "已暂停" : live ? "实时" : "未连接"}</span>
          </span>
          {totalCount >= TRAFFIC_RECENT_LIMIT || skippedCount > 0 || hasMore ? (
            <span
              className="text-[11px] text-amber-700 dark:text-amber-300"
              data-testid="traffic-limit-hint"
              title="后端 GET /api/traffic 默认只返回最近 500 条；可通过会话 / Owner / 来源 / 方法 / 搜索筛选缩小范围，或导出 HAR 获取完整记录"
            >
              仅显示最近 {TRAFFIC_RECENT_LIMIT} 条（后端上限；可用筛选缩小范围）
            </span>
          ) : null}
          {skippedCount > 0 ? (
            <span
              className="text-[11px] text-amber-700 dark:text-amber-300"
              data-testid="traffic-skipped-hint"
              title="后端 GET /api/traffic 只返回最近的匹配记录，其余计入 skipped；可用筛选缩小范围，或导出 HAR 获取完整记录"
            >
              {serverTotal !== null
                ? `共 ${serverTotal} 条匹配流量，已加载最近 ${totalCount} 条，另有 ${skippedCount} 条未加载`
                : `另有 ${skippedCount} 条匹配流量超出返回上限未加载`}
            </span>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            className={cn(
              "inline-flex items-center gap-1 text-[11px]",
              connectionState === "connected"
                ? "text-emerald-600 dark:text-emerald-400"
                : "text-amber-600 dark:text-amber-400",
            )}
            data-testid="traffic-connection-state"
            data-state={connectionState}
            role="status"
          >
            {connectionState === "connected" ? (
              "SSE 已连接"
            ) : connectionState === "reconnecting" ? (
              <>
                <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                重连中…
              </>
            ) : (
              "连接中…"
            )}
          </span>

          <span className="hidden h-4 w-px bg-border sm:inline-block" aria-hidden="true" />

          <Button
            type="button"
            variant={paused ? "default" : "outline"}
            size="sm"
            onClick={onTogglePause}
            aria-pressed={paused}
            aria-label={paused ? "继续实时" : "暂停实时"}
            title={paused ? "继续接收并应用实时流量更新" : "暂停实时更新（期间的新事件会先缓存）"}
            data-testid="traffic-pause-toggle"
            className="h-control-sm gap-2 text-xs"
          >
            {paused ? <Play className="size-icon" /> : <Pause className="size-icon" />}
            {paused ? "继续实时" : "暂停实时"}
          </Button>

          {paused ? (
            <span
              className="text-xs font-medium text-amber-600 dark:text-amber-400"
              data-testid="traffic-buffered-count"
              role="status"
            >
              已暂停 ({bufferedCount} 条更新)
            </span>
          ) : null}

          {hasSessionFilter ? (
            <Button asChild variant="outline" size="sm" className="h-control-sm gap-2 text-xs">
              <a
                href={sessionHarUrl}
                download={`traffic-session-${safeSessionSegment}.har`}
                data-testid="traffic-export-har-session"
                title={`仅导出当前会话（session_id: ${sessionFilter}）的 HAR，范围：${projectScopeHint}，不包含其它会话流量`}
              >
                <Download className="size-icon" />
                导出当前会话 HAR
              </a>
            </Button>
          ) : (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled
              data-testid="traffic-export-har-session"
              title="请先选择会话（session_id）后再导出当前会话 HAR"
              className="h-control-sm gap-2 text-xs"
            >
              <Download className="size-icon" />
              导出当前会话 HAR
            </Button>
          )}

          <Button asChild variant="outline" size="sm" className="h-control-sm gap-2 text-xs">
            <a
              href={filterHarUrl}
              download={filterHarFilename}
              data-testid="traffic-export-har-filter"
              title={`按当前筛选导出 HAR（项目 / 方法 / 会话 / Owner / 来源 / 搜索；项目范围：${projectScopeHint}${hasBackendFilter ? "" : "；当前无筛选，等同全部流量"}）；状态类别与隐藏静态资源仅在本页生效，不包含在导出中`}
            >
              <Download className="size-icon" />
              导出当前筛选 HAR
            </a>
          </Button>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onClear}
            disabled={clearing}
            title="清空所有会话的流量与重放记录（需要确认）"
            data-testid="traffic-clear"
            className="h-control-sm gap-2 text-xs text-muted-foreground hover:border-destructive/40 hover:bg-destructive/10 hover:text-destructive"
          >
            {clearing ? <Loader2 className="size-icon animate-spin" /> : <Trash2 className="size-icon" />}
            清空
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <ProjectFilter
          value={projectFilter}
          onChange={onProjectChange}
          includeUnassigned
          testId="traffic-project-filter"
          triggerClassName="w-[180px]"
        />

        <div className="relative min-w-[160px] flex-1 sm:max-w-xs sm:flex-none sm:w-64">
          <Search
            className="pointer-events-none absolute top-1/2 left-3 size-icon -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            value={query}
            onChange={(event) => onQueryChange(event.target.value)}
            placeholder="搜索 URL / Path / Method / 来源…"
            aria-label="搜索流量"
            data-testid="traffic-search"
            className="h-control-sm pl-8 text-xs"
          />
        </div>

        <Select value={methodFilter} onValueChange={onMethodChange}>
          <SelectTrigger
            size="sm"
            aria-label="方法筛选"
            title="按 HTTP 方法筛选"
            data-testid="traffic-method-filter"
            className="h-control-sm w-[116px] text-xs"
          >
            <SelectValue placeholder="全部方法" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部方法</SelectItem>
            {METHOD_OPTIONS.map((method) => (
              <SelectItem key={method} value={method}>
                {method}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select value={statusFilter} onValueChange={(value) => onStatusChange(value as TrafficStatusFilter)}>
          <SelectTrigger
            size="sm"
            aria-label="状态筛选"
            title="按状态码类别筛选"
            data-testid="traffic-status-filter"
            className="h-control-sm w-[108px] text-xs"
          >
            <SelectValue placeholder="全部状态" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部状态</SelectItem>
            <SelectItem value="2xx">2xx</SelectItem>
            <SelectItem value="3xx">3xx</SelectItem>
            <SelectItem value="4xx">4xx</SelectItem>
            <SelectItem value="5xx">5xx</SelectItem>
            <SelectItem value="failed">失败</SelectItem>
          </SelectContent>
        </Select>

        <Select value={sessionFilter} onValueChange={onSessionChange}>
          <SelectTrigger
            size="sm"
            aria-label="会话筛选"
            title="按会话筛选（session_id；含浏览器实例与 Agent 流量）"
            data-testid="traffic-session-filter"
            className="h-control-sm w-[156px] font-mono text-xs"
          >
            <SelectValue placeholder="全部会话" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部会话</SelectItem>
            {sessionOptions.map((sid) => (
              <SelectItem key={sid} value={sid} className="font-mono text-xs">
                {sid}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select value={ownerFilter} onValueChange={onOwnerChange}>
          <SelectTrigger
            size="sm"
            aria-label="Owner 筛选"
            title="按流量来源 owner 筛选（主 Agent / 子 Agent / web_fetch / bash 代理）"
            data-testid="traffic-owner-filter"
            className="h-control-sm w-[132px] text-xs"
          >
            <SelectValue placeholder="全部 Owner" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部 Owner</SelectItem>
            {ownerOptions.map((owner) => (
              <SelectItem key={owner} value={owner} title={owner}>
                {formatTrafficOwnerLabel(owner)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select value={sourceFilter} onValueChange={(value) => onSourceChange(value as TrafficSourceFilter)}>
          <SelectTrigger
            size="sm"
            aria-label="流量来源筛选"
            title="按流量来源筛选（浏览器 / Agent / Repeater）"
            data-testid="traffic-source-filter"
            className="h-control-sm w-[124px] text-xs"
          >
            <SelectValue placeholder="全部来源" />
          </SelectTrigger>
          <SelectContent>
            {TRAFFIC_SOURCE_FILTER_OPTIONS.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select value={vulnFilter} onValueChange={(value) => onVulnFilterChange(value as TrafficVulnFilter)}>
          <SelectTrigger
            size="sm"
            aria-label="漏洞结论筛选"
            title="按 AI 漏洞标注结论筛选（未测试 = 没有关联漏洞记录）"
            data-testid="traffic-vuln-filter"
            className="h-control-sm w-[124px] text-xs"
          >
            <SelectValue placeholder="全部结论" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部结论</SelectItem>
            <SelectItem value="confirmed">已确认</SelectItem>
            <SelectItem value="suspected">可疑</SelectItem>
            <SelectItem value="not_vulnerable">未发现</SelectItem>
            <SelectItem value="skipped">跳过</SelectItem>
            <SelectItem value="untested">未测试</SelectItem>
          </SelectContent>
        </Select>

        <Select value={vulnCategoryFilter} onValueChange={onVulnCategoryFilterChange}>
          <SelectTrigger
            size="sm"
            aria-label="漏洞类型筛选"
            title="按 AI 漏洞标注类型筛选"
            data-testid="traffic-vuln-category-filter"
            className="h-control-sm w-[136px] text-xs"
          >
            <SelectValue placeholder="全部类型" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部类型</SelectItem>
            {VULN_CATEGORIES.map((category) => (
              <SelectItem key={category.value} value={category.value}>
                {category.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <div
          className="flex items-center gap-2 rounded-sm px-1 py-1"
          title="隐藏图片、样式、字体、媒体及静态扩展名请求"
        >
          <Switch
            id="traffic-hide-static"
            checked={hideStatic}
            onCheckedChange={onHideStaticChange}
            data-testid="traffic-hide-static"
            className="data-[state=unchecked]:bg-muted-foreground/25"
          />
          <Label htmlFor="traffic-hide-static" className="cursor-pointer text-xs font-normal text-muted-foreground">
            隐藏静态资源
          </Label>
        </div>
      </div>
    </div>
  );
}
