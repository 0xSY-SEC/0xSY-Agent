"use client";

import {
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Loader2,
  MessageSquare,
  SearchX,
} from "lucide-react";
import * as React from "react";
import { AppLink } from "@/components/app-link";
import { ProjectTag } from "@/components/projects/project-filter";
import { VulnChips } from "@/components/traffic/vuln-chips";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import {
  formatBytes,
  formatClockTime,
  isWebSocketTraffic,
  normalizeTrafficSource,
  type TrafficSummary,
  trafficBodyBytes,
  trafficOwnerDotClass,
  trafficSourceBadgeClass,
  trafficSourceLabel,
  trafficSourceTitle,
  trafficWireBytes,
} from "@/lib/traffic";
import { cn } from "@/lib/utils";
import type { VulnRecord } from "@/lib/vulns";

export type TrafficSortKey = "id" | "time" | "method" | "host" | "path" | "status" | "size" | "mime" | "duration_ms";
export type TrafficSortDir = "asc" | "desc";

/** Rows rendered per page so large snapshots (500+) stay light in the DOM/a11y tree. */
export const TRAFFIC_PAGE_SIZE = 100;

export interface TrafficTableProps {
  entries: TrafficSummary[];
  totalCount: number;
  loading: boolean;
  selectedId: number | null;
  sortKey: TrafficSortKey;
  sortDir: TrafficSortDir;
  /** Changes whenever client-side filters change, resetting pagination to page 1. */
  resetKey?: string;
  /** Annotation records indexed by traffic id (`groupVulnsByTraffic`) for inline chips. */
  vulnsByTraffic?: Map<number, VulnRecord[]>;
  /** Cross-project view: show a project (or 未归属) chip per row. */
  showProjectTags?: boolean;
  onToggleSort: (key: TrafficSortKey) => void;
  onSelect: (id: number) => void;
  onResetFilters: () => void;
}

interface ColumnDef {
  key: TrafficSortKey;
  label: string;
  className?: string;
  align?: "left" | "right";
}

const COLUMNS: ColumnDef[] = [
  { key: "id", label: "#", className: "w-10" },
  { key: "time", label: "时间", className: "w-[64px]" },
  { key: "method", label: "方法", className: "w-[64px]" },
  { key: "host", label: "主机", className: "w-[15%]" },
  { key: "path", label: "路径" },
  { key: "status", label: "状态", className: "w-[52px]" },
  { key: "size", label: "大小", className: "w-[64px]", align: "right" },
  { key: "mime", label: "类型", className: "w-[84px]" },
  { key: "duration_ms", label: "耗时", className: "w-[68px]", align: "right" },
];

/** Higher-contrast semantic colours for light mode (report UI-P1 #6); dark keeps the softer tones. */
function statusColorStrong(status: number | null): string {
  if (status === null) return "text-muted-foreground";
  if (status === 101) return "text-indigo-700 dark:text-indigo-400";
  if (status >= 200 && status < 300) return "text-emerald-700 dark:text-emerald-400";
  if (status >= 300 && status < 400) return "text-blue-700 dark:text-blue-400";
  if (status >= 400 && status < 500) return "text-amber-800 dark:text-amber-400";
  if (status >= 500) return "text-red-700 dark:text-red-400";
  return "text-muted-foreground";
}

function methodBadgeStrong(method: string): string {
  switch ((method || "").toUpperCase()) {
    case "WS":
      return "border-indigo-500/35 bg-indigo-500/10 text-indigo-800 dark:text-indigo-300";
    case "GET":
      return "border-teal-600/35 bg-teal-500/10 text-teal-800 dark:text-teal-300";
    case "POST":
      return "border-blue-600/35 bg-blue-500/10 text-blue-800 dark:text-blue-300";
    case "PUT":
      return "border-amber-600/35 bg-amber-500/10 text-amber-800 dark:text-amber-300";
    case "PATCH":
      return "border-violet-600/35 bg-violet-500/10 text-violet-800 dark:text-violet-300";
    case "DELETE":
      return "border-red-600/35 bg-red-500/10 text-red-800 dark:text-red-300";
    default:
      return "border-border bg-muted/50 text-muted-foreground";
  }
}

function StatusCell({ entry }: { entry: TrafficSummary }) {
  const isWs = isWebSocketTraffic(entry);
  if (entry.state === "failed") {
    return (
      <span
        className="font-mono text-xs font-semibold text-red-700 dark:text-red-400"
        title={entry.status_text || "请求失败"}
        data-status-kind="failed"
      >
        ERR
      </span>
    );
  }
  if (isWs) {
    if (entry.status !== null) {
      return (
        <span className={cn("font-mono text-xs font-semibold tabular-nums", statusColorStrong(entry.status))}>
          {entry.status}
        </span>
      );
    }
    return <span className="text-xs text-muted-foreground">—</span>;
  }
  if (entry.state === "pending") {
    return <Loader2 className="size-icon animate-spin text-muted-foreground" aria-label="pending" />;
  }
  if (entry.status !== null) {
    return (
      <span
        className={cn("font-mono text-xs font-semibold tabular-nums", statusColorStrong(entry.status))}
        title={entry.status_text || undefined}
      >
        {entry.status}
      </span>
    );
  }
  return <span className="text-muted-foreground">—</span>;
}

export function TrafficTable({
  entries,
  totalCount,
  loading,
  selectedId,
  sortKey,
  sortDir,
  resetKey,
  vulnsByTraffic,
  showProjectTags = false,
  onToggleSort,
  onSelect,
  onResetFilters,
}: TrafficTableProps) {
  const [page, setPage] = React.useState(0);
  const scrollRef = React.useRef<HTMLDivElement | null>(null);
  const prevSelectedRef = React.useRef<number | null>(selectedId);

  const pageCount = Math.max(1, Math.ceil(entries.length / TRAFFIC_PAGE_SIZE));
  const safePage = Math.min(page, pageCount - 1);
  const pageStart = safePage * TRAFFIC_PAGE_SIZE;
  const pageEntries = entries.slice(pageStart, pageStart + TRAFFIC_PAGE_SIZE);
  const safePageRef = React.useRef(safePage);
  safePageRef.current = safePage;

  // Reset to page 1 whenever filters or sort change (adjust-state-during-render pattern).
  const resetSignature = `${resetKey ?? ""}\u0000${sortKey}\u0000${sortDir}`;
  const [prevResetSignature, setPrevResetSignature] = React.useState(resetSignature);
  if (prevResetSignature !== resetSignature) {
    setPrevResetSignature(resetSignature);
    setPage(0);
  }

  // Keep the stored page in range when entries shrink (clear / filters / live updates).
  React.useEffect(() => {
    if (page > pageCount - 1) setPage(pageCount - 1);
  }, [page, pageCount]);

  // Jump to the page containing an externally-selected entry (e.g. Repeater result link).
  React.useEffect(() => {
    if (selectedId === null) {
      prevSelectedRef.current = null;
      return;
    }
    if (prevSelectedRef.current === selectedId) return;
    const index = entries.findIndex((entry) => entry.id === selectedId);
    if (index < 0) return;
    prevSelectedRef.current = selectedId;
    const targetPage = Math.floor(index / TRAFFIC_PAGE_SIZE);
    if (targetPage !== safePageRef.current) {
      setPage(targetPage);
      scrollRef.current?.scrollTo({ top: 0 });
    }
  }, [selectedId, entries]);

  const goToPage = (next: number) => {
    const clamped = Math.max(0, Math.min(pageCount - 1, next));
    if (clamped === safePage) return;
    setPage(clamped);
    scrollRef.current?.scrollTo({ top: 0 });
  };

  const rangeStart = entries.length > 0 ? pageStart + 1 : 0;
  const rangeEnd = Math.min(pageStart + TRAFFIC_PAGE_SIZE, entries.length);

  return (
    <div className="relative flex min-h-0 min-w-0 flex-1 flex-col" data-testid="traffic-table-pane">
      {loading && totalCount === 0 ? (
        <div className="flex h-full min-h-[200px] flex-col" role="status" aria-label="正在加载流量">
          <span className="sr-only">正在加载流量…</span>
          <div className="shrink-0 border-b border-border bg-muted/40 px-2 py-2">
            <div className="flex items-center gap-2">
              {COLUMNS.map((col) => (
                <Skeleton key={col.key} className="h-control-xs flex-1" />
              ))}
            </div>
          </div>
          <div className="min-h-0 flex-1 space-y-2 overflow-hidden p-2">
            {["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"].map((key) => (
              <div key={key} className="flex items-center gap-2">
                <Skeleton className="h-control-sm w-10 shrink-0" />
                <Skeleton className="h-control-sm w-16 shrink-0" />
                <Skeleton className="h-control-sm w-12 shrink-0" />
                <Skeleton className="h-control-sm flex-1" />
                <Skeleton className="h-control-sm w-12 shrink-0" />
              </div>
            ))}
          </div>
        </div>
      ) : entries.length === 0 ? (
        totalCount === 0 ? (
          <Empty className="min-h-[260px] flex-1 p-6 md:p-8" data-testid="traffic-empty">
            <EmptyHeader className="max-w-md">
              <EmptyMedia variant="icon">
                <Activity />
              </EmptyMedia>
              <EmptyTitle>暂无流量</EmptyTitle>
              <EmptyDescription>
                执行浏览器操作、web_fetch 或 bash 命令后会自动记录，流量会实时出现在这里
              </EmptyDescription>
            </EmptyHeader>
            <EmptyContent className="items-center">
              <Button asChild size="sm" className="gap-2">
                <AppLink href="/chat" data-testid="traffic-empty-go-chat">
                  <MessageSquare className="size-icon" />
                  去对话
                </AppLink>
              </Button>
            </EmptyContent>
          </Empty>
        ) : (
          <Empty className="min-h-[200px] flex-1 p-6 md:p-8" data-testid="traffic-no-match">
            <EmptyHeader className="max-w-md">
              <EmptyMedia variant="icon">
                <SearchX />
              </EmptyMedia>
              <EmptyTitle>没有匹配的请求</EmptyTitle>
              <EmptyDescription>当前筛选条件过滤掉了所有已捕获的请求</EmptyDescription>
            </EmptyHeader>
            <EmptyContent className="items-center">
              <Button variant="outline" size="sm" onClick={onResetFilters}>
                重置筛选
              </Button>
            </EmptyContent>
          </Empty>
        )
      ) : (
        <>
          <div
            ref={scrollRef}
            className="scrollbar-thin min-h-0 flex-1 overflow-auto"
            data-testid="traffic-table-scroll"
          >
            <table className="w-full min-w-[640px] table-fixed border-separate border-spacing-0 text-xs">
              <thead>
                <tr>
                  {COLUMNS.map((col) => {
                    const active = sortKey === col.key;
                    const Icon = active ? (sortDir === "asc" ? ArrowUp : ArrowDown) : ArrowUpDown;
                    return (
                      <th
                        key={col.key}
                        scope="col"
                        aria-sort={active ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
                        className={cn(
                          "sticky top-0 z-10 border-b border-border bg-muted/95 px-2 py-2 text-2xs font-medium whitespace-nowrap text-muted-foreground shadow-[0_1px_0_var(--border)] backdrop-blur",
                          col.className,
                        )}
                      >
                        <button
                          type="button"
                          onClick={() => onToggleSort(col.key)}
                          className={cn(
                            "flex w-full items-center gap-1 rounded-sm text-left outline-none transition-colors hover:text-foreground focus-visible:ring-1 focus-visible:ring-ring",
                            col.align === "right" && "justify-end",
                            active && "font-semibold text-foreground",
                          )}
                          title={`按 ${col.label} 排序`}
                        >
                          <span>{col.label}</span>
                          <Icon
                            className={cn("size-icon shrink-0", active ? "opacity-100" : "opacity-45")}
                            aria-hidden="true"
                          />
                        </button>
                      </th>
                    );
                  })}
                </tr>
              </thead>
              <tbody data-testid="traffic-tbody">
                {pageEntries.map((entry) => {
                  const selected = entry.id === selectedId;
                  const isWs = isWebSocketTraffic(entry);
                  const source = normalizeTrafficSource(entry.source);
                  const bodyBytes = trafficBodyBytes(entry);
                  const wireBytes = trafficWireBytes(entry);
                  const sizeTitle = `正文 ${formatBytes(bodyBytes)} · 网络传输 ${formatBytes(wireBytes)}`;
                  return (
                    <tr
                      key={entry.id}
                      tabIndex={0}
                      aria-selected={selected}
                      data-state={selected ? "selected" : undefined}
                      data-testid={`traffic-row-${entry.id}`}
                      data-entry-id={entry.id}
                      data-owner={entry.owner ?? undefined}
                      data-project-id={entry.project_id ?? undefined}
                      data-tab-id={entry.tab_id ?? undefined}
                      onClick={() => onSelect(entry.id)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          onSelect(entry.id);
                        }
                      }}
                      className={cn(
                        "cursor-pointer outline-none transition-colors hover:bg-accent/40 focus-visible:bg-accent/50",
                        selected && "bg-accent/60 hover:bg-accent/60",
                      )}
                    >
                      <td
                        className={cn(
                          "border-b border-border/60 px-2 py-2 font-mono text-2xs text-muted-foreground tabular-nums",
                          selected && "shadow-[inset_2px_0_0_0_var(--primary)]",
                        )}
                      >
                        {entry.id}
                      </td>
                      <td className="border-b border-border/60 px-2 py-2 font-mono text-2xs text-muted-foreground tabular-nums">
                        {formatClockTime(entry.time)}
                      </td>
                      <td className="border-b border-border/60 px-2 py-2">
                        <span
                          className={cn(
                            "inline-flex items-center rounded-xs border px-2 py-1 font-mono text-2xs leading-none font-semibold",
                            methodBadgeStrong(isWs ? "WS" : entry.method),
                          )}
                        >
                          {isWs ? "WS" : entry.method}
                        </span>
                      </td>
                      <td
                        className="border-b border-border/60 px-2 py-2 font-mono text-2xs"
                        title={
                          entry.owner
                            ? `${entry.host}\n来源 owner: ${entry.owner}${entry.tab_id ? `\ntab_id: ${entry.tab_id}` : ""}`
                            : entry.host
                        }
                      >
                        <div className="flex min-w-0 items-center gap-2 overflow-hidden">
                          {entry.owner ? (
                            <span
                              className={cn("size-2 shrink-0 rounded-full", trafficOwnerDotClass(entry.owner))}
                              data-testid={`traffic-owner-dot-${entry.id}`}
                              title={`owner: ${entry.owner}`}
                            />
                          ) : null}
                          <span className="truncate">{entry.host || "—"}</span>
                        </div>
                      </td>
                      <td className="border-b border-border/60 px-2 py-2" title={entry.url || entry.path}>
                        <div className="flex min-w-0 items-center gap-2 overflow-hidden">
                          {showProjectTags ? (
                            <ProjectTag projectId={entry.project_id} className="max-w-[128px] shrink-0 text-2xs" />
                          ) : null}
                          <span
                            className={cn(
                              "inline-flex shrink-0 items-center rounded-xs border px-1 py-1 text-2xs leading-none font-medium",
                              trafficSourceBadgeClass(source),
                            )}
                            data-testid={`traffic-${source}-badge-${entry.id}`}
                            data-source={source}
                            title={trafficSourceTitle(source, entry.owner)}
                          >
                            {trafficSourceLabel(source)}
                          </span>
                          <span className="min-w-0 flex-1 truncate font-mono text-2xs" title={entry.url || entry.path}>
                            {entry.path || "/"}
                          </span>
                          <VulnChips entryId={entry.id} vulns={vulnsByTraffic?.get(entry.id)} max={2} />
                        </div>
                      </td>
                      <td className="border-b border-border/60 px-2 py-2">
                        <StatusCell entry={entry} />
                      </td>
                      <td
                        className="border-b border-border/60 px-2 py-2 text-right font-mono text-2xs text-muted-foreground tabular-nums"
                        title={sizeTitle}
                        data-testid={`traffic-size-${entry.id}`}
                      >
                        {formatBytes(bodyBytes)}
                      </td>
                      <td
                        className="truncate border-b border-border/60 px-2 py-2 font-mono text-2xs text-muted-foreground"
                        title={entry.mime || undefined}
                      >
                        {entry.mime || "—"}
                      </td>
                      <td className="border-b border-border/60 px-2 py-2 text-right font-mono text-2xs text-muted-foreground tabular-nums">
                        {entry.duration_ms !== null ? `${Math.round(entry.duration_ms)} ms` : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div
            className="flex shrink-0 flex-wrap items-center justify-between gap-x-3 gap-y-2 border-t bg-background px-3 py-2 text-2xs text-muted-foreground"
            data-testid="traffic-table-footer"
          >
            <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
              <span className="font-mono tabular-nums" data-testid="traffic-pagination-info">
                第 {safePage + 1} / {pageCount} 页 · 显示 {rangeStart}–{rangeEnd} / 共 {entries.length} 条
              </span>
            </div>
            <div className="flex items-center gap-1">
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => goToPage(safePage - 1)}
                disabled={safePage <= 0}
                aria-label="上一页"
                title="上一页"
                data-testid="traffic-page-prev"
                className="h-control-sm gap-1 px-2 text-2xs"
              >
                <ChevronLeft className="size-icon" aria-hidden="true" />
                上一页
              </Button>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => goToPage(safePage + 1)}
                disabled={safePage >= pageCount - 1}
                aria-label="下一页"
                title="下一页"
                data-testid="traffic-page-next"
                className="h-control-sm gap-1 px-2 text-2xs"
              >
                下一页
                <ChevronRight className="size-icon" aria-hidden="true" />
              </Button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
