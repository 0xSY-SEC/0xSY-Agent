"use client";

import { Loader2, Pause, Play, Search, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { formatTrafficOwnerLabel } from "@/lib/traffic";
import { cn } from "@/lib/utils";

export type TrafficStatusFilter = "all" | "2xx" | "3xx" | "4xx" | "5xx" | "failed";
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
  ownerFilter: string;
  ownerOptions: string[];
  query: string;
  hideStatic: boolean;
  clearing: boolean;
  onMethodChange: (value: string) => void;
  onStatusChange: (value: TrafficStatusFilter) => void;
  onSessionChange: (value: string) => void;
  onOwnerChange: (value: string) => void;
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
  ownerFilter,
  ownerOptions,
  query,
  hideStatic,
  clearing,
  onMethodChange,
  onStatusChange,
  onSessionChange,
  onOwnerChange,
  onQueryChange,
  onHideStaticChange,
  onTogglePause,
  onClear,
}: TrafficToolbarProps) {
  const live = connectionState === "connected" && !paused;
  const liveLabel = paused ? "实时更新已暂停" : live ? "实时捕获中" : "实时连接未就绪";

  return (
    <div className="shrink-0 space-y-2.5 border-b bg-background px-3 py-2.5 sm:px-4" data-testid="traffic-toolbar">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2">
            <h1 className="text-base font-semibold tracking-tight">流量</h1>
            <Badge
              variant="secondary"
              className="h-5 rounded-md px-1.5 font-mono text-[11px] tabular-nums"
              data-testid="traffic-count-badge"
            >
              {filteredCount === totalCount ? totalCount : `${filteredCount}/${totalCount}`}
            </Badge>
          </div>
          <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground" title={liveLabel}>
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
                <Loader2 className="size-3 animate-spin" aria-hidden="true" />
                重连中…
              </>
            ) : (
              "连接中…"
            )}
          </span>

          <span className="mx-0.5 hidden h-4 w-px bg-border sm:inline-block" aria-hidden="true" />

          <Button
            type="button"
            variant={paused ? "default" : "outline"}
            size="sm"
            onClick={onTogglePause}
            aria-pressed={paused}
            aria-label={paused ? "继续实时" : "暂停实时"}
            title={paused ? "继续接收并应用实时流量更新" : "暂停实时更新（期间的新事件会先缓存）"}
            data-testid="traffic-pause-toggle"
            className="h-8 gap-1.5 text-xs"
          >
            {paused ? <Play className="size-3.5" /> : <Pause className="size-3.5" />}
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

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onClear}
            disabled={clearing}
            title="清空所有已捕获的流量（DELETE /api/traffic）"
            data-testid="traffic-clear"
            className="h-8 gap-1.5 text-xs text-muted-foreground hover:border-destructive/40 hover:bg-destructive/10 hover:text-destructive"
          >
            {clearing ? <Loader2 className="size-3.5 animate-spin" /> : <Trash2 className="size-3.5" />}
            清空
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[160px] flex-1 sm:max-w-xs sm:flex-none sm:w-64">
          <Search
            className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            value={query}
            onChange={(event) => onQueryChange(event.target.value)}
            placeholder="搜索 URL / Path / Method…"
            aria-label="搜索流量"
            data-testid="traffic-search"
            className="h-8 pl-8 text-xs"
          />
        </div>

        <Select value={methodFilter} onValueChange={onMethodChange}>
          <SelectTrigger
            size="sm"
            aria-label="方法筛选"
            title="按 HTTP 方法筛选"
            data-testid="traffic-method-filter"
            className="h-8 w-[116px] text-xs"
          >
            <SelectValue placeholder="全部" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部</SelectItem>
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
            className="h-8 w-[108px] text-xs"
          >
            <SelectValue placeholder="全部" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部</SelectItem>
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
            title="按会话 / 浏览器实例筛选（session_id）"
            data-testid="traffic-session-filter"
            className="h-8 w-[156px] font-mono text-xs"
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
            aria-label="来源筛选"
            title="按流量来源 owner 筛选（主 Agent / 子 Agent）"
            data-testid="traffic-owner-filter"
            className="h-8 w-[132px] text-xs"
          >
            <SelectValue placeholder="全部来源" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部来源</SelectItem>
            {ownerOptions.map((owner) => (
              <SelectItem key={owner} value={owner} title={owner}>
                {formatTrafficOwnerLabel(owner)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <div
          className="flex items-center gap-2 rounded-md px-1 py-1"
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
