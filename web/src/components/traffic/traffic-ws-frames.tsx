"use client";

import { ArrowDown, ArrowUp } from "lucide-react";
import * as React from "react";
import { Button } from "@/components/ui/button";
import { formatClockTime, MAX_WS_FRAMES, type TrafficWsFrame } from "@/lib/traffic";
import { cn } from "@/lib/utils";

const COLLAPSE_CHARS = 240;

type DirFilter = "all" | "sent" | "received";

interface KeyedFrame {
  key: string;
  time: number;
  direction: "sent" | "received";
  opcode: number;
  data: string;
  truncated: boolean;
}

export function WsFramesPanel({
  frames,
  truncated = false,
}: {
  frames: TrafficWsFrame[];
  /** Backend `frames_truncated` flag: true only when older frames were actually dropped. */
  truncated?: boolean;
}) {
  const [filter, setFilter] = React.useState<DirFilter>("all");
  const [expanded, setExpanded] = React.useState<Set<string>>(() => new Set());

  const keyed = React.useMemo<KeyedFrame[]>(
    () =>
      frames.map((f, index) => ({ ...f, truncated: Boolean(f.truncated), key: `f-${index}-${f.time}-${f.opcode}` })),
    [frames],
  );
  const sentCount = React.useMemo(() => keyed.filter((f) => f.direction === "sent").length, [keyed]);
  const recvCount = keyed.length - sentCount;
  const visible = filter === "all" ? keyed : keyed.filter((f) => f.direction === filter);

  const toggleExpand = (key: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  return (
    <div className="space-y-3" data-testid="traffic-ws-frames">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {(
            [
              { id: "all", label: "全部", count: keyed.length, testid: "ws-filter-all" },
              { id: "sent", label: "↑ 发送", count: sentCount, testid: "ws-filter-sent" },
              { id: "received", label: "↓ 接收", count: recvCount, testid: "ws-filter-received" },
            ] as const
          ).map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setFilter(opt.id)}
              aria-pressed={filter === opt.id}
              data-testid={opt.testid}
              className={cn(
                "inline-flex items-center gap-1 rounded-sm border px-3 py-1 text-xs transition-colors",
                filter === opt.id
                  ? "border-primary/30 bg-accent font-medium text-foreground"
                  : "border-transparent text-muted-foreground hover:bg-accent/50 hover:text-foreground",
              )}
            >
              {opt.label}
              <span className="font-mono text-[10px] tabular-nums opacity-70">{opt.count}</span>
            </button>
          ))}
        </div>
        <span className="font-mono text-[11px] text-muted-foreground" data-testid="ws-frame-count">
          共 {frames.length} 帧
        </span>
      </div>

      {truncated ? (
        <div
          className="rounded-sm border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-700 dark:text-amber-300"
          data-testid="ws-frames-cap-notice"
          role="status"
        >
          已超过 {MAX_WS_FRAMES} 帧保留上限：仅保留最近 {MAX_WS_FRAMES} 帧，更早的帧已丢弃
        </div>
      ) : null}

      {frames.length === 0 ? (
        <p className="rounded-lg border border-dashed bg-muted/15 px-3 py-8 text-center text-xs text-muted-foreground">
          （暂无 WebSocket 帧数据）
        </p>
      ) : visible.length === 0 ? (
        <p className="rounded-lg border border-dashed bg-muted/15 px-3 py-6 text-center text-xs text-muted-foreground">
          当前方向下暂无帧
        </p>
      ) : (
        <div className="space-y-2">
          {visible.map((frame) => {
            const isSent = frame.direction === "sent";
            const isExpanded = expanded.has(frame.key);
            const isLong = Array.from(frame.data).length > COLLAPSE_CHARS;
            const shownData =
              isLong && !isExpanded ? `${Array.from(frame.data).slice(0, COLLAPSE_CHARS).join("")}…` : frame.data;
            return (
              <div
                key={frame.key}
                data-testid="ws-frame-row"
                data-direction={frame.direction}
                data-opcode={frame.opcode}
                className="overflow-hidden rounded-lg border"
              >
                <div className="flex flex-wrap items-center gap-2 border-b bg-muted/25 px-3 py-1 text-[11px]">
                  <span
                    className={cn(
                      "inline-flex items-center gap-1 rounded-xs px-2 py-1 font-mono text-[10.5px] font-semibold",
                      isSent
                        ? "bg-blue-500/10 text-blue-600 dark:text-blue-400"
                        : "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
                    )}
                  >
                    {isSent ? <ArrowUp className="size-icon" /> : <ArrowDown className="size-icon" />}
                    {isSent ? "sent" : "received"}
                  </span>
                  <span className="font-mono tabular-nums text-muted-foreground">{formatClockTime(frame.time)}</span>
                  <span className="font-mono text-muted-foreground" title="WebSocket opcode">
                    opcode {frame.opcode}
                  </span>
                  {frame.truncated ? (
                    <span
                      className="rounded-xs border border-amber-500/30 bg-amber-500/10 px-1 py-1 font-mono text-[10px] leading-none font-semibold text-amber-700 dark:text-amber-300"
                      data-testid="ws-frame-truncated-badge"
                      title="该帧内容在抓包时已被截断，仅包含前段数据"
                    >
                      已截断
                    </span>
                  ) : null}
                  {isLong ? (
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => toggleExpand(frame.key)}
                      data-testid="ws-frame-expand"
                      className="ml-auto h-control-xs px-2 text-[10px]"
                    >
                      {isExpanded ? "收起" : "展开全部"}
                    </Button>
                  ) : null}
                </div>
                <pre className="scrollbar-thin max-h-60 overflow-auto p-3 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap select-text">
                  {shownData}
                </pre>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
