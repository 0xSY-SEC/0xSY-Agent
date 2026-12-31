"use client";

import { Download, Loader2, Radio, RefreshCw } from "lucide-react";
import { PageHeader } from "@/components/page-chrome";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export function InterceptsPageHeader({
  streamState,
  loading,
  exporting,
  customRangeError,
  onRefresh,
  onExport,
}: {
  streamState: "connecting" | "open";
  loading: boolean;
  exporting: boolean;
  customRangeError: boolean;
  onRefresh: () => void;
  onExport: () => void;
}) {
  return (
    <PageHeader
      title="拦截记录"
      description="查看 Agent 执行危险操作时的拦截、审批与拒绝记录；操作内容中的敏感信息已在写入时遮盖。"
      badge={
        <Badge
          variant="outline"
          className="gap-1.5 font-normal text-muted-foreground"
          data-testid="intercepts-stream-status"
          data-state={streamState}
          title="收到危险操作拦截或审批事件时自动刷新列表与统计"
        >
          {streamState === "open" ? (
            <Radio className="size-icon text-emerald-500" aria-hidden="true" />
          ) : (
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
          )}
          {streamState === "open" ? "实时更新中" : "正在连接实时日志…"}
        </Badge>
      }
      actions={
        <>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onRefresh}
            disabled={loading || customRangeError}
            data-testid="intercepts-refresh-btn"
            className="h-control-sm gap-1 text-xs"
          >
            <RefreshCw className={cn("size-icon", loading && "animate-spin")} aria-hidden="true" />
            刷新
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onExport}
            disabled={exporting || customRangeError}
            data-testid="intercepts-export-btn"
            className="h-control-sm gap-1 text-xs"
            title="按当前筛选条件导出拦截记录（JSONL）"
          >
            {exporting ? (
              <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            ) : (
              <Download className="size-icon" aria-hidden="true" />
            )}
            {exporting ? "导出中…" : "导出记录"}
          </Button>
        </>
      }
    />
  );
}
