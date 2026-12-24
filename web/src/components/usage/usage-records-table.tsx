"use client";

import { ChevronLeft, ChevronRight, CircleAlert, Loader2, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatDateTime } from "@/lib/format";
import { formatInteger, type UsageRecord, type UsageRecordsPage, usageRecordTotalTokens } from "@/lib/usage";
import { cn } from "@/lib/utils";
import {
  UsageAgentCell,
  UsageModelCell,
  UsageProjectLabel,
  UsageSessionLink,
  UsageSourceBadge,
  UsageTokenValue,
} from "./usage-shared";

export interface UsageRecordsTableProps {
  records: UsageRecordsPage | null;
  /** True on first load / query change — shows the skeleton. */
  loading: boolean;
  /** True while any records request is in flight (pagination shimmer). */
  recordsLoading: boolean;
  /** Non-null when the records request failed (shown separately from the overview). */
  error?: string | null;
  /** Retry the records request (used by the inline error banner). */
  onRetry?: () => void;
  /** Current project names (store / filters) taking priority over snapshot names. */
  projectNames?: ReadonlyMap<string, string>;
  /** Current session titles (store) taking priority over snapshot titles. */
  sessionTitles?: ReadonlyMap<string, string>;
  offset: number;
  limit: number;
  onOffsetChange: (offset: number) => void;
}

const HEAD_CLASS = "h-8 px-2.5 text-[11px] font-medium text-muted-foreground";
const HEAD_RIGHT_CLASS = "h-8 px-2.5 text-right text-[11px] font-medium text-muted-foreground";
const CELL_CLASS = "px-2.5 py-2.5 text-xs";
const CELL_RIGHT_CLASS = "px-2.5 py-2.5 text-right text-xs tabular-nums";

function formatRecordTime(tsMs: number): string {
  if (!tsMs) return "—";
  const full = formatDateTime(tsMs);
  return full.length >= 19 ? full.slice(5) : full;
}

function RecordTokenCell({ value, strong = false }: { value: number; strong?: boolean }) {
  return (
    <TableCell className={cn(CELL_RIGHT_CLASS, strong && "font-medium text-foreground")}>
      <UsageTokenValue value={value} />
    </TableCell>
  );
}

function RecordRow({
  record,
  projectNames,
  sessionTitles,
}: {
  record: UsageRecord;
  projectNames?: ReadonlyMap<string, string>;
  sessionTitles?: ReadonlyMap<string, string>;
}) {
  const total = usageRecordTotalTokens(record);
  const projectName = record.project_id
    ? (projectNames?.get(record.project_id) ?? record.project_name)
    : record.project_name;
  const sessionTitle = record.session_id
    ? (sessionTitles?.get(record.session_id) ?? record.session_title)
    : record.session_title;
  return (
    <TableRow data-testid={`usage-record-row-${record.id}`}>
      <TableCell className={CELL_CLASS}>
        <span className="text-[11px] tabular-nums text-muted-foreground" title={formatDateTime(record.ts_ms)}>
          {formatRecordTime(record.ts_ms)}
        </span>
      </TableCell>
      <TableCell className={CELL_CLASS}>
        <UsageProjectLabel
          projectId={record.project_id}
          projectName={projectName}
          projectExists={record.project_exists}
        />
      </TableCell>
      <TableCell className={CELL_CLASS}>
        <UsageSessionLink
          sessionId={record.session_id}
          sessionTitle={sessionTitle}
          projectId={record.project_id}
          sessionExists={record.session_exists}
          showId
        />
      </TableCell>
      <TableCell className={CELL_CLASS}>
        <UsageAgentCell agentId={record.agent_id} agentType={record.agent_type} />
      </TableCell>
      <TableCell className={CELL_CLASS}>
        <UsageSourceBadge source={record.source} />
      </TableCell>
      <TableCell className={CELL_CLASS}>
        <UsageModelCell model={record.model} requestedModel={record.requested_model} provider={record.provider} />
      </TableCell>
      <RecordTokenCell value={record.input_tokens} />
      <RecordTokenCell value={record.output_tokens} />
      <RecordTokenCell value={record.cache_read_input_tokens} />
      <RecordTokenCell value={record.cache_creation_input_tokens} />
      <RecordTokenCell value={total} strong />
      <TableCell className={cn(CELL_RIGHT_CLASS, "text-muted-foreground")}>
        {record.turn !== null ? record.turn : "—"}
      </TableCell>
    </TableRow>
  );
}

export function UsageRecordsTable({
  records,
  loading,
  recordsLoading,
  error = null,
  onRetry,
  projectNames,
  sessionTitles,
  offset,
  limit,
  onOffsetChange,
}: UsageRecordsTableProps) {
  const items = records?.items ?? [];
  const total = records?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / Math.max(1, limit)));
  const currentPage = Math.min(totalPages, Math.floor(Math.max(0, offset) / Math.max(1, limit)) + 1);
  const rangeStart = total > 0 && items.length > 0 ? offset + 1 : 0;
  const rangeEnd = items.length > 0 ? offset + items.length : 0;
  const canPrev = offset > 0 && !recordsLoading;
  const canNext = offset + limit < total && !recordsLoading;
  const hasError = Boolean(error);
  const countLabel = loading
    ? "加载中…"
    : !records
      ? hasError
        ? "加载失败"
        : "加载中…"
      : hasError && items.length === 0
        ? `上次获取共 ${formatInteger(total)} 条（本次加载失败）`
        : `显示 ${rangeStart}–${rangeEnd} / 共 ${formatInteger(total)} 条`;

  return (
    <Card className="gap-0 overflow-hidden py-0 shadow-xs" data-testid="usage-records-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold">调用明细</h2>
          <span className="text-[11px] tabular-nums text-muted-foreground" data-testid="usage-records-count">
            {countLabel}
          </span>
        </div>
        {recordsLoading && !loading ? (
          <span className="inline-flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <Loader2 className="size-3 animate-spin" aria-hidden="true" />
            更新中…
          </span>
        ) : null}
      </div>

      {loading ? (
        <div className="space-y-2 p-4">
          {["r1", "r2", "r3", "r4", "r5", "r6"].map((key) => (
            <Skeleton key={key} className="h-8 w-full" />
          ))}
        </div>
      ) : (
        <>
          {hasError ? (
            <div
              role="alert"
              data-testid="usage-records-error"
              className="flex flex-wrap items-center justify-between gap-2 border-b border-destructive/20 bg-destructive/5 px-4 py-2.5 text-xs text-destructive"
            >
              <span className="flex min-w-0 items-center gap-2">
                <CircleAlert className="size-3.5 shrink-0" aria-hidden="true" />
                <span className="min-w-0">
                  调用明细加载失败：{error}
                  {records ? "（当前展示上次获取的明细）" : ""}
                </span>
              </span>
              {onRetry ? (
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={onRetry}
                  disabled={recordsLoading}
                  data-testid="usage-records-retry"
                  className="h-6 shrink-0"
                >
                  {recordsLoading ? <Loader2 className="size-3 animate-spin" /> : <RefreshCw className="size-3" />}
                  重试
                </Button>
              ) : null}
            </div>
          ) : null}

          {items.length === 0 ? (
            hasError ? null : (
              <div className="flex h-32 items-center justify-center text-xs text-muted-foreground">
                当前筛选条件下暂无调用明细
              </div>
            )
          ) : (
            <div className={cn("transition-opacity", recordsLoading && "pointer-events-none opacity-60")}>
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead className={HEAD_CLASS}>时间</TableHead>
                    <TableHead className={HEAD_CLASS}>项目</TableHead>
                    <TableHead className={HEAD_CLASS}>会话</TableHead>
                    <TableHead className={HEAD_CLASS}>Agent</TableHead>
                    <TableHead className={HEAD_CLASS}>来源</TableHead>
                    <TableHead className={HEAD_CLASS}>模型</TableHead>
                    <TableHead className={HEAD_RIGHT_CLASS}>输入</TableHead>
                    <TableHead className={HEAD_RIGHT_CLASS}>输出</TableHead>
                    <TableHead className={HEAD_RIGHT_CLASS}>缓存读</TableHead>
                    <TableHead className={HEAD_RIGHT_CLASS}>缓存写</TableHead>
                    <TableHead className={HEAD_RIGHT_CLASS}>总 Token</TableHead>
                    <TableHead className={HEAD_RIGHT_CLASS}>轮次</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((record) => (
                    <RecordRow
                      key={record.id}
                      record={record}
                      projectNames={projectNames}
                      sessionTitles={sessionTitles}
                    />
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </>
      )}

      {!loading && total > 0 ? (
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2.5 text-[11px] text-muted-foreground"
          data-testid="usage-records-footer"
        >
          <span className="tabular-nums" data-testid="usage-pagination-info">
            第 {currentPage} / {totalPages} 页 · 每页 {limit} 条
          </span>
          <div className="flex items-center gap-1">
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => onOffsetChange(Math.max(0, offset - limit))}
              disabled={!canPrev}
              aria-label="上一页"
              title="上一页"
              data-testid="usage-page-prev"
              className="h-7 gap-0.5 px-2 text-[11px]"
            >
              <ChevronLeft className="size-3" aria-hidden="true" />
              上一页
            </Button>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => onOffsetChange(offset + limit)}
              disabled={!canNext}
              aria-label="下一页"
              title="下一页"
              data-testid="usage-page-next"
              className="h-7 gap-0.5 px-2 text-[11px]"
            >
              下一页
              <ChevronRight className="size-3" aria-hidden="true" />
            </Button>
          </div>
        </div>
      ) : null}
    </Card>
  );
}
