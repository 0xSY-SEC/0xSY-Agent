"use client";

import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  Copy,
  Loader2,
  RefreshCw,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatDateTime } from "@/lib/format";
import {
  formatInteger,
  type UsageRecord,
  type UsageRecordsPage,
  usageRecordTotalTokens,
  usageSourceLabel,
} from "@/lib/usage";
import { cn, copyText } from "@/lib/utils";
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

type SortKey =
  | "time"
  | "project"
  | "session"
  | "agent"
  | "source"
  | "model"
  | "total"
  | "input"
  | "output"
  | "cacheRead"
  | "cacheWrite"
  | "turn";
type SortDir = "asc" | "desc";

interface ColumnSpec {
  key: SortKey;
  label: string;
  /** Responsive visibility for narrow screens (keeps 时间 / 模型 / 总 Token always visible). */
  hideClass?: string;
  align?: "right";
  headClass?: string;
  cellClass?: string;
}

const COLUMNS: ColumnSpec[] = [
  { key: "time", label: "时间", headClass: "w-[92px]" },
  { key: "project", label: "项目", hideClass: "hidden sm:table-cell", headClass: "max-w-[140px]" },
  { key: "session", label: "会话", hideClass: "hidden lg:table-cell", headClass: "max-w-[180px]" },
  { key: "agent", label: "Agent", hideClass: "hidden xl:table-cell" },
  { key: "source", label: "来源", hideClass: "hidden lg:table-cell" },
  { key: "model", label: "模型", headClass: "max-w-[220px]" },
  { key: "total", label: "总 Token", align: "right", headClass: "w-[92px]", cellClass: "font-medium text-foreground" },
  { key: "input", label: "输入", align: "right", hideClass: "hidden lg:table-cell", headClass: "w-[80px]" },
  { key: "output", label: "输出", align: "right", hideClass: "hidden lg:table-cell", headClass: "w-[80px]" },
  { key: "cacheRead", label: "缓存读", align: "right", hideClass: "hidden xl:table-cell", headClass: "w-[80px]" },
  { key: "cacheWrite", label: "缓存写", align: "right", hideClass: "hidden xl:table-cell", headClass: "w-[84px]" },
  { key: "turn", label: "轮次", align: "right", hideClass: "hidden lg:table-cell", headClass: "w-[56px]" },
];

const HEAD_CLASS = "h-control-sm px-3 text-2xs font-medium text-muted-foreground";
const CELL_CLASS = "px-3 py-3 text-xs";

function columnByKey(key: SortKey): ColumnSpec {
  const found = COLUMNS.find((column) => column.key === key);
  if (!found) throw new Error(`unknown usage column: ${key}`);
  return found;
}

function formatRecordTime(tsMs: number): string {
  if (!tsMs) return "—";
  const full = formatDateTime(tsMs);
  return full.length >= 19 ? full.slice(5) : full;
}

function sortValue(record: UsageRecord, key: SortKey): string | number {
  switch (key) {
    case "time":
      return record.ts_ms;
    case "total":
      return usageRecordTotalTokens(record);
    case "input":
      return record.input_tokens;
    case "output":
      return record.output_tokens;
    case "cacheRead":
      return record.cache_read_input_tokens;
    case "cacheWrite":
      return record.cache_creation_input_tokens;
    case "turn":
      return record.turn ?? -1;
    case "project":
      return (record.project_name ?? record.project_id ?? "").toLowerCase();
    case "session":
      return (record.session_title ?? record.session_id ?? "").toLowerCase();
    case "agent":
      return `${record.agent_type ?? ""}${record.agent_id ?? ""}`.toLowerCase();
    case "source":
      return usageSourceLabel(record.source).toLowerCase();
    case "model":
      return `${record.model}${record.provider ? ` ${record.provider}` : ""}`.toLowerCase();
    default:
      return "";
  }
}

function compareRecords(a: UsageRecord, b: UsageRecord, key: SortKey, dir: SortDir): number {
  const left = sortValue(a, key);
  const right = sortValue(b, key);
  const diff =
    typeof left === "number" && typeof right === "number"
      ? left - right
      : String(left).localeCompare(String(right), "zh-CN");
  return dir === "asc" ? diff : -diff;
}

function DetailField({ label, children, mono = true }: { label: string; children: React.ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0 space-y-1">
      <dt className="text-2xs text-muted-foreground">{label}</dt>
      <dd className={cn("min-w-0 break-all text-2xs text-foreground", mono && "font-mono")}>{children}</dd>
    </div>
  );
}

function RecordDetailRow({
  record,
  projectName,
  sessionTitle,
}: {
  record: UsageRecord;
  projectName: string | null;
  sessionTitle: string | null;
}) {
  const [copied, setCopied] = React.useState(false);
  const timerRef = React.useRef<number | null>(null);
  React.useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const handleCopy = async () => {
    const ok = await copyText(JSON.stringify(record, null, 2));
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopied(true);
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setCopied(false), 1600);
    toast.success("已复制调用记录 JSON");
  };

  return (
    <TableRow className="bg-muted/20 hover:bg-muted/20" data-testid={`usage-record-detail-${record.id}`}>
      <TableCell colSpan={COLUMNS.length + 1} className="px-4 py-3 whitespace-normal">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="text-2xs font-medium text-muted-foreground">调用明细详情</span>
          <Button
            type="button"
            variant="outline"
            size="xs"
            className="h-control-sm gap-1 px-2 text-2xs"
            onClick={() => void handleCopy()}
            data-testid={`usage-record-copy-${record.id}`}
          >
            {copied ? (
              <Check className="size-icon text-emerald-600 dark:text-emerald-400" />
            ) : (
              <Copy className="size-icon" />
            )}
            复制 JSON
          </Button>
        </div>
        <dl className="grid grid-cols-2 gap-x-4 gap-y-3 sm:grid-cols-3 lg:grid-cols-4">
          <DetailField label="完整时间">{record.ts_ms ? formatDateTime(record.ts_ms) : "—"}</DetailField>
          <DetailField label="来源">
            {usageSourceLabel(record.source)}（{record.source || "—"}）
          </DetailField>
          <DetailField label="记录 ID">{record.id}</DetailField>
          <DetailField label="项目">{projectName || record.project_id || "—"}</DetailField>
          <DetailField label="会话">{sessionTitle || record.session_id || "—"}</DetailField>
          <DetailField label="会话 ID">{record.session_id || "—"}</DetailField>
          <DetailField label="Run ID">{record.run_id || "—"}</DetailField>
          <DetailField label="Task ID">{record.task_id || "—"}</DetailField>
          <DetailField label="Agent">
            {record.agent_type || "—"}
            {record.agent_id ? ` · ${record.agent_id}` : ""}
          </DetailField>
          <DetailField label="父 Agent ID">{record.parent_agent_id || "—"}</DetailField>
          <DetailField label="模型">{record.model || "—"}</DetailField>
          <DetailField label="请求模型">{record.requested_model || "—"}</DetailField>
          <DetailField label="Provider">{record.provider || "—"}</DetailField>
          <DetailField label="轮次">{record.turn !== null ? String(record.turn) : "—"}</DetailField>
          <DetailField label="输入 Tokens">{formatInteger(record.input_tokens)}</DetailField>
          <DetailField label="输出 Tokens">{formatInteger(record.output_tokens)}</DetailField>
          <DetailField label="缓存读 Tokens">{formatInteger(record.cache_read_input_tokens)}</DetailField>
          <DetailField label="缓存写 Tokens">{formatInteger(record.cache_creation_input_tokens)}</DetailField>
          <DetailField label="总 Tokens">{formatInteger(usageRecordTotalTokens(record))}</DetailField>
        </dl>
      </TableCell>
    </TableRow>
  );
}

function RecordRow({
  record,
  projectNames,
  sessionTitles,
  expanded,
  onToggle,
}: {
  record: UsageRecord;
  projectNames?: ReadonlyMap<string, string>;
  sessionTitles?: ReadonlyMap<string, string>;
  expanded: boolean;
  onToggle: () => void;
}) {
  const total = usageRecordTotalTokens(record);
  const projectName = record.project_id
    ? (projectNames?.get(record.project_id) ?? record.project_name)
    : record.project_name;
  const sessionTitle = record.session_id
    ? (sessionTitles?.get(record.session_id) ?? record.session_title)
    : record.session_title;
  const visibility = (key: SortKey) => columnByKey(key).hideClass ?? "";

  return (
    <>
      <TableRow data-testid={`usage-record-row-${record.id}`} data-expanded={expanded ? "true" : undefined}>
        <TableCell className="w-8 px-2 py-3">
          <button
            type="button"
            onClick={onToggle}
            aria-expanded={expanded}
            aria-label={expanded ? "收起调用详情" : "展开调用详情"}
            title={expanded ? "收起调用详情" : "展开调用详情"}
            data-testid={`usage-record-expand-${record.id}`}
            className="flex size-control-xs items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
          >
            <ChevronDown
              className={cn("size-icon transition-transform", expanded && "rotate-180")}
              aria-hidden="true"
            />
          </button>
        </TableCell>
        <TableCell className={cn(CELL_CLASS, visibility("time"))}>
          <span className="text-2xs tabular-nums text-muted-foreground" title={formatDateTime(record.ts_ms)}>
            {formatRecordTime(record.ts_ms)}
          </span>
        </TableCell>
        <TableCell className={cn(CELL_CLASS, visibility("project"))}>
          <UsageProjectLabel
            projectId={record.project_id}
            projectName={projectName}
            projectExists={record.project_exists}
          />
        </TableCell>
        <TableCell className={cn(CELL_CLASS, visibility("session"))}>
          <UsageSessionLink
            sessionId={record.session_id}
            sessionTitle={sessionTitle}
            projectId={record.project_id}
            sessionExists={record.session_exists}
            showId
          />
        </TableCell>
        <TableCell className={cn(CELL_CLASS, visibility("agent"))}>
          <UsageAgentCell agentId={record.agent_id} agentType={record.agent_type} />
        </TableCell>
        <TableCell className={cn(CELL_CLASS, visibility("source"))}>
          <UsageSourceBadge source={record.source} />
        </TableCell>
        <TableCell className={cn(CELL_CLASS, visibility("model"))}>
          <UsageModelCell model={record.model} requestedModel={record.requested_model} provider={record.provider} />
        </TableCell>
        <TableCell
          className={cn(CELL_CLASS, "text-right tabular-nums", visibility("total"), "font-medium text-foreground")}
        >
          <UsageTokenValue value={total} />
        </TableCell>
        <TableCell className={cn(CELL_CLASS, "text-right tabular-nums", visibility("input"))}>
          <UsageTokenValue value={record.input_tokens} />
        </TableCell>
        <TableCell className={cn(CELL_CLASS, "text-right tabular-nums", visibility("output"))}>
          <UsageTokenValue value={record.output_tokens} />
        </TableCell>
        <TableCell className={cn(CELL_CLASS, "text-right tabular-nums", visibility("cacheRead"))}>
          <UsageTokenValue value={record.cache_read_input_tokens} />
        </TableCell>
        <TableCell className={cn(CELL_CLASS, "text-right tabular-nums", visibility("cacheWrite"))}>
          <UsageTokenValue value={record.cache_creation_input_tokens} />
        </TableCell>
        <TableCell className={cn(CELL_CLASS, "text-right tabular-nums text-muted-foreground", visibility("turn"))}>
          {record.turn !== null ? record.turn : "—"}
        </TableCell>
      </TableRow>
      {expanded ? (
        <RecordDetailRow record={record} projectName={projectName ?? null} sessionTitle={sessionTitle ?? null} />
      ) : null}
    </>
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
  const items = React.useMemo(() => records?.items ?? [], [records?.items]);
  const total = records?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / Math.max(1, limit)));
  const currentPage = Math.min(totalPages, Math.floor(Math.max(0, offset) / Math.max(1, limit)) + 1);
  const rangeStart = total > 0 && items.length > 0 ? offset + 1 : 0;
  const rangeEnd = items.length > 0 ? offset + items.length : 0;
  const canPrev = offset > 0 && !recordsLoading;
  const canNext = offset + limit < total && !recordsLoading;
  const hasError = Boolean(error);
  const [sortKey, setSortKey] = React.useState<SortKey | null>(null);
  const [sortDir, setSortDir] = React.useState<SortDir>("desc");
  const [expandedId, setExpandedId] = React.useState<string | null>(null);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
      return;
    }
    setSortKey(key);
    setSortDir(key === "time" || key === "total" || key === "input" || key === "output" ? "desc" : "asc");
  };

  const sortedItems = React.useMemo(() => {
    if (!sortKey) return items;
    return [...items].sort((a, b) => compareRecords(a, b, sortKey, sortDir));
  }, [items, sortKey, sortDir]);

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
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold">调用明细</h2>
          <span className="text-2xs tabular-nums text-muted-foreground" data-testid="usage-records-count">
            {countLabel}
          </span>
          {sortKey ? (
            <button
              type="button"
              onClick={() => setSortKey(null)}
              className="text-2xs text-muted-foreground hover:text-foreground hover:underline"
              title="恢复后端默认排序（按时间倒序）"
              data-testid="usage-records-sort-reset"
            >
              当前按「{columnByKey(sortKey).label}」{sortDir === "asc" ? "升序" : "降序"} · 点击重置
            </button>
          ) : null}
        </div>
        {recordsLoading && !loading ? (
          <span className="inline-flex items-center gap-2 text-2xs text-muted-foreground">
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            更新中…
          </span>
        ) : null}
      </div>

      {loading ? (
        <div className="space-y-2 p-4">
          {["r1", "r2", "r3", "r4", "r5", "r6"].map((key) => (
            <Skeleton key={key} className="h-control-sm w-full" />
          ))}
        </div>
      ) : (
        <>
          {hasError ? (
            <div
              role="alert"
              data-testid="usage-records-error"
              className="flex flex-wrap items-center justify-between gap-2 border-b border-destructive/20 bg-destructive/5 px-4 py-3 text-xs text-destructive"
            >
              <span className="flex min-w-0 items-center gap-2">
                <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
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
                  className="h-control-sm shrink-0"
                >
                  {recordsLoading ? (
                    <Loader2 className="size-icon animate-spin" />
                  ) : (
                    <RefreshCw className="size-icon" />
                  )}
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
                    <TableHead className="h-control-sm w-8 px-2">
                      <span className="sr-only">展开详情</span>
                    </TableHead>
                    {COLUMNS.map((column) => {
                      const active = sortKey === column.key;
                      const Icon = active ? (sortDir === "asc" ? ArrowUp : ArrowDown) : ArrowUpDown;
                      return (
                        <TableHead
                          key={column.key}
                          className={cn(HEAD_CLASS, column.hideClass, column.headClass)}
                          aria-sort={active ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
                        >
                          <button
                            type="button"
                            onClick={() => toggleSort(column.key)}
                            title={`按「${column.label}」排序（对当前页）`}
                            data-testid={`usage-sort-${column.key}`}
                            className={cn(
                              "flex w-full items-center gap-1 rounded-sm text-left outline-none transition-colors hover:text-foreground focus-visible:ring-1 focus-visible:ring-ring",
                              column.align === "right" && "justify-end",
                              active && "font-semibold text-foreground",
                            )}
                          >
                            <span>{column.label}</span>
                            <Icon
                              className={cn("size-icon shrink-0", active ? "opacity-100" : "opacity-45")}
                              aria-hidden="true"
                            />
                          </button>
                        </TableHead>
                      );
                    })}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sortedItems.map((record) => (
                    <RecordRow
                      key={record.id}
                      record={record}
                      projectNames={projectNames}
                      sessionTitles={sessionTitles}
                      expanded={expandedId === record.id}
                      onToggle={() => setExpandedId((prev) => (prev === record.id ? null : record.id))}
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
          className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-3 text-2xs text-muted-foreground"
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
              className="h-control-sm gap-1 px-2 text-2xs"
            >
              <ChevronLeft className="size-icon" aria-hidden="true" />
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
              className="h-control-sm gap-1 px-2 text-2xs"
            >
              下一页
              <ChevronRight className="size-icon" aria-hidden="true" />
            </Button>
          </div>
        </div>
      ) : null}
    </Card>
  );
}
