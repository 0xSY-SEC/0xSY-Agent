"use client";

import { CircleAlert, Download, Loader2, RefreshCw } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api";
import {
  type AssetRecord,
  type AssetScopeParams,
  type DueDiligenceReport,
  exportDueDiligenceReport,
  formatAssetAttribute,
  getDueDiligenceReport,
  triggerBlobDownload,
} from "@/lib/assets";
import { formatDateTime } from "@/lib/format";
import { cn, errorMessage, isAbortError, isRecord } from "@/lib/utils";

const RISK_RATING_STYLES: Record<string, string> = {
  低风险: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  需要关注: "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200",
  高风险: "border-destructive/50 bg-destructive/10 text-destructive",
};

const DIMENSION_STATUS_LABELS: Record<string, string> = {
  ok: "已获取",
  no_records: "无记录",
  failed: "查询失败",
  not_queried: "未查询",
};

const BASIC_INFO_FIELDS: Array<{ key: string; label: string; wide?: boolean }> = [
  { key: "name", label: "企业全称" },
  { key: "credit_code", label: "统一社会信用代码" },
  { key: "legal_person", label: "法定代表人" },
  { key: "registered_capital", label: "注册资本" },
  { key: "establish_date", label: "成立日期" },
  { key: "status", label: "登记状态" },
  { key: "industry", label: "所属行业" },
  { key: "address", label: "注册地址", wide: true },
  { key: "business_scope", label: "经营范围", wide: true },
];

const RISK_INFO_ORDER = [
  "executed",
  "dishonest",
  "limit_consumption",
  "abnormal_operation",
  "administrative_penalty",
  "serious_illegal",
];

const EQUITY_COLUMNS = [
  { key: "name", label: "股东" },
  { key: "type", label: "类型" },
  { key: "ratio", label: "持股比例" },
  { key: "subscribed_capital", label: "认缴出资额" },
  { key: "contribution_date", label: "出资日期" },
  { key: "credit_code", label: "统一社会信用代码" },
];

const PERSONNEL_COLUMNS = [
  { key: "name", label: "姓名" },
  { key: "position", label: "职务" },
];

const INVESTMENT_COLUMNS = [
  { key: "name", label: "被投资企业" },
  { key: "ratio", label: "投资比例" },
  { key: "amount", label: "投资金额" },
  { key: "status", label: "状态" },
];

const CHANGE_COLUMNS = [
  { key: "date", label: "日期" },
  { key: "item", label: "变更事项" },
  { key: "before", label: "变更前" },
  { key: "after", label: "变更后" },
];

function dimensionStatusLabel(status: string): string {
  return DIMENSION_STATUS_LABELS[status] ?? status;
}

function valueText(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string") return value.trim() || "—";
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return formatAssetAttribute(value);
}

function recordText(record: Record<string, unknown>, keys: string[]): string {
  for (const key of keys) {
    const value = record[key];
    if (value !== null && value !== undefined && String(value).trim() !== "") return valueText(value);
  }
  return "—";
}

function keyedValues<T>(items: T[], base: (item: T) => string): Array<{ item: T; key: string }> {
  const counts = new Map<string, number>();
  return items.map((item) => {
    const prefix = base(item) || "item";
    const occurrence = (counts.get(prefix) ?? 0) + 1;
    counts.set(prefix, occurrence);
    return { item, key: `${prefix}#${occurrence}` };
  });
}

function ReportSection({
  title,
  count,
  testId,
  children,
}: {
  title: string;
  count?: number;
  testId: string;
  children: React.ReactNode;
}) {
  return (
    <section className="space-y-2" data-testid={testId}>
      <h3 className="text-xs font-semibold text-foreground">
        {title}
        {typeof count === "number" ? (
          <span className="ml-1 font-mono text-[10px] font-normal text-muted-foreground">（{count}）</span>
        ) : null}
      </h3>
      {children}
    </section>
  );
}

function RecordTable({
  items,
  total,
  columns,
  emptyText,
}: {
  items: Array<Record<string, unknown>>;
  total: number;
  columns: Array<{ key: string; label: string }>;
  emptyText: string;
}) {
  if (items.length === 0) {
    return <p className="text-[11px] text-muted-foreground">{emptyText}</p>;
  }
  const rowItems = keyedValues(items, (item) => {
    try {
      return JSON.stringify(item).slice(0, 80);
    } catch {
      return "record";
    }
  });
  return (
    <div className="space-y-1.5">
      <div className="overflow-x-auto rounded-md border border-border/60">
        <table className="w-full text-left text-[11px]">
          <thead className="bg-muted/40 text-[10px] text-muted-foreground">
            <tr>
              {columns.map((column) => (
                <th key={column.key} className="px-2 py-1.5 font-medium whitespace-nowrap">
                  {column.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rowItems.map(({ item, key }) => {
              const hasColumn = columns.some((column) => {
                const value = item[column.key];
                return value !== null && value !== undefined && String(value).trim() !== "";
              });
              if (!hasColumn && item.record !== undefined) {
                return (
                  <tr key={`${key}-record`} className="border-t border-border/50">
                    <td colSpan={columns.length} className="px-2 py-1.5">
                      <pre className="scrollbar-thin max-h-40 overflow-auto font-mono text-[10px] leading-relaxed whitespace-pre-wrap break-all">
                        {formatAssetAttribute(item.record)}
                      </pre>
                    </td>
                  </tr>
                );
              }
              return (
                <tr key={`${key}-row`} className="border-t border-border/50 align-top">
                  {columns.map((column) => (
                    <td key={column.key} className="max-w-[260px] px-2 py-1.5 break-words text-foreground">
                      {recordText(item, [column.key])}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {total > items.length ? (
        <p className="text-[10px] text-muted-foreground">
          仅展示前 {items.length} 条，共 {total} 条。
        </p>
      ) : null}
    </div>
  );
}

export interface DueDiligenceReportPanelProps {
  detail: AssetRecord;
  projectId: string | null;
  sessionId: string | null;
}

/** Structured due diligence report view (replaces the raw attribute list for report assets). */
export function DueDiligenceReportPanel({ detail, projectId, sessionId }: DueDiligenceReportPanelProps) {
  const reportId = detail.value.trim() || detail.id;
  const scope = React.useMemo<AssetScopeParams>(() => {
    if (projectId || sessionId) return { project_id: projectId, session_id: sessionId };
    if (detail.project_id) return { project_id: detail.project_id, session_id: null };
    if (detail.session_id) return { project_id: null, session_id: detail.session_id };
    return { project_id: null, session_id: null, unassigned: true };
  }, [projectId, sessionId, detail.project_id, detail.session_id]);

  const [report, setReport] = React.useState<DueDiligenceReport | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<{ notFound: boolean; message: string } | null>(null);
  const [retryNonce, setRetryNonce] = React.useState(0);
  const [downloading, setDownloading] = React.useState(false);
  const [downloadError, setDownloadError] = React.useState<string | null>(null);
  const seqRef = React.useRef(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: retryNonce is a deliberate refetch trigger
  React.useEffect(() => {
    const seq = ++seqRef.current;
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    setDownloadError(null);
    setReport(null);
    getDueDiligenceReport(reportId, { ...scope, signal: controller.signal })
      .then((data) => {
        if (seq !== seqRef.current || controller.signal.aborted) return;
        setReport(data);
      })
      .catch((err: unknown) => {
        if (seq !== seqRef.current || controller.signal.aborted || isAbortError(err)) return;
        setError({
          notFound: err instanceof ApiError && err.status === 404,
          message: errorMessage(err),
        });
      })
      .finally(() => {
        if (seq === seqRef.current && !controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [reportId, scope, retryNonce]);

  const handleDownload = async () => {
    if (downloading) return;
    setDownloading(true);
    setDownloadError(null);
    try {
      const file = await exportDueDiligenceReport(reportId, scope);
      triggerBlobDownload(file.blob, file.filename);
    } catch (err) {
      const message = errorMessage(err);
      setDownloadError(message);
      toast.error("下载尽调报告失败", { description: message });
    } finally {
      setDownloading(false);
    }
  };

  if (loading && !report) {
    return (
      <div className="space-y-3" role="status" aria-label="正在加载尽调报告" data-testid="dd-report-loading">
        <Skeleton className="h-7 w-2/3" />
        <Skeleton className="h-5 w-1/2" />
        <Skeleton className="h-24 w-full rounded-md" />
        <Skeleton className="h-32 w-full rounded-md" />
        <Skeleton className="h-24 w-full rounded-md" />
      </div>
    );
  }

  if (error && !report) {
    return (
      <div
        className="flex flex-col items-center gap-3 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-8 text-center"
        role="alert"
        data-testid="dd-report-error"
      >
        <CircleAlert className="size-icon-md text-destructive" aria-hidden="true" />
        <p className="text-xs font-medium text-destructive">
          {error.notFound ? "尽调报告不存在或已被删除" : "加载尽调报告失败"}
        </p>
        <p className="max-w-full text-[11px] break-words text-muted-foreground">{error.message}</p>
        <Button type="button" variant="outline" size="sm" onClick={() => setRetryNonce((n) => n + 1)}>
          <RefreshCw className="size-icon" aria-hidden="true" />
          重试
        </Button>
      </div>
    );
  }

  if (!report) return null;

  const riskClass = RISK_RATING_STYLES[report.risk_rating] ?? "border-border bg-muted text-muted-foreground";
  const missingDimensions = report.dimension_status.filter(
    (item) => item.status !== "ok" && item.status !== "no_records",
  );
  const extraBasicKeys = Object.keys(report.basic_info).filter(
    (key) => key !== "record_count" && !BASIC_INFO_FIELDS.some((field) => field.key === key),
  );
  const riskKeys = [
    ...RISK_INFO_ORDER.filter((key) => Object.hasOwn(report.risk_info, key)),
    ...Object.keys(report.risk_info).filter((key) => !RISK_INFO_ORDER.includes(key)),
  ];
  const riskEntries = riskKeys
    .map((key) => ({ key, entry: report.risk_info[key] }))
    .filter((item): item is { key: string; entry: Record<string, unknown> } => isRecord(item.entry));
  const warningItems = keyedValues(report.warnings, (warning) => warning.slice(0, 40));
  const suggestionItems = keyedValues(report.suggestions, (suggestion) => suggestion.slice(0, 40));

  return (
    <div className="space-y-4" data-testid="dd-report-view">
      <section className="space-y-2">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base leading-snug font-semibold text-foreground" data-testid="dd-company-name">
                {report.company_name}
              </h2>
              <Badge variant="outline" className={cn("font-medium", riskClass)} data-testid="dd-risk-rating">
                风险评级：{report.risk_rating}
              </Badge>
              {report.partial ? (
                <Badge
                  variant="outline"
                  className="border-amber-500/40 bg-amber-500/10 font-normal text-amber-800 dark:text-amber-200"
                  data-testid="dd-partial-badge"
                >
                  部分维度未获取
                </Badge>
              ) : null}
            </div>
            <p className="text-xs text-muted-foreground">
              统一社会信用代码：
              <span className="font-mono text-foreground" data-testid="dd-credit-code">
                {report.credit_code || "未获取"}
              </span>
            </p>
            <p className="text-[11px] text-muted-foreground">
              报告 ID <span className="font-mono">{report.report_id || reportId}</span>
              {report.entid ? (
                <>
                  {" · "}企业标识 <span className="font-mono">{report.entid}</span>
                </>
              ) : null}
              {" · "}查询次数{" "}
              <span className="font-mono tabular-nums">
                {report.queries_used}/{report.queries_limit}
              </span>
              {report.queried_at ? ` · 查询时间 ${formatDateTime(report.queried_at)}` : null}
            </p>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void handleDownload()}
            disabled={downloading}
            data-testid="dd-export-markdown"
            className="h-control-sm shrink-0 gap-1 text-xs"
          >
            {downloading ? (
              <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            ) : (
              <Download className="size-icon" aria-hidden="true" />
            )}
            {downloading ? "下载中…" : "下载 Markdown"}
          </Button>
        </div>
        {downloadError ? (
          <p className="break-words text-[11px] text-destructive" role="alert" data-testid="dd-export-error">
            下载失败：{downloadError}
          </p>
        ) : null}
      </section>

      {report.partial || missingDimensions.length > 0 ? (
        <div
          className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] leading-relaxed text-amber-800 dark:text-amber-200"
          role="alert"
          data-testid="dd-partial-warning"
        >
          <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
          <div className="min-w-0 space-y-1">
            <p className="font-medium">报告不完整：以下维度未能获取</p>
            {missingDimensions.length > 0 ? (
              <ul className="list-disc space-y-0.5 pl-4">
                {missingDimensions.map((item) => (
                  <li key={item.dimension} className="break-words">
                    <span className="font-medium">{item.label}</span>：{dimensionStatusLabel(item.status)}
                    {item.error ? `（${item.error}）` : ""}
                  </li>
                ))}
              </ul>
            ) : (
              <p>部分维度未获取，现有结论仅基于已获取的数据。</p>
            )}
            {report.warnings.length > 0 ? (
              <ul className="list-disc space-y-0.5 pl-4 text-[10px]">
                {warningItems.map(({ item: warning, key }) => (
                  <li key={key} className="break-words">
                    {warning}
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        </div>
      ) : null}

      <ReportSection title="风险评级与依据" testId="dd-rating-section">
        <div className="space-y-2 rounded-md border border-border/60 bg-muted/20 p-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-mono text-muted-foreground">
              风险得分 <span className="font-semibold text-foreground">{report.risk_score}</span>
            </span>
            <span className="text-[11px] text-muted-foreground">评级依据汇总（{report.rating_basis.length} 项）</span>
          </div>
          <p
            className="text-xs leading-relaxed break-words whitespace-pre-wrap text-foreground"
            data-testid="dd-rating-summary"
          >
            {report.rating_basis_summary || "—"}
          </p>
          {report.rating_basis.length > 0 ? (
            <div className="overflow-x-auto rounded-md border border-border/60 bg-background/50">
              <table className="w-full text-left text-[11px]">
                <thead className="bg-muted/40 text-[10px] text-muted-foreground">
                  <tr>
                    <th className="px-2 py-1.5 font-medium">风险维度</th>
                    <th className="px-2 py-1.5 font-medium">是否获取</th>
                    <th className="px-2 py-1.5 font-medium">记录数</th>
                    <th className="px-2 py-1.5 font-medium">严重程度</th>
                    <th className="px-2 py-1.5 font-medium">权重</th>
                    <th className="px-2 py-1.5 font-medium">计入分值</th>
                    <th className="px-2 py-1.5 font-medium">说明</th>
                  </tr>
                </thead>
                <tbody>
                  {report.rating_basis.map((basis) => (
                    <tr key={basis.dimension} className="border-t border-border/50 align-top">
                      <td className="px-2 py-1.5 whitespace-nowrap text-foreground">{basis.label}</td>
                      <td className="px-2 py-1.5 whitespace-nowrap">{basis.queried ? "是" : "否"}</td>
                      <td className="px-2 py-1.5 font-mono tabular-nums">
                        {basis.record_count === null ? "—" : basis.record_count}
                      </td>
                      <td className="px-2 py-1.5 whitespace-nowrap">{basis.severity || "—"}</td>
                      <td className="px-2 py-1.5 font-mono tabular-nums">{basis.weight}</td>
                      <td className="px-2 py-1.5 font-mono tabular-nums">{basis.contribution}</td>
                      <td className="max-w-[220px] px-2 py-1.5 break-words text-muted-foreground">
                        {basis.note || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
          {report.rating_rules ? (
            <details className="text-[11px] text-muted-foreground">
              <summary className="cursor-pointer select-none">评级规则</summary>
              <p className="mt-1 leading-relaxed break-words whitespace-pre-wrap">{report.rating_rules}</p>
            </details>
          ) : null}
        </div>
      </ReportSection>

      <ReportSection title="基本信息" testId="dd-basic-info">
        <dl className="grid grid-cols-1 gap-2 rounded-md border border-border/60 bg-muted/20 p-3 sm:grid-cols-2">
          {BASIC_INFO_FIELDS.map((field) => (
            <div key={field.key} className={cn("min-w-0 space-y-0.5", field.wide && "sm:col-span-2")}>
              <dt className="text-[10px] text-muted-foreground">{field.label}</dt>
              <dd className="text-xs leading-relaxed break-words whitespace-pre-wrap text-foreground">
                {valueText(report.basic_info[field.key])}
              </dd>
            </div>
          ))}
          {extraBasicKeys.map((key) => (
            <div key={key} className="min-w-0 space-y-0.5">
              <dt className="font-mono text-[10px] text-muted-foreground">{key}</dt>
              <dd className="text-xs leading-relaxed break-words whitespace-pre-wrap text-foreground">
                {valueText(report.basic_info[key])}
              </dd>
            </div>
          ))}
        </dl>
      </ReportSection>

      <ReportSection title="股权结构" count={report.equity_structure_total} testId="dd-equity-structure">
        <RecordTable
          items={report.equity_structure}
          total={report.equity_structure_total}
          columns={EQUITY_COLUMNS}
          emptyText="暂无股东记录（或该维度未获取）。"
        />
      </ReportSection>

      <ReportSection title="主要人员" count={report.key_personnel_total} testId="dd-key-personnel">
        <RecordTable
          items={report.key_personnel}
          total={report.key_personnel_total}
          columns={PERSONNEL_COLUMNS}
          emptyText="暂无主要人员记录（或该维度未获取）。"
        />
      </ReportSection>

      <ReportSection title="对外投资" count={report.investments_total} testId="dd-investments">
        <RecordTable
          items={report.investments}
          total={report.investments_total}
          columns={INVESTMENT_COLUMNS}
          emptyText="暂无对外投资记录（或该维度未获取）。"
        />
      </ReportSection>

      <ReportSection title="近期变更" count={report.recent_changes_total} testId="dd-recent-changes">
        <RecordTable
          items={report.recent_changes}
          total={report.recent_changes_total}
          columns={CHANGE_COLUMNS}
          emptyText="暂无工商变更记录（或该维度未获取）。"
        />
      </ReportSection>

      <ReportSection title="风险信息" testId="dd-risk-info">
        {riskEntries.length === 0 ? (
          <p className="text-[11px] text-muted-foreground">暂无风险信息。</p>
        ) : (
          <div className="space-y-2">
            {riskEntries.map(({ key, entry }) => {
              const label = typeof entry.label === "string" ? entry.label : key;
              const status = typeof entry.status === "string" ? entry.status : "not_queried";
              const count = typeof entry.record_count === "number" ? entry.record_count : null;
              const severity = typeof entry.severity === "string" ? entry.severity : "";
              const weight = typeof entry.weight === "number" ? entry.weight : null;
              const recordError = typeof entry.error === "string" ? entry.error : null;
              const records = Array.isArray(entry.records) ? entry.records : [];
              const recordItems = keyedValues(records, (record) => {
                if (typeof record === "string") return record.slice(0, 48);
                try {
                  return JSON.stringify(record).slice(0, 48);
                } catch {
                  return "record";
                }
              });
              const truncated = entry.records_truncated === true;
              return (
                <div key={key} className="space-y-1.5 rounded-md border border-border/60 bg-muted/20 p-2.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-medium text-foreground">{label}</span>
                    <Badge
                      variant="outline"
                      className={cn(
                        "font-normal",
                        status === "failed" || status === "not_queried"
                          ? "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200"
                          : status === "ok"
                            ? "border-destructive/40 bg-destructive/10 text-destructive"
                            : "border-border bg-muted text-muted-foreground",
                      )}
                    >
                      {dimensionStatusLabel(status)}
                      {count !== null ? ` · ${count} 条` : ""}
                    </Badge>
                    {severity || weight !== null ? (
                      <span className="text-[10px] text-muted-foreground">
                        {severity ? `严重程度 ${severity}` : ""}
                        {severity && weight !== null ? " · " : ""}
                        {weight !== null ? `权重 ${weight}/条` : ""}
                      </span>
                    ) : null}
                  </div>
                  {recordError ? (
                    <p className="break-words text-[11px] text-amber-700 dark:text-amber-300">
                      未能获取原因：{recordError}
                    </p>
                  ) : null}
                  {records.length > 0 ? (
                    <ol className="space-y-1">
                      {recordItems.map(({ item: record, key: recordKey }) => (
                        <li key={recordKey} className="rounded-sm border border-border/50 bg-background/60 p-1.5">
                          {typeof record === "string" ? (
                            <p className="text-[11px] leading-relaxed break-words whitespace-pre-wrap text-foreground">
                              {record}
                            </p>
                          ) : (
                            <pre className="scrollbar-thin max-h-40 overflow-auto font-mono text-[10px] leading-relaxed whitespace-pre-wrap break-all text-foreground">
                              {formatAssetAttribute(record)}
                            </pre>
                          )}
                        </li>
                      ))}
                    </ol>
                  ) : status === "ok" || status === "no_records" ? (
                    <p className="text-[11px] text-muted-foreground">未发现记录。</p>
                  ) : null}
                  {truncated && count !== null ? (
                    <p className="text-[10px] text-muted-foreground">
                      共 {count} 条，仅列出前 {records.length} 条。
                    </p>
                  ) : null}
                </div>
              );
            })}
          </div>
        )}
      </ReportSection>

      <ReportSection title="综合判断" testId="dd-comprehensive-judgment">
        <p className="rounded-md border border-border/60 bg-muted/20 p-3 text-xs leading-relaxed break-words whitespace-pre-wrap text-foreground">
          {report.comprehensive_judgment || "—"}
        </p>
      </ReportSection>

      <ReportSection title="建议" testId="dd-suggestions">
        {report.suggestions.length === 0 ? (
          <p className="text-[11px] text-muted-foreground">（无建议）</p>
        ) : (
          <ol className="list-decimal space-y-1 rounded-md border border-border/60 bg-muted/20 p-3 pl-7 text-xs leading-relaxed text-foreground">
            {suggestionItems.map(({ item: suggestion, key }) => (
              <li key={key} className="break-words whitespace-pre-wrap">
                {suggestion}
              </li>
            ))}
          </ol>
        )}
      </ReportSection>
    </div>
  );
}
