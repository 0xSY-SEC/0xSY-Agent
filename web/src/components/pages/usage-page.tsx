"use client";

import { CircleAlert, Download, Gauge, Loader2, RefreshCw } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { ErrorState, PageContainer, PageHeader } from "@/components/page-chrome";
import {
  isUnassignedFilter,
  PROJECT_FILTER_ACTIVE,
  PROJECT_FILTER_ALL,
  resolveProjectFilterId,
} from "@/components/projects/project-filter";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { UsageBreakdown } from "@/components/usage/usage-breakdown";
import { UsageFilterBar } from "@/components/usage/usage-filter-bar";
import { UsageKpiCards } from "@/components/usage/usage-kpi-cards";
import { UsageRecordsTable } from "@/components/usage/usage-records-table";
import { UsageTrendChart } from "@/components/usage/usage-trend-chart";
import { useUsage } from "@/hooks/use-usage";
import { formatDateTime } from "@/lib/format";
import {
  customTimeRangeError,
  downloadUsageCsv,
  normalizeUsageProjectToken,
  resolveUsageQuery,
  USAGE_PAGE_SIZE,
  USAGE_SOURCES,
  type UsageFilterProject,
  type UsageQueryInput,
  type UsageRange,
} from "@/lib/usage";
import { cn, errorMessage } from "@/lib/utils";

function toDateTimeLocal(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function UsagePage() {
  const { projects: storeProjects, sessions: storeSessions, activeProjectId } = useAppStore();

  const [range, setRange] = React.useState<UsageRange>("7d");
  const [customFrom, setCustomFrom] = React.useState("");
  const [customTo, setCustomTo] = React.useState("");
  const [projectToken, setProjectToken] = React.useState(PROJECT_FILTER_ACTIVE);
  const [modelFilter, setModelFilter] = React.useState("all");
  const [sourceFilter, setSourceFilter] = React.useState("all");
  const [keywordInput, setKeywordInput] = React.useState("");
  const [keyword, setKeyword] = React.useState("");
  const [offset, setOffset] = React.useState(0);
  const [exporting, setExporting] = React.useState(false);

  const mountedRef = React.useRef(true);
  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Debounce the session / agent id keyword box before it becomes a filter.
  React.useEffect(() => {
    const trimmed = keywordInput.trim();
    if (trimmed === keyword) return;
    const timer = window.setTimeout(() => {
      setKeyword(trimmed);
      setOffset(0);
    }, 300);
    return () => window.clearTimeout(timer);
  }, [keywordInput, keyword]);

  // Normalize a stale `project:<id>` filter against the loaded project list before building the
  // query/export input, so a deleted project never reaches the API while the UI shows 全部项目.
  const normalizedProjectToken = React.useMemo(
    () => normalizeUsageProjectToken(projectToken, storeProjects, PROJECT_FILTER_ALL),
    [projectToken, storeProjects],
  );
  const unassigned = isUnassignedFilter(normalizedProjectToken);
  const projectId = unassigned ? null : resolveProjectFilterId(normalizedProjectToken, activeProjectId);

  const queryInput = React.useMemo<UsageQueryInput>(
    () => ({
      range,
      customFrom,
      customTo,
      projectId,
      unassigned,
      model: modelFilter !== "all" ? modelFilter : null,
      source: sourceFilter !== "all" ? sourceFilter : null,
      keyword,
    }),
    [range, customFrom, customTo, projectId, unassigned, modelFilter, sourceFilter, keyword],
  );

  const customRangeError = range === "custom" ? customTimeRangeError(customFrom, customTo) : null;

  const {
    overview,
    records,
    filters,
    loading,
    recordsLoading,
    refreshing,
    error,
    recordsError,
    filtersError,
    filtersLoading,
    retryFilters,
    lastUpdatedAt,
    refresh,
  } = useUsage({
    input: queryInput,
    offset,
    limit: USAGE_PAGE_SIZE,
    enabled: customRangeError === null,
    onOffsetRollback: setOffset,
  });

  // Current project names come from the store, then /api/usage/filters; the overview row's name
  // is only a fallback for deleted projects. This keeps filter options and tables consistent.
  const projectOptions = React.useMemo<UsageFilterProject[]>(() => {
    const byId = new Map<string, UsageFilterProject>();
    const add = (id: string | null | undefined, name: string | null | undefined) => {
      const key = (id ?? "").trim();
      if (!key || byId.has(key)) return;
      byId.set(key, { id: key, name: (name ?? "").trim() || key });
    };
    for (const project of storeProjects) add(project.id, project.name);
    for (const project of filters?.projects ?? []) add(project.id, project.name);
    for (const row of overview?.by_project ?? []) add(row.project_id, row.project_name);
    if (projectId) add(projectId, null);
    return Array.from(byId.values());
  }, [storeProjects, filters, overview, projectId]);

  const projectNames = React.useMemo(
    () => new Map(projectOptions.map((project) => [project.id, project.name])),
    [projectOptions],
  );

  const sessionTitles = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const session of storeSessions) {
      const title = session.title.trim();
      if (session.id && title) map.set(session.id, title);
    }
    return map;
  }, [storeSessions]);

  const modelOptions = React.useMemo(() => {
    const out: string[] = [];
    const add = (value: string | null | undefined) => {
      const model = (value ?? "").trim();
      if (model && !out.includes(model)) out.push(model);
    };
    for (const model of filters?.models ?? []) add(model);
    for (const row of overview?.by_model ?? []) add(row.model);
    if (modelFilter !== "all") add(modelFilter);
    return out;
  }, [filters, overview, modelFilter]);

  const sourceOptions = React.useMemo(() => {
    const out: string[] = USAGE_SOURCES.map((entry) => entry.value);
    for (const source of filters?.sources ?? []) {
      if (source && !out.includes(source)) out.push(source);
    }
    if (sourceFilter !== "all" && !out.includes(sourceFilter)) out.push(sourceFilter);
    return out;
  }, [filters, sourceFilter]);

  const handleRangeChange = React.useCallback((value: UsageRange) => {
    setRange(value);
    setOffset(0);
    if (value === "custom") {
      const now = Date.now();
      const start = new Date(now);
      const fromMs = new Date(start.getFullYear(), start.getMonth(), start.getDate() - 6).getTime();
      setCustomFrom((current) => (current ? current : toDateTimeLocal(fromMs)));
      // Keep `customTo` empty by default so it means "up to now" instead of freezing at the click minute.
    }
  }, []);

  const handleCustomFromChange = React.useCallback((value: string) => {
    setCustomFrom(value);
    setOffset(0);
  }, []);

  const handleCustomToChange = React.useCallback((value: string) => {
    setCustomTo(value);
    setOffset(0);
  }, []);

  const handleProjectTokenChange = React.useCallback((value: string) => {
    setProjectToken(value);
    setOffset(0);
  }, []);

  // Persist the normalized token once the project list resolves a previously pinned project as
  // missing (deleted / renamed) so the filter state and the requests stay in sync.
  React.useEffect(() => {
    if (normalizedProjectToken !== projectToken) handleProjectTokenChange(normalizedProjectToken);
  }, [normalizedProjectToken, projectToken, handleProjectTokenChange]);

  const handleModelChange = React.useCallback((value: string) => {
    setModelFilter(value);
    setOffset(0);
  }, []);

  const handleSourceChange = React.useCallback((value: string) => {
    setSourceFilter(value);
    setOffset(0);
  }, []);

  const handleReset = React.useCallback(() => {
    setRange("7d");
    setCustomFrom("");
    setCustomTo("");
    setProjectToken(PROJECT_FILTER_ACTIVE);
    setModelFilter("all");
    setSourceFilter("all");
    setKeywordInput("");
    setKeyword("");
    setOffset(0);
  }, []);

  const hasNonDefaultFilters =
    range !== "7d" ||
    normalizedProjectToken !== PROJECT_FILTER_ACTIVE ||
    modelFilter !== "all" ||
    sourceFilter !== "all" ||
    keywordInput.trim() !== "" ||
    keyword !== "";

  const handleExport = React.useCallback(async () => {
    if (customRangeError) {
      toast.error("无法导出 CSV", { description: customRangeError });
      return;
    }
    setExporting(true);
    try {
      const apiQuery = resolveUsageQuery(queryInput, filters?.agents ?? [], Date.now(), {
        agentsKnown: filters !== null,
      });
      await downloadUsageCsv(apiQuery);
    } catch (err) {
      toast.error("导出 CSV 失败", { description: errorMessage(err) });
    } finally {
      if (mountedRef.current) setExporting(false);
    }
  }, [queryInput, filters, customRangeError]);

  const initialError = !loading && !overview && Boolean(error);
  const isEmpty =
    !loading &&
    !error &&
    !recordsError &&
    overview !== null &&
    overview.totals.calls === 0 &&
    records !== null &&
    records.total === 0;

  const statusBadge =
    error || recordsError ? (
      <Badge variant="outline" className="gap-2 border-amber-500/30 font-normal text-amber-600 dark:text-amber-400">
        <span className="size-2 rounded-full bg-amber-500" />
        连接异常
      </Badge>
    ) : (
      <Badge
        variant="outline"
        className="gap-2 font-normal text-muted-foreground"
        title={
          lastUpdatedAt
            ? `最后更新：${formatDateTime(lastUpdatedAt)} · 每 15 秒自动刷新（页面可见时）`
            : "每 15 秒自动刷新（页面可见时）"
        }
      >
        <span
          className={cn("size-2 rounded-full", loading ? "bg-muted-foreground/50" : "animate-pulse bg-emerald-500")}
        />
        {loading
          ? "正在加载"
          : lastUpdatedAt
            ? `更新于 ${new Date(lastUpdatedAt).toLocaleTimeString("zh-CN", { hour12: false })}`
            : "自动同步中"}
      </Badge>
    );

  return (
    <PageContainer className="max-w-7xl" data-testid="usage-page">
      <PageHeader
        title="AI 用量监测"
        description="谁在用什么模型、消耗了多少 Token"
        badge={statusBadge}
        actions={
          <>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={refresh}
              disabled={refreshing}
              data-testid="usage-refresh-btn"
            >
              <RefreshCw className={cn(refreshing && "animate-spin")} />
              刷新
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void handleExport()}
              disabled={exporting || customRangeError !== null}
              title={customRangeError ?? "导出当前筛选条件下的调用明细为 CSV"}
              data-testid="usage-export-btn"
            >
              {exporting ? <Loader2 className="animate-spin" /> : <Download />}
              导出 CSV
            </Button>
          </>
        }
      />

      <UsageFilterBar
        range={range}
        onRangeChange={handleRangeChange}
        customFrom={customFrom}
        customTo={customTo}
        onCustomFromChange={handleCustomFromChange}
        onCustomToChange={handleCustomToChange}
        customRangeError={customRangeError}
        projectToken={normalizedProjectToken}
        onProjectTokenChange={handleProjectTokenChange}
        projectOptions={projectOptions}
        model={modelFilter}
        onModelChange={handleModelChange}
        models={modelOptions}
        source={sourceFilter}
        onSourceChange={handleSourceChange}
        sources={sourceOptions}
        keywordInput={keywordInput}
        onKeywordInputChange={setKeywordInput}
        keywordReady={filters !== null}
        filtersError={filtersError}
        filtersLoading={filtersLoading}
        onRetryFilters={retryFilters}
        showReset={hasNonDefaultFilters}
        onReset={handleReset}
      />

      {initialError ? (
        <ErrorState
          title="无法加载用量数据"
          description={error ?? "无法连接后端服务，请确认 0xSY web 已启动。"}
          onRetry={refresh}
        />
      ) : isEmpty ? (
        <Card className="py-0" data-testid="usage-empty-card">
          {hasNonDefaultFilters ? (
            <Empty className="p-8 md:p-12">
              <EmptyHeader className="max-w-md">
                <EmptyMedia variant="icon">
                  <Gauge />
                </EmptyMedia>
                <EmptyTitle>当前筛选条件下暂无用量记录</EmptyTitle>
                <EmptyDescription>
                  试着调整时间范围、项目、模型或来源筛选，或重置筛选条件查看全部数据。
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent className="items-center">
                <Button type="button" variant="outline" size="sm" onClick={handleReset} data-testid="usage-empty-reset">
                  <RefreshCw />
                  重置筛选
                </Button>
              </EmptyContent>
            </Empty>
          ) : (
            <Empty className="p-8 md:p-12">
              <EmptyHeader className="max-w-md">
                <EmptyMedia variant="icon">
                  <Gauge />
                </EmptyMedia>
                <EmptyTitle>暂无用量记录，先在对话里发一条消息试试</EmptyTitle>
                <EmptyDescription>
                  每条成功的模型调用都会记录在这里，按模型、项目、会话、Agent 与来源汇总 Token 消耗。
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          )}
        </Card>
      ) : (
        <>
          {error ? (
            <div
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-xs text-amber-800 dark:text-amber-300"
              data-testid="usage-error-banner"
            >
              <span className="flex items-start gap-2">
                <CircleAlert className="size-icon shrink-0 icon-first-line" />
                用量数据刷新失败：{error}（当前展示上次获取的数据）
              </span>
              <Button type="button" variant="outline" size="xs" onClick={refresh}>
                重试
              </Button>
            </div>
          ) : null}

          <UsageKpiCards totals={overview?.totals ?? null} loading={loading} />
          <UsageTrendChart days={overview?.by_day ?? []} loading={loading} />
          <UsageBreakdown
            overview={overview}
            loading={loading}
            projectNames={projectNames}
            sessionTitles={sessionTitles}
          />
          <UsageRecordsTable
            records={records}
            loading={loading}
            recordsLoading={recordsLoading}
            error={recordsError}
            onRetry={refresh}
            projectNames={projectNames}
            sessionTitles={sessionTitles}
            offset={offset}
            limit={USAGE_PAGE_SIZE}
            onOffsetChange={setOffset}
          />
        </>
      )}
    </PageContainer>
  );
}
