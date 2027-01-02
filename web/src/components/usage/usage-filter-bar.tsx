"use client";

import { CircleAlert, Loader2, RefreshCw, Search, X } from "lucide-react";
import * as React from "react";
import { useAppStore } from "@/components/app-store";
import {
  PROJECT_FILTER_ACTIVE,
  PROJECT_FILTER_ALL,
  PROJECT_FILTER_UNASSIGNED,
  projectFilterToken,
} from "@/components/projects/project-filter";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select";
import { shortModelName } from "@/lib/format";
import { findProjectById, projectColorHex } from "@/lib/projects";
import {
  normalizeUsageProjectToken,
  USAGE_RANGE_OPTIONS,
  type UsageFilterProject,
  type UsageRange,
  usageSourceLabel,
} from "@/lib/usage";
import { cn } from "@/lib/utils";

export interface UsageFilterBarProps {
  range: UsageRange;
  onRangeChange: (range: UsageRange) => void;
  customFrom: string;
  customTo: string;
  onCustomFromChange: (value: string) => void;
  onCustomToChange: (value: string) => void;
  /** Non-null when the custom range is inverted (start after end); blocks queries in the page. */
  customRangeError?: string | null;
  projectToken: string;
  onProjectTokenChange: (value: string) => void;
  projectOptions: UsageFilterProject[];
  model: string;
  onModelChange: (value: string) => void;
  models: string[];
  source: string;
  onSourceChange: (value: string) => void;
  sources: string[];
  keywordInput: string;
  onKeywordInputChange: (value: string) => void;
  /** True once `/api/usage/filters` has loaded, so the keyword can be resolved safely. */
  keywordReady?: boolean;
  filtersError?: string | null;
  filtersLoading?: boolean;
  onRetryFilters?: () => void;
  showReset: boolean;
  onReset: () => void;
}

export function UsageFilterBar({
  range,
  onRangeChange,
  customFrom,
  customTo,
  onCustomFromChange,
  onCustomToChange,
  customRangeError = null,
  projectToken,
  onProjectTokenChange,
  projectOptions,
  model,
  onModelChange,
  models,
  source,
  onSourceChange,
  sources,
  keywordInput,
  onKeywordInputChange,
  keywordReady = true,
  filtersError = null,
  filtersLoading = false,
  onRetryFilters,
  showReset,
  onReset,
}: UsageFilterBarProps) {
  const { projects, activeProjectId, activeProject } = useAppStore();
  const keywordDisabled = !keywordReady;
  const keywordPlaceholder = keywordDisabled
    ? filtersLoading
      ? "正在加载筛选项…"
      : "筛选项不可用，暂无法按关键词筛选"
    : "会话 ID / Agent ID（精确匹配）";
  const effectiveProjectToken = normalizeUsageProjectToken(projectToken, projectOptions, PROJECT_FILTER_ALL);

  // Propagate a normalized/stale selection to the owner so queries and exports use the same
  // project token the dropdown shows.
  React.useEffect(() => {
    if (effectiveProjectToken !== projectToken) onProjectTokenChange(effectiveProjectToken);
  }, [effectiveProjectToken, projectToken, onProjectTokenChange]);

  // Keep the current selection visible in the trigger even if it fell out of the options list.
  const modelOptions = models.includes(model) || model === "all" ? models : [model, ...models];
  const sourceOptions = sources.includes(source) || source === "all" ? sources : [source, ...sources];

  return (
    <div className="flex flex-wrap items-center gap-3" data-testid="usage-filter-bar">
      <Select value={range} onValueChange={(value) => onRangeChange(value as UsageRange)}>
        <SelectTrigger
          size="sm"
          aria-label="按时间范围筛选"
          data-testid="usage-range-filter"
          className="h-control-sm w-[116px] text-xs"
        >
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {USAGE_RANGE_OPTIONS.map((option) => (
            <SelectItem key={option.value} value={option.value}>
              {option.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      {range === "custom" ? (
        <div className="flex flex-wrap items-center gap-2" data-testid="usage-custom-range">
          <Input
            type="datetime-local"
            value={customFrom}
            onChange={(event) => onCustomFromChange(event.target.value)}
            aria-label="自定义开始时间"
            aria-invalid={Boolean(customRangeError)}
            data-testid="usage-custom-from"
            className={cn(
              "h-control-sm w-[188px] text-xs",
              customRangeError && "border-destructive focus-visible:ring-destructive/30",
            )}
          />
          <span className="text-xs text-muted-foreground">至</span>
          <Input
            type="datetime-local"
            value={customTo}
            onChange={(event) => onCustomToChange(event.target.value)}
            aria-label="自定义结束时间"
            aria-invalid={Boolean(customRangeError)}
            title="留空表示截至当前时间"
            data-testid="usage-custom-to"
            className={cn(
              "h-control-sm w-[188px] text-xs",
              customRangeError && "border-destructive focus-visible:ring-destructive/30",
            )}
          />
          {customTo ? null : (
            <span className="text-2xs text-muted-foreground" data-testid="usage-custom-to-open">
              留空 = 至今
            </span>
          )}
          {customRangeError ? (
            <span role="alert" className="text-xs text-destructive" data-testid="usage-custom-range-error">
              {customRangeError}
            </span>
          ) : null}
        </div>
      ) : null}

      <Select value={effectiveProjectToken} onValueChange={onProjectTokenChange}>
        <SelectTrigger
          size="sm"
          aria-label="按项目筛选"
          data-testid="usage-project-filter"
          className="h-control-sm w-[172px] text-xs"
        >
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={PROJECT_FILTER_ACTIVE} data-testid="usage-project-filter-active">
            {activeProject ? `当前项目（${activeProject.name}）` : activeProjectId ? "当前项目" : "当前项目（全部）"}
          </SelectItem>
          <SelectItem value={PROJECT_FILTER_ALL} data-testid="usage-project-filter-all">
            全部项目
          </SelectItem>
          <SelectItem value={PROJECT_FILTER_UNASSIGNED} data-testid="usage-project-filter-unassigned">
            未归属
          </SelectItem>
          {projectOptions.length > 0 ? <SelectSeparator /> : null}
          {projectOptions.map((project) => {
            const known = findProjectById(projects, project.id);
            return (
              <SelectItem key={project.id} value={projectFilterToken(project.id)}>
                <span className="inline-flex min-w-0 items-center gap-2">
                  <span
                    className="size-2 shrink-0 rounded-full"
                    style={{ backgroundColor: projectColorHex(known?.color) }}
                    aria-hidden="true"
                  />
                  <span className="truncate">{known?.name ?? project.name}</span>
                </span>
              </SelectItem>
            );
          })}
        </SelectContent>
      </Select>

      <Select value={model} onValueChange={onModelChange}>
        <SelectTrigger
          size="sm"
          aria-label="按模型筛选"
          data-testid="usage-model-filter"
          className="h-control-sm w-[176px] text-xs"
          title={model === "all" ? "全部模型" : model}
        >
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">全部模型</SelectItem>
          {modelOptions.map((option) => (
            <SelectItem key={option} value={option} title={option}>
              <span className="font-mono text-xs">{shortModelName(option) || option}</span>
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      <Select value={source} onValueChange={onSourceChange}>
        <SelectTrigger
          size="sm"
          aria-label="按来源筛选"
          data-testid="usage-source-filter"
          className="h-control-sm w-[128px] text-xs"
        >
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">全部来源</SelectItem>
          {sourceOptions.map((option) => (
            <SelectItem key={option} value={option}>
              {usageSourceLabel(option)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      <div
        className="relative min-w-[192px] flex-1 sm:max-w-[260px]"
        title={
          keywordDisabled
            ? "筛选项尚未加载成功，暂无法安全解析关键词；请重试加载筛选项"
            : "输入完整 session_id、agent_id 或 agent_type（精确匹配）：已知 Agent ID 按 Agent 过滤，已知 Agent 类型按类型过滤，其余按会话过滤"
        }
      >
        <Search
          className="pointer-events-none absolute top-1/2 left-3 size-icon -translate-y-1/2 text-muted-foreground"
          aria-hidden="true"
        />
        <Input
          value={keywordInput}
          onChange={(event) => onKeywordInputChange(event.target.value)}
          placeholder={keywordPlaceholder}
          aria-label="按会话 ID 或 Agent ID 筛选"
          aria-describedby={filtersError ? "usage-filters-error" : undefined}
          disabled={keywordDisabled}
          data-testid="usage-keyword-input"
          className="h-control-sm pr-7 pl-8 text-xs"
        />
        {keywordInput && !keywordDisabled ? (
          <button
            type="button"
            onClick={() => onKeywordInputChange("")}
            aria-label="清空会话或 Agent ID"
            data-testid="usage-keyword-clear"
            className="absolute top-1/2 right-2 -translate-y-1/2 rounded-sm text-muted-foreground hover:text-foreground"
          >
            <X className="size-icon" />
          </button>
        ) : null}
      </div>

      {showReset ? (
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={onReset}
          data-testid="usage-reset-filters"
          className="h-control-sm px-2 text-xs"
        >
          重置筛选
        </Button>
      ) : null}

      {filtersError ? (
        <div
          id="usage-filters-error"
          role="alert"
          data-testid="usage-filters-error"
          className="flex w-full flex-wrap items-center justify-between gap-2 rounded-sm border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
        >
          <span className="flex min-w-0 items-center gap-2">
            <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
            <span className="min-w-0">
              筛选项加载失败：{filtersError}
              {keywordReady
                ? "；关键词仍按上次加载的筛选项解析，其余筛选不受影响。"
                : "；关键词筛选已暂时停用（不会猜测 session_id），其余筛选仍可用。"}
            </span>
          </span>
          {onRetryFilters ? (
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={onRetryFilters}
              disabled={filtersLoading}
              data-testid="usage-filters-retry"
              className="h-control-xs shrink-0"
            >
              {filtersLoading ? <Loader2 className="size-icon animate-spin" /> : <RefreshCw className="size-icon" />}
              重试加载筛选项
            </Button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
