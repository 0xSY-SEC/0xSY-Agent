"use client";

import { CircleAlert, Loader2, Search, X } from "lucide-react";
import { ProjectFilter } from "@/components/projects/project-filter";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { INTERCEPT_CATEGORY_OPTIONS, INTERCEPT_LEVEL_OPTIONS, INTERCEPT_OUTCOME_OPTIONS } from "@/lib/intercepts";
import { LOG_RANGE_OPTIONS, type LogRange } from "@/lib/logs";

export interface InterceptsFilterBarProps {
  projectToken: string;
  onProjectChange: (value: string) => void;
  sessionFilter: string;
  onSessionFilterChange: (value: string) => void;
  sessionOptions: ReadonlyArray<readonly [string, string]>;
  outcomeFilter: string;
  onOutcomeFilterChange: (value: string) => void;
  levelFilter: string;
  onLevelFilterChange: (value: string) => void;
  categoryFilter: string;
  onCategoryFilterChange: (value: string) => void;
  range: LogRange;
  onRangeChange: (value: LogRange) => void;
  customFrom: string;
  customTo: string;
  onCustomFromChange: (value: string) => void;
  onCustomToChange: (value: string) => void;
  customError: string | null;
  keywordInput: string;
  onKeywordInputChange: (value: string) => void;
  hasFilters: boolean;
  onReset: () => void;
  loading: boolean;
}

export function InterceptsFilterBar({
  projectToken,
  onProjectChange,
  sessionFilter,
  onSessionFilterChange,
  sessionOptions,
  outcomeFilter,
  onOutcomeFilterChange,
  levelFilter,
  onLevelFilterChange,
  categoryFilter,
  onCategoryFilterChange,
  range,
  onRangeChange,
  customFrom,
  customTo,
  onCustomFromChange,
  onCustomToChange,
  customError,
  keywordInput,
  onKeywordInputChange,
  hasFilters,
  onReset,
  loading,
}: InterceptsFilterBarProps) {
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2" data-testid="intercepts-filters">
        <ProjectFilter
          value={projectToken}
          onChange={onProjectChange}
          testId="intercepts-project-filter"
          ariaLabel="按项目筛选拦截记录"
        />
        <Select value={sessionFilter} onValueChange={onSessionFilterChange}>
          <SelectTrigger
            size="sm"
            aria-label="按会话筛选拦截记录"
            data-testid="intercepts-session-filter"
            className="h-control-sm w-44 text-xs"
          >
            <SelectValue placeholder="全部会话" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部会话</SelectItem>
            {sessionOptions.map(([id, label]) => (
              <SelectItem key={id} value={id} title={id}>
                <span className="truncate">{label}</span>
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={outcomeFilter} onValueChange={onOutcomeFilterChange}>
          <SelectTrigger
            size="sm"
            aria-label="按处理结果筛选拦截记录"
            data-testid="intercepts-outcome-filter"
            className="h-control-sm w-32 text-xs"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部结果</SelectItem>
            {INTERCEPT_OUTCOME_OPTIONS.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={levelFilter} onValueChange={onLevelFilterChange}>
          <SelectTrigger
            size="sm"
            aria-label="按风险级别筛选拦截记录"
            data-testid="intercepts-level-filter"
            className="h-control-sm w-28 text-xs"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部级别</SelectItem>
            {INTERCEPT_LEVEL_OPTIONS.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={categoryFilter} onValueChange={onCategoryFilterChange}>
          <SelectTrigger
            size="sm"
            aria-label="按拦截类别筛选记录"
            data-testid="intercepts-category-filter"
            className="h-control-sm w-44 text-xs"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部类别</SelectItem>
            {INTERCEPT_CATEGORY_OPTIONS.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={range} onValueChange={(value) => onRangeChange(value as LogRange)}>
          <SelectTrigger
            size="sm"
            aria-label="按时间范围筛选拦截记录"
            data-testid="intercepts-range-filter"
            className="h-control-sm w-36 text-xs"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {LOG_RANGE_OPTIONS.map((option) => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {range === "custom" ? (
          <div className="flex flex-wrap items-center gap-1.5" data-testid="intercepts-custom-range">
            <Input
              type="datetime-local"
              value={customFrom}
              onChange={(event) => onCustomFromChange(event.target.value)}
              aria-label="自定义开始时间"
              aria-invalid={Boolean(customError)}
              data-testid="intercepts-custom-from"
              className="h-control-sm w-[190px] text-xs"
            />
            <span className="text-[11px] text-muted-foreground">至</span>
            <Input
              type="datetime-local"
              value={customTo}
              onChange={(event) => onCustomToChange(event.target.value)}
              aria-label="自定义结束时间"
              aria-invalid={Boolean(customError)}
              data-testid="intercepts-custom-to"
              className="h-control-sm w-[190px] text-xs"
            />
          </div>
        ) : null}
        <div className="relative">
          <Search
            className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            value={keywordInput}
            onChange={(event) => onKeywordInputChange(event.target.value)}
            placeholder="搜索操作、目标或原因"
            aria-label="搜索拦截记录关键词"
            data-testid="intercepts-keyword-input"
            className="h-control-sm w-56 pl-7 text-xs"
          />
          {keywordInput ? (
            <button
              type="button"
              onClick={() => onKeywordInputChange("")}
              aria-label="清除关键词"
              className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground"
            >
              <X className="size-icon" aria-hidden="true" />
            </button>
          ) : null}
        </div>
        {hasFilters ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={onReset}
            data-testid="intercepts-reset-filters"
            className="h-control-sm text-xs"
          >
            重置筛选
          </Button>
        ) : null}
        {loading ? (
          <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground" role="status">
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            正在加载…
          </span>
        ) : null}
      </div>

      {customError ? (
        <p
          className="flex items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-200"
          role="alert"
          data-testid="intercepts-custom-range-error"
        >
          <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
          {customError}
        </p>
      ) : null}
    </div>
  );
}
