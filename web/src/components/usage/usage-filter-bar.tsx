"use client";

import { Search, X } from "lucide-react";
import { useAppStore } from "@/components/app-store";
import {
  PROJECT_FILTER_ALL,
  PROJECT_FILTER_UNASSIGNED,
  projectFilterToken,
} from "@/components/projects/project-filter";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select";
import { shortModelName } from "@/lib/format";
import { findProjectById, projectColorHex } from "@/lib/projects";
import { USAGE_RANGE_OPTIONS, type UsageFilterProject, type UsageRange, usageSourceLabel } from "@/lib/usage";

export interface UsageFilterBarProps {
  range: UsageRange;
  onRangeChange: (range: UsageRange) => void;
  customFrom: string;
  customTo: string;
  onCustomFromChange: (value: string) => void;
  onCustomToChange: (value: string) => void;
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
  showReset,
  onReset,
}: UsageFilterBarProps) {
  const { projects } = useAppStore();
  const effectiveProjectToken =
    projectToken !== PROJECT_FILTER_ALL &&
    projectToken !== PROJECT_FILTER_UNASSIGNED &&
    projectToken.startsWith("project:") &&
    !projectOptions.some((project) => projectFilterToken(project.id) === projectToken)
      ? PROJECT_FILTER_ALL
      : projectToken;

  // Keep the current selection visible in the trigger even if it fell out of the options list.
  const modelOptions = models.includes(model) || model === "all" ? models : [model, ...models];
  const sourceOptions = sources.includes(source) || source === "all" ? sources : [source, ...sources];

  return (
    <div className="flex flex-wrap items-center gap-2.5" data-testid="usage-filter-bar">
      <Select value={range} onValueChange={(value) => onRangeChange(value as UsageRange)}>
        <SelectTrigger
          size="sm"
          aria-label="按时间范围筛选"
          data-testid="usage-range-filter"
          className="h-8 w-[116px] text-xs"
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
        <div className="flex flex-wrap items-center gap-1.5" data-testid="usage-custom-range">
          <Input
            type="datetime-local"
            value={customFrom}
            onChange={(event) => onCustomFromChange(event.target.value)}
            aria-label="自定义开始时间"
            data-testid="usage-custom-from"
            className="h-8 w-[186px] text-xs"
          />
          <span className="text-xs text-muted-foreground">至</span>
          <Input
            type="datetime-local"
            value={customTo}
            onChange={(event) => onCustomToChange(event.target.value)}
            aria-label="自定义结束时间"
            data-testid="usage-custom-to"
            className="h-8 w-[186px] text-xs"
          />
        </div>
      ) : null}

      <Select value={effectiveProjectToken} onValueChange={onProjectTokenChange}>
        <SelectTrigger
          size="sm"
          aria-label="按项目筛选"
          data-testid="usage-project-filter"
          className="h-8 w-[172px] text-xs"
        >
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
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
                <span className="inline-flex min-w-0 items-center gap-1.5">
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
          className="h-8 w-[176px] text-xs"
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
          className="h-8 w-[126px] text-xs"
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
        className="relative min-w-[190px] flex-1 sm:max-w-[260px]"
        title="输入完整 session_id、agent_id 或 agent_type（精确匹配）：已知 Agent ID 按 Agent 过滤，已知 Agent 类型按类型过滤，其余按会话过滤"
      >
        <Search
          className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
          aria-hidden="true"
        />
        <Input
          value={keywordInput}
          onChange={(event) => onKeywordInputChange(event.target.value)}
          placeholder="会话 ID / Agent ID（精确匹配）"
          aria-label="按会话 ID 或 Agent ID 筛选"
          data-testid="usage-keyword-input"
          className="h-8 pr-7 pl-8 text-xs"
        />
        {keywordInput ? (
          <button
            type="button"
            onClick={() => onKeywordInputChange("")}
            aria-label="清空会话或 Agent ID"
            data-testid="usage-keyword-clear"
            className="absolute top-1/2 right-2 -translate-y-1/2 rounded-sm text-muted-foreground hover:text-foreground"
          >
            <X className="size-3.5" />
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
          className="h-8 px-2 text-xs"
        >
          重置筛选
        </Button>
      ) : null}
    </div>
  );
}
