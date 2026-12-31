"use client";

import {
  Ban,
  CheckCircle2,
  CircleAlert,
  Clock,
  ListChecks,
  Loader2,
  MinusCircle,
  Play,
  Plus,
  Square,
  Trash2,
  XCircle,
} from "lucide-react";
import * as React from "react";
import { AppLink } from "@/components/app-link";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  FULL_COLLECT_STEPS,
  type FullCollectStep,
  type FullCollectStepStatus,
  type FullCollectTask,
  type FullCollectTaskStatus,
} from "@/lib/assets";
import { formatDateTime } from "@/lib/format";
import { projectScopeTargets } from "@/lib/projects";
import type { ProjectSummary } from "@/lib/types";
import { cn, isRecord } from "@/lib/utils";

type TargetKind = "domain" | "ip" | "cidr";

interface TargetItem {
  key: string;
  value: string;
  kind: TargetKind;
  source: "project" | "manual";
}

const TARGET_KIND_LABELS: Record<TargetKind, string> = {
  domain: "域名",
  ip: "IP",
  cidr: "IP 段",
};

const STEP_STATUS_LABELS: Record<FullCollectStepStatus, string> = {
  waiting: "等待",
  running: "进行中",
  completed: "完成",
  failed: "失败",
  skipped: "跳过",
  cancelled: "已取消",
};

const TASK_STATUS_LABELS: Record<FullCollectTaskStatus, string> = {
  pending: "等待中",
  running: "进行中",
  completed: "已完成",
  failed: "失败",
  cancelled: "已取消",
};

const STEP_STATUS_CLASSES: Record<FullCollectStepStatus, string> = {
  waiting: "border-border/60 bg-muted/40 text-muted-foreground",
  running: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  completed: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  failed: "border-destructive/30 bg-destructive/10 text-destructive",
  skipped: "border-border/60 bg-muted/40 text-muted-foreground",
  cancelled: "border-border/70 bg-muted/50 text-muted-foreground",
};

const TASK_STATUS_CLASSES: Record<FullCollectTaskStatus, string> = {
  pending: "border-border/60 bg-muted/40 text-muted-foreground",
  running: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  completed: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  failed: "border-destructive/30 bg-destructive/10 text-destructive",
  cancelled: "border-border/60 bg-muted/40 text-muted-foreground",
};

function StepStatusIcon({ status }: { status: FullCollectStepStatus }) {
  if (status === "running") return <Loader2 className="size-icon animate-spin" aria-hidden="true" />;
  if (status === "completed") return <CheckCircle2 className="size-icon" aria-hidden="true" />;
  if (status === "failed") return <XCircle className="size-icon" aria-hidden="true" />;
  if (status === "skipped") return <MinusCircle className="size-icon" aria-hidden="true" />;
  if (status === "cancelled") return <Ban className="size-icon" aria-hidden="true" />;
  return <Clock className="size-icon" aria-hidden="true" />;
}

function isValidIpv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  return parts.every(
    (part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255 && String(Number(part)) === part,
  );
}

function isValidIpv6(value: string): boolean {
  if (!value.includes(":")) return false;
  if (!/^[0-9a-fA-F:.]+$/.test(value)) return false;
  if (value.includes(":::")) return false;
  const doubleColon = value.split("::").length - 1;
  if (doubleColon > 1) return false;
  const groups = value.split(":").filter((group) => group.length > 0);
  if (doubleColon === 0 && groups.length !== 8) return false;
  if (doubleColon === 1 && groups.length > 7) return false;
  return groups.every((group) => group.length <= 4 && /^[0-9a-fA-F]+$/.test(group));
}

function isValidDomain(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 253) return false;
  if (trimmed.includes("://") || /\s/.test(trimmed)) return false;
  return /^(?:\*\.)?(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(trimmed);
}

function validateTarget(kind: TargetKind, raw: string): string | null {
  const value = raw.trim();
  if (!value) return "请输入要添加的目标";
  if (/\s|,|，/.test(value)) return "一次只能添加一个目标（不要包含空格或逗号）";
  if (kind === "domain") {
    return isValidDomain(value) ? null : "域名格式无效（示例：example.com 或 *.example.com）";
  }
  if (kind === "ip") {
    if (value.includes("/")) return "单个 IP 不带 CIDR 前缀；IP 段请选择「IP 段」类型";
    if (isValidIpv4(value) || isValidIpv6(value)) return null;
    return "IP 格式无效（示例：10.0.0.5 或 2001:db8::1）";
  }
  const slash = value.indexOf("/");
  if (slash <= 0 || slash !== value.lastIndexOf("/")) return "IP 段格式无效（示例：10.0.0.0/24）";
  const host = value.slice(0, slash);
  const prefixText = value.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefixText)) return "IP 段前缀无效（IPv4 为 0-32，IPv6 为 0-128）";
  const prefix = Number(prefixText);
  if (isValidIpv4(host) && prefix >= 0 && prefix <= 32) return null;
  if (isValidIpv6(host) && prefix >= 0 && prefix <= 128) return null;
  return "IP 段格式无效（示例：10.0.0.0/24 或 2001:db8::/32）";
}

function buildProjectTargets(project: ProjectSummary): TargetItem[] {
  const targets = projectScopeTargets(project.scope);
  const items: TargetItem[] = [];
  const seen = new Set<string>();
  const push = (value: string, kind: TargetKind) => {
    const trimmed = value.trim();
    if (!trimmed) return;
    const key = `${kind}:${trimmed.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    items.push({ key, value: trimmed, kind, source: "project" });
  };
  for (const domain of targets.domains) push(domain, "domain");
  for (const cidr of targets.cidrs) push(cidr, "cidr");
  for (const ip of targets.ips) push(ip, "ip");
  return items;
}

function detailEntries(details: unknown): Array<{ key: string; value: string }> | null {
  if (details === null || details === undefined) return null;
  if (isRecord(details)) {
    const entries = Object.entries(details);
    if (entries.length === 0) return null;
    return entries.map(([key, value]) => ({ key, value: formatDetailValue(value) }));
  }
  if (Array.isArray(details)) {
    if (details.length === 0) return null;
    return details.map((value, index) => ({ key: `#${index + 1}`, value: formatDetailValue(value) }));
  }
  if (typeof details === "string") return details.trim() ? [{ key: "详情", value: details }] : null;
  return [{ key: "详情", value: String(details) }];
}

function formatDetailValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string") return value || "—";
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function fallbackStepLabel(name: string): string {
  return FULL_COLLECT_STEPS.find((step) => step.name === name)?.label ?? name;
}

function previewSteps(): FullCollectStep[] {
  return FULL_COLLECT_STEPS.map((step) => ({
    name: step.name,
    label: step.label,
    status: "waiting",
    started_at: null,
    finished_at: null,
    result_count: null,
    error: null,
    details: null,
    round: 1,
  }));
}

export interface AssetFullCollectTabProps {
  project: ProjectSummary;
  task: FullCollectTask | null;
  starting: boolean;
  cancelling: boolean;
  active: boolean;
  error: string | null;
  onStart: (targets: string[]) => Promise<boolean>;
  onCancel: () => Promise<void>;
  onClearError: () => void;
}

/** One-click full collection: confirm project/extra targets, start, watch 7 steps per round, cancel. */
export function AssetFullCollectTab({
  project,
  task,
  starting,
  cancelling,
  active,
  error,
  onStart,
  onCancel,
  onClearError,
}: AssetFullCollectTabProps) {
  const scopeSignature = React.useMemo(() => {
    const targets = projectScopeTargets(project.scope);
    return JSON.stringify([targets.domains, targets.ips, targets.cidrs]);
  }, [project.scope]);
  const [targets, setTargets] = React.useState<TargetItem[]>(() => buildProjectTargets(project));
  const [selectedKeys, setSelectedKeys] = React.useState<Set<string>>(
    () => new Set(buildProjectTargets(project).map((item) => item.key)),
  );
  const [extraValue, setExtraValue] = React.useState("");
  const [extraKind, setExtraKind] = React.useState<TargetKind>("domain");
  const [extraError, setExtraError] = React.useState<string | null>(null);
  const [extraNonce, setExtraNonce] = React.useState(0);
  const projectIdRef = React.useRef(project.id);
  const scopeSignatureRef = React.useRef(scopeSignature);
  const targetsRef = React.useRef(targets);
  targetsRef.current = targets;
  const selectedKeysRef = React.useRef(selectedKeys);
  selectedKeysRef.current = selectedKeys;

  // Re-seed targets only when the project or its scope changes; same-project manual entries are kept.
  React.useEffect(() => {
    if (projectIdRef.current === project.id && scopeSignatureRef.current === scopeSignature) return;
    const projectChanged = projectIdRef.current !== project.id;
    projectIdRef.current = project.id;
    scopeSignatureRef.current = scopeSignature;
    const prev = targetsRef.current;
    const prevSelected = selectedKeysRef.current;
    const base = buildProjectTargets(project);
    const baseKeys = new Set(base.map((item) => item.key));
    const manual = projectChanged ? [] : prev.filter((item) => item.source === "manual");
    const nextTargets = [...base, ...manual.filter((item) => !baseKeys.has(item.key))];
    const nextSelected = new Set<string>();
    for (const item of base) {
      const existedBefore = prev.some((old) => old.key === item.key);
      if (!existedBefore || prevSelected.has(item.key)) nextSelected.add(item.key);
    }
    for (const item of manual) {
      if (prevSelected.has(item.key) && !baseKeys.has(item.key)) nextSelected.add(item.key);
    }
    targetsRef.current = nextTargets;
    selectedKeysRef.current = nextSelected;
    setTargets(nextTargets);
    setSelectedKeys(nextSelected);
    setExtraValue("");
    setExtraError(null);
  }, [project, project.id, scopeSignature]);

  const selectedTargets = React.useMemo(
    () => targets.filter((item) => selectedKeys.has(item.key)).map((item) => item.value),
    [targets, selectedKeys],
  );

  const toggleTarget = (key: string) => {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const selectAll = () => setSelectedKeys(new Set(targets.map((item) => item.key)));
  const selectNone = () => setSelectedKeys(new Set());

  const removeManualTarget = (key: string) => {
    setTargets((prev) => prev.filter((item) => item.key !== key));
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      next.delete(key);
      return next;
    });
  };

  const handleAddExtra = () => {
    const error = validateTarget(extraKind, extraValue);
    if (error) {
      setExtraError(error);
      return;
    }
    const value = extraValue.trim();
    const key = `${extraKind}:${value.toLowerCase()}`;
    const existing = targets.find((item) => item.key === key);
    if (existing) {
      setExtraError("该目标已在列表中");
      setSelectedKeys((prev) => new Set(prev).add(key));
      return;
    }
    setTargets((prev) => [...prev, { key, value, kind: extraKind, source: "manual" }]);
    setSelectedKeys((prev) => new Set(prev).add(key));
    setExtraValue("");
    setExtraError(null);
    setExtraNonce((value) => value + 1);
  };

  const handleStart = async () => {
    if (selectedTargets.length === 0 || starting || active) return;
    await onStart(selectedTargets);
  };

  const steps = task && task.steps.length > 0 ? task.steps : previewSteps();
  const stepRows = React.useMemo(() => {
    const counts = new Map<string, number>();
    return steps.map((step, index) => {
      const base = `${step.name}:${step.round}`;
      const occurrence = counts.get(base) ?? 0;
      counts.set(base, occurrence + 1);
      return {
        step,
        number: index + 1,
        reactKey: occurrence === 0 ? base : `${base}#${occurrence}`,
        showRoundHeader: index === 0 || steps[index - 1]?.round !== step.round,
      };
    });
  }, [steps]);
  const taskActive = Boolean(task && (task.status === "pending" || task.status === "running"));
  const runningStep = task?.steps.find((step) => step.status === "running") ?? null;
  const completedCount = task ? task.steps.filter((step) => step.status === "completed").length : 0;
  const totalSteps = task && task.steps.length > 0 ? task.steps.length : FULL_COLLECT_STEPS.length;
  const projectTargetCount = targets.filter((item) => item.source === "project").length;

  return (
    <div className="space-y-4" data-testid="asset-full-collect-tab">
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.25fr)] xl:items-start">
        <Card className="gap-0 py-0" data-testid="full-collect-targets-card">
          <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0 space-y-1">
                <CardTitle className="flex items-center gap-2 text-base">
                  <ListChecks className="size-icon text-sky-500" aria-hidden="true" />
                  收集目标
                </CardTitle>
                <CardDescription className="text-xs leading-relaxed">
                  已自动带入项目「{project.name}」授权范围中的 {projectTargetCount}{" "}
                  个目标。可取消勾选不需要的目标，或临时添加域名 / IP / IP 段；临时添加不会保存到项目范围。
                </CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-3 px-5 py-4">
            {projectTargetCount === 0 && targets.length === 0 ? (
              <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] leading-relaxed text-amber-800 dark:text-amber-200">
                当前项目尚未配置域名、单个 IP 或 IP 段。可在下方临时添加目标开始收集，或前往
                <AppLink href="/projects" className="mx-1 font-medium text-primary hover:underline">
                  项目页面
                </AppLink>
                补充授权范围。
              </p>
            ) : null}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium">
                已选 {selectedTargets.length} / {targets.length} 个目标
              </span>
              <div className="flex items-center gap-1">
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={selectAll}
                  disabled={targets.length === 0 || selectedTargets.length === targets.length}
                  data-testid="full-collect-select-all"
                  className="h-control-sm text-[11px]"
                >
                  全选
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={selectNone}
                  disabled={selectedTargets.length === 0}
                  data-testid="full-collect-select-none"
                  className="h-control-sm text-[11px]"
                >
                  全不选
                </Button>
              </div>
            </div>

            {targets.length > 0 ? (
              <ul className="max-h-72 space-y-1.5 overflow-y-auto pr-1" data-testid="full-collect-target-list">
                {targets.map((item) => {
                  const checked = selectedKeys.has(item.key);
                  return (
                    <li
                      key={item.key}
                      data-testid={`full-collect-target-${item.kind}-${item.value}`}
                      className={cn(
                        "flex items-center gap-2 rounded-md border px-2.5 py-2 text-xs",
                        checked ? "border-primary/30 bg-primary/[0.04]" : "border-border/50 bg-muted/20",
                      )}
                    >
                      <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-2">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleTarget(item.key)}
                          className="size-3.5 shrink-0 accent-primary"
                          aria-label={`选择目标 ${item.value}`}
                        />
                        <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10px] font-normal">
                          {TARGET_KIND_LABELS[item.kind]}
                        </Badge>
                        <span className="min-w-0 flex-1 truncate font-mono text-[11px]" title={item.value}>
                          {item.value}
                        </span>
                      </label>
                      <span className="shrink-0 text-[10px] text-muted-foreground">
                        {item.source === "project" ? "项目范围" : "临时添加"}
                      </span>
                      {item.source === "manual" ? (
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => removeManualTarget(item.key)}
                          aria-label={`移除临时目标 ${item.value}`}
                          title="移除临时目标"
                          className="shrink-0 text-muted-foreground hover:text-destructive"
                        >
                          <Trash2 className="size-icon" aria-hidden="true" />
                        </Button>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            ) : (
              <p className="rounded-md border border-dashed border-border/70 px-3 py-4 text-center text-xs text-muted-foreground">
                暂无收集目标，请在下方临时添加。
              </p>
            )}

            <div className="space-y-1.5 rounded-md border border-border/60 bg-muted/15 p-3">
              <p className="text-xs font-medium">临时添加目标</p>
              <div className="flex flex-wrap items-center gap-1.5">
                <Select value={extraKind} onValueChange={(value) => setExtraKind(value as TargetKind)}>
                  <SelectTrigger
                    size="sm"
                    aria-label="临时目标类型"
                    data-testid="full-collect-extra-kind"
                    className="h-control-sm w-24 text-xs"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="domain">域名</SelectItem>
                    <SelectItem value="ip">IP</SelectItem>
                    <SelectItem value="cidr">IP 段</SelectItem>
                  </SelectContent>
                </Select>
                <Input
                  key={extraNonce}
                  value={extraValue}
                  onChange={(event) => {
                    setExtraValue(event.target.value);
                    if (extraError) setExtraError(null);
                  }}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                      event.preventDefault();
                      handleAddExtra();
                    }
                  }}
                  placeholder={extraKind === "domain" ? "example.com" : extraKind === "ip" ? "10.0.0.5" : "10.0.0.0/24"}
                  aria-label="临时添加的目标"
                  data-testid="full-collect-extra-input"
                  className="h-control-sm min-w-40 flex-1 font-mono text-xs"
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={handleAddExtra}
                  data-testid="full-collect-extra-add"
                  className="h-control-sm gap-1 text-xs"
                >
                  <Plus className="size-icon" aria-hidden="true" />
                  添加
                </Button>
              </div>
              {extraError ? (
                <p className="text-[11px] text-destructive" role="alert" data-testid="full-collect-extra-error">
                  {extraError}
                </p>
              ) : null}
            </div>

            {error ? (
              <div
                className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] leading-relaxed text-destructive"
                role="alert"
                data-testid="full-collect-error"
              >
                <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
                <span className="min-w-0 flex-1 break-words">{error}</span>
                <button type="button" onClick={onClearError} className="shrink-0 underline hover:no-underline">
                  关闭
                </button>
              </div>
            ) : null}

            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                onClick={() => void handleStart()}
                disabled={starting || active || selectedTargets.length === 0}
                data-testid="full-collect-start-btn"
                className="h-control-sm gap-1 text-xs"
              >
                {starting ? (
                  <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                ) : (
                  <Play className="size-icon" aria-hidden="true" />
                )}
                {starting ? "正在启动…" : active ? "收集进行中…" : task ? "重新开始一键收集" : "确认目标并开始收集"}
              </Button>
              {taskActive ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void onCancel()}
                  disabled={cancelling}
                  data-testid="full-collect-cancel-btn"
                  className="h-control-sm gap-1 text-xs text-destructive hover:bg-destructive/10 hover:text-destructive"
                >
                  {cancelling ? (
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  ) : (
                    <Square className="size-icon" aria-hidden="true" />
                  )}
                  {cancelling ? "正在取消…" : "取消收集"}
                </Button>
              ) : null}
              {selectedTargets.length === 0 ? (
                <span className="text-[11px] text-muted-foreground">请至少勾选或添加一个目标</span>
              ) : null}
            </div>
          </CardContent>
        </Card>

        <Card className="gap-0 py-0" data-testid="full-collect-steps-card">
          <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0 space-y-1">
                <CardTitle className="text-base">收集步骤</CardTitle>
                <CardDescription className="text-xs leading-relaxed">
                  依次执行来源查询、字典提取、域名爆破、地址解析、端口扫描、证书查询与 JS
                  接口提取；证书查询完成后若发现新域名，会进入下一轮来源查询。
                </CardDescription>
              </div>
              {task ? (
                <Badge
                  variant="outline"
                  className={cn("shrink-0 font-normal", TASK_STATUS_CLASSES[task.status])}
                  data-testid="full-collect-task-status"
                  data-status={task.status}
                >
                  {task.status === "running" ? <Loader2 className="size-icon animate-spin" aria-hidden="true" /> : null}
                  {TASK_STATUS_LABELS[task.status]}
                </Badge>
              ) : null}
            </div>
            {task ? (
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                <span className="font-mono" title={task.id}>
                  任务 {task.id.length > 12 ? `${task.id.slice(0, 12)}…` : task.id}
                </span>
                <span data-testid="full-collect-progress">
                  进度 {completedCount} / {totalSteps}
                  {runningStep ? ` · 当前：${runningStep.label || fallbackStepLabel(runningStep.name)}` : ""}
                </span>
                {task.created_at !== null ? <span>开始于 {formatDateTime(task.created_at)}</span> : null}
                {task.updated_at !== null ? <span>更新于 {formatDateTime(task.updated_at)}</span> : null}
              </div>
            ) : (
              <p className="text-[11px] text-muted-foreground" data-testid="full-collect-idle-hint">
                尚未开始收集。确认左侧目标后点击「确认目标并开始收集」。
              </p>
            )}
            {task?.error ? (
              <p
                className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] leading-relaxed break-words text-destructive"
                role="alert"
                data-testid="full-collect-task-error"
              >
                任务错误：{task.error}
              </p>
            ) : null}
          </CardHeader>
          <CardContent className="px-5 py-4">
            <ol className="space-y-3" data-testid="full-collect-steps">
              {stepRows.map(({ step, number, reactKey, showRoundHeader }) => {
                const entries = detailEntries(step.details);
                const status = step.status;
                const label = step.label || fallbackStepLabel(step.name);
                return (
                  <React.Fragment key={reactKey}>
                    {showRoundHeader ? (
                      <li
                        className="flex items-center gap-2 text-[11px] font-medium text-muted-foreground"
                        data-testid={`full-collect-round-${step.round}`}
                      >
                        <span className="rounded bg-muted px-1.5 py-0.5">第 {step.round} 轮</span>
                        <span className="h-px flex-1 bg-border/60" aria-hidden="true" />
                      </li>
                    ) : null}
                    <li
                      className={cn(
                        "rounded-md border p-3",
                        status === "running" ? "border-sky-500/40 bg-sky-500/[0.04]" : "border-border/60",
                        status === "failed" && "border-destructive/40 bg-destructive/[0.03]",
                      )}
                      data-testid={`full-collect-step-${step.name}-r${step.round}`}
                      data-status={status}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="flex min-w-0 flex-1 items-center gap-2 text-sm font-medium">
                          <span
                            className={cn(
                              "flex size-6 shrink-0 items-center justify-center rounded-full border text-[11px]",
                              STEP_STATUS_CLASSES[status],
                            )}
                          >
                            {number}
                          </span>
                          <span className="truncate">{label}</span>
                          {step.round > 1 ? (
                            <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[10px] font-normal">
                              第 {step.round} 轮
                            </Badge>
                          ) : null}
                        </span>
                        <Badge
                          variant="outline"
                          className={cn("shrink-0 gap-1 font-normal", STEP_STATUS_CLASSES[status])}
                          data-testid={`full-collect-step-status-${step.name}-r${step.round}`}
                        >
                          <StepStatusIcon status={status} />
                          {STEP_STATUS_LABELS[status]}
                        </Badge>
                        {step.result_count !== null ? (
                          <span className="shrink-0 text-[11px] text-muted-foreground">
                            结果 <span className="font-medium text-foreground">{step.result_count}</span> 条
                          </span>
                        ) : null}
                      </div>
                      {step.error ? (
                        <p
                          className="mt-2 rounded border border-destructive/25 bg-destructive/5 px-2 py-1.5 text-[11px] leading-relaxed break-words text-destructive"
                          role="alert"
                          data-testid={`full-collect-step-error-${step.name}-r${step.round}`}
                        >
                          失败原因：{step.error}
                        </p>
                      ) : null}
                      {step.started_at !== null || step.finished_at !== null ? (
                        <p className="mt-1.5 text-[10px] text-muted-foreground">
                          {step.started_at !== null ? `开始 ${formatDateTime(step.started_at)}` : ""}
                          {step.started_at !== null && step.finished_at !== null ? " · " : ""}
                          {step.finished_at !== null ? `结束 ${formatDateTime(step.finished_at)}` : ""}
                        </p>
                      ) : null}
                      {entries ? (
                        <details
                          className="group mt-2 rounded-md border border-border/50 bg-muted/15 px-2.5 py-1.5"
                          data-testid={`full-collect-step-details-${step.name}-r${step.round}`}
                        >
                          <summary className="cursor-pointer text-[11px] font-medium text-primary select-none">
                            查看详情
                          </summary>
                          <dl className="mt-2 space-y-1">
                            {entries.map((entry) => (
                              <div
                                key={entry.key}
                                className="grid grid-cols-[minmax(0,0.4fr)_minmax(0,1fr)] gap-2 text-[11px]"
                              >
                                <dt className="break-words text-muted-foreground">{entry.key}</dt>
                                <dd className="break-words whitespace-pre-wrap text-foreground">{entry.value}</dd>
                              </div>
                            ))}
                          </dl>
                        </details>
                      ) : null}
                    </li>
                  </React.Fragment>
                );
              })}
            </ol>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
