"use client";

import {
  Brain,
  Globe,
  ListRestart,
  Loader2,
  RotateCcw,
  Save,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import {
  buildConfigPatch,
  type ConfigDraft,
  clearModelLimitOverride,
  computeAutoCompactThreshold,
  draftFromConfig,
  isDraftDirty,
  MODEL_LIMIT_FIELD_LIMITS,
  mapBackendConfigErrorToFields,
  modelLimitsEqual,
  NUMERIC_FIELD_LIMITS,
  parseModelLimitInputs,
  setModelLimitOverride,
  validateDraft,
} from "@/components/settings/draft";
import { NumberInputField, RestartBadge, SwitchField } from "@/components/settings/fields";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { ApiError, getModelLimits } from "@/lib/api";
import { type AppConfig, type ConfigPatch, RISK_GATE_LEVEL_OPTIONS, updateConfig } from "@/lib/config-api";
import { REASONING_LABELS, REASONING_LEVELS } from "@/lib/models";
import { DEFAULT_RECON_BASE_URL } from "@/lib/recon";
import type { ModelInfo } from "@/lib/types";
import { cn, errorMessage } from "@/lib/utils";

const PERMISSION_OPTIONS = [
  { value: "bypassPermissions", label: "bypassPermissions（默认放行）" },
  { value: "default", label: "default（标准模式）" },
  { value: "acceptEdits", label: "acceptEdits（自动接受编辑）" },
  { value: "plan", label: "plan（计划模式）" },
  { value: "dontAsk", label: "dontAsk（不询问）" },
] as const;

/** Friendly names for backend `restart_required` keys (long-lived provider / browser pool). */
const RESTART_REQUIRED_LABELS: Record<string, string> = {
  max_tokens: "最大输出 Tokens",
  llm_max_retries: "最大重试次数",
  llm_retry_base_ms: "重试基础间隔",
  llm_retry_max_ms: "重试最大间隔",
  llm_fallback_models: "备用模型链",
  browser_headless: "无头浏览器",
  browser_idle_timeout_ms: "浏览器空闲回收超时",
  browser_block_private: "内网地址拦截",
  log_retention_days: "日志保留天数",
  recon_base_url: "Recon 服务地址",
};

const EMPTY_MODELS: ModelInfo[] = [];

/** All dangerous-operation categories intercepted by the risk gate (mirrors `src/tools/risk.rs`). */
const RISK_GATE_CATEGORY_ITEMS = [
  { code: "delete", label: "删除" },
  { code: "move", label: "移动 / 重命名" },
  { code: "overwrite", label: "覆盖 / 截断" },
  { code: "disk", label: "磁盘 / 分区" },
  { code: "remote_destructive", label: "远程破坏性操作" },
  { code: "sql", label: "数据库破坏性语句" },
  { code: "vcs", label: "版本库破坏性操作" },
  { code: "permissions", label: "权限 / 所有者变更" },
  { code: "interpreted", label: "解释执行 / 无法解析的命令" },
] as const;

/** Friendly labels for `/api/model-limits` `source` values. */
const MODEL_LIMIT_SOURCE_LABELS: Record<string, string> = {
  settings: "当前覆盖",
  catalog: "模型目录",
  zcode: "ZCode 模型配置表",
  fallback: "兜底阈值",
};

function modelLimitSourceLabel(source: string): string {
  return MODEL_LIMIT_SOURCE_LABELS[source] ?? (source || "未知来源");
}

const TOKEN_COUNT_FORMATTER = new Intl.NumberFormat("en-US");

function formatTokenCount(value: number): string {
  return TOKEN_COUNT_FORMATTER.format(value);
}

interface AutoModelLimits {
  model: string;
  context_window: number | null;
  max_output_tokens: number | null;
  auto_compact_threshold: number | null;
  source: string;
}

function positiveTokenCount(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.floor(value) : null;
}

/** Find a `/api/meta` model entry for `modelId`, preferring entries that carry `context_window`. */
function findCatalogModel(models: ModelInfo[], modelId: string): ModelInfo | null {
  let fallback: ModelInfo | null = null;
  for (const entry of models) {
    if (entry.id.trim() !== modelId) continue;
    if (positiveTokenCount(entry.context_window) !== null) return entry;
    if (!fallback) fallback = entry;
  }
  return fallback;
}

const LIMITS_LOOKUP_DEBOUNCE_MS = 280;

export interface ConfigFormProps {
  initialConfig: AppConfig;
  modelOptions: string[];
  /** Model catalog from `/api/meta`; supplies context_window / max_output_tokens for auto-fill. */
  models?: ModelInfo[];
  onSaved?: (config: AppConfig) => void | Promise<void>;
  /** Reports whether the form has unsaved edits (used to confirm reloads). */
  onDirtyChange?: (dirty: boolean) => void;
}

export function ConfigForm({
  initialConfig,
  modelOptions,
  models = EMPTY_MODELS,
  onSaved,
  onDirtyChange,
}: ConfigFormProps) {
  const [snapshot, setSnapshot] = React.useState<AppConfig>(initialConfig);
  const [draft, setDraft] = React.useState<ConfigDraft>(() => draftFromConfig(initialConfig));
  const [saving, setSaving] = React.useState(false);
  const [saveError, setSaveError] = React.useState<string | null>(null);
  const [serverFieldErrors, setServerFieldErrors] = React.useState<Partial<Record<string, string>>>({});
  /**
   * Settings that need a restart (or a freshly started browser) according to the latest
   * `PUT /api/config` response (`restart_required`). `browser_headless` is shown by default
   * because it only applies to newly started browser instances.
   */
  const [restartRequiredKeys, setRestartRequiredKeys] = React.useState<Set<string>>(
    () => new Set(["browser_headless"]),
  );

  // Model-limit override editing + auto-fill lookup state (模型与推理 card).
  const [limitEdit, setLimitEdit] = React.useState<{
    model: string;
    context_window: string;
    max_output_tokens: string;
  } | null>(null);
  const [autoLimits, setAutoLimits] = React.useState<AutoModelLimits | null>(null);
  const [autoLoading, setAutoLoading] = React.useState(() => Boolean(initialConfig.model.trim()));
  const [limitsRefreshTick, setLimitsRefreshTick] = React.useState(0);
  const limitsSeqRef = React.useRef(0);

  const dirty = isDraftDirty(draft, snapshot);
  const trimmedModel = draft.model.trim();
  const currentOverride =
    trimmedModel && Object.hasOwn(draft.model_limits, trimmedModel) ? draft.model_limits[trimmedModel] : undefined;
  const currentAuto = autoLimits && autoLimits.model === trimmedModel ? autoLimits : null;
  const activeEdit = limitEdit && limitEdit.model === trimmedModel ? limitEdit : null;
  const baseContextInput = currentOverride
    ? String(currentOverride.context_window)
    : currentAuto?.context_window != null
      ? String(currentAuto.context_window)
      : "";
  const baseMaxOutputInput = currentOverride
    ? currentOverride.max_output_tokens != null
      ? String(currentOverride.max_output_tokens)
      : ""
    : currentAuto?.max_output_tokens != null
      ? String(currentAuto.max_output_tokens)
      : "";
  const contextInput = activeEdit ? activeEdit.context_window : baseContextInput;
  const maxOutputInput = activeEdit ? activeEdit.max_output_tokens : baseMaxOutputInput;
  const parsedLimitInputs = activeEdit
    ? parseModelLimitInputs(activeEdit.context_window, activeEdit.max_output_tokens)
    : null;
  const draftErrors = validateDraft(draft);
  const errors: Partial<Record<string, string>> = {
    ...serverFieldErrors,
    ...draftErrors,
    ...(parsedLimitInputs ? parsedLimitInputs.errors : {}),
  };
  const errorMessages = Object.values(errors);
  const valid = errorMessages.length === 0;

  React.useEffect(() => {
    onDirtyChange?.(dirty);
  }, [dirty, onDirtyChange]);

  React.useEffect(() => {
    return () => onDirtyChange?.(false);
  }, [onDirtyChange]);

  // Auto-fill model limits: the `/api/meta` catalog first (instant, no network), otherwise
  // `GET /api/model-limits?model=...` after a short debounce. Stale responses are dropped by seq.
  // biome-ignore lint/correctness/useExhaustiveDependencies: limitsRefreshTick intentionally re-runs the lookup after 「恢复自动」
  React.useEffect(() => {
    const modelId = trimmedModel;
    const seq = ++limitsSeqRef.current;
    if (!modelId) {
      setAutoLimits(null);
      setAutoLoading(false);
      return;
    }
    const catalogEntry = findCatalogModel(models, modelId);
    const catalogContext = catalogEntry ? positiveTokenCount(catalogEntry.context_window) : null;
    if (catalogEntry && catalogContext !== null) {
      const catalogMaxOutput = positiveTokenCount(catalogEntry.max_output_tokens);
      setAutoLimits({
        model: modelId,
        context_window: catalogContext,
        max_output_tokens: catalogMaxOutput,
        auto_compact_threshold: computeAutoCompactThreshold(catalogContext, catalogMaxOutput),
        source: "catalog",
      });
      setAutoLoading(false);
      return;
    }
    setAutoLimits((prev) => (prev?.model === modelId ? prev : null));
    setAutoLoading(true);
    const timer = window.setTimeout(() => {
      void getModelLimits(modelId).then((result) => {
        if (limitsSeqRef.current !== seq) return;
        setAutoLoading(false);
        if (!result) {
          setAutoLimits(null);
          return;
        }
        const threshold =
          result.auto_compact_threshold > 0
            ? result.auto_compact_threshold
            : result.context_window !== null
              ? computeAutoCompactThreshold(result.context_window, result.max_output_tokens)
              : null;
        setAutoLimits({
          model: modelId,
          context_window: result.context_window,
          max_output_tokens: result.max_output_tokens,
          auto_compact_threshold: threshold,
          source: result.source,
        });
      });
    }, LIMITS_LOOKUP_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [trimmedModel, models, limitsRefreshTick]);

  const modelChoices = React.useMemo(() => {
    const set = new Set<string>();
    if (draft.model.trim()) set.add(draft.model.trim());
    for (const item of modelOptions) {
      if (item?.trim()) set.add(item.trim());
    }
    return Array.from(set);
  }, [draft.model, modelOptions]);

  const patchDraft = <K extends keyof ConfigDraft>(key: K, value: ConfigDraft[K]) => {
    setServerFieldErrors({});
    setDraft((prev) => ({ ...prev, [key]: value }));
  };

  const handleModelInputChange = (value: string) => {
    // Drop any in-progress limit edit so the fields refresh for the newly typed/selected model.
    setLimitEdit(null);
    patchDraft("model", value);
  };

  const handleLimitInputChange = (field: "context_window" | "max_output_tokens", raw: string) => {
    if (!trimmedModel) return;
    setServerFieldErrors({});
    const currentContext = activeEdit ? activeEdit.context_window : baseContextInput;
    const currentMaxOutput = activeEdit ? activeEdit.max_output_tokens : baseMaxOutputInput;
    const next =
      field === "context_window"
        ? { model: trimmedModel, context_window: raw, max_output_tokens: currentMaxOutput }
        : { model: trimmedModel, context_window: currentContext, max_output_tokens: raw };
    setLimitEdit(next);
    const override = parseModelLimitInputs(next.context_window, next.max_output_tokens).override;
    // Only a fully valid pair becomes an override; auto-filled values stay informational until edited.
    if (!override) return;
    setDraft((prev) => {
      if (prev.model.trim() !== trimmedModel) return prev;
      return { ...prev, model_limits: setModelLimitOverride(prev.model_limits, trimmedModel, override) };
    });
  };

  const handleResetModelLimits = () => {
    if (!trimmedModel) return;
    setServerFieldErrors({});
    setDraft((prev) => ({
      ...prev,
      model_limits: clearModelLimitOverride(prev.model_limits, trimmedModel),
    }));
    setLimitEdit(null);
    setLimitsRefreshTick((tick) => tick + 1);
  };

  const handleDiscard = () => {
    setDraft(draftFromConfig(snapshot));
    setLimitEdit(null);
    setSaveError(null);
    setServerFieldErrors({});
  };

  const handleSave = async () => {
    if (!dirty || !valid || saving) return;
    const patch: ConfigPatch = buildConfigPatch(draft, snapshot);
    if (Object.keys(patch).length === 0) {
      setDraft(draftFromConfig(snapshot));
      setLimitEdit(null);
      return;
    }
    setSaving(true);
    setSaveError(null);
    setServerFieldErrors({});
    try {
      const serverConfig = await updateConfig(patch);
      const nextSnapshot: AppConfig = { ...snapshot, ...serverConfig };
      setSnapshot(nextSnapshot);
      setDraft(draftFromConfig(nextSnapshot));
      setLimitEdit(null);
      const restart = (serverConfig.restart_required ?? []).filter((key) => key !== "risk_gate");
      setRestartRequiredKeys(new Set(restart));
      const restartLabels = restart.map((key) => RESTART_REQUIRED_LABELS[key] ?? key);
      // Fields are optional on older backends: missing runtime_updated keeps the legacy wording.
      const runtimeUpdated = serverConfig.runtime_updated;
      const saved = serverConfig.saved !== false;
      let description: string;
      if (!saved) {
        description = "后端未检测到需要写入的变更";
      } else if (restartLabels.length > 0) {
        description =
          runtimeUpdated === false
            ? `配置已保存；以下项需重启 oxsy web 后生效：${restartLabels.join("、")}`
            : `已即时热更新到运行中的会话；${restartLabels.join("、")}需重启 oxsy web 后生效`;
      } else if (runtimeUpdated === false) {
        description = "配置已保存，需重启 oxsy web 后生效";
      } else {
        description = "改动已即时热更新到运行中的会话";
      }
      toast.success(saved ? "配置已保存" : "配置未变更", { description });
      try {
        await onSaved?.(nextSnapshot);
      } catch {
        // Refreshing store meta is best-effort and must not turn a saved config into a failure toast.
      }
    } catch (error) {
      const message = errorMessage(error);
      setSaveError(message);
      if (error instanceof ApiError && error.status === 400) {
        const fieldErrors = mapBackendConfigErrorToFields(message);
        if (Object.keys(fieldErrors).length > 0) setServerFieldErrors(fieldErrors);
      }
      toast.error("保存配置失败", { description: message });
    } finally {
      setSaving(false);
    }
  };

  const permissionValues: string[] = [
    ...PERMISSION_OPTIONS.map((option) => option.value),
    ...(PERMISSION_OPTIONS.some((option) => option.value === draft.permission_mode) ? [] : [draft.permission_mode]),
  ];
  const showLongModelValue = trimmedModel.length > 24;

  const snapshotOverride =
    trimmedModel && snapshot.model_limits && Object.hasOwn(snapshot.model_limits, trimmedModel)
      ? snapshot.model_limits[trimmedModel]
      : undefined;
  let limitsHint: string;
  if (currentOverride) {
    const effectiveOverride = activeEdit ? (parsedLimitInputs?.override ?? null) : currentOverride;
    if (!effectiveOverride) {
      limitsHint = "当前覆盖 · 请修正输入以计算自动压缩阈值";
    } else {
      const threshold = computeAutoCompactThreshold(
        effectiveOverride.context_window,
        effectiveOverride.max_output_tokens,
      );
      const overrideDirty = !modelLimitsEqual(
        { [trimmedModel]: effectiveOverride },
        snapshotOverride ? { [trimmedModel]: snapshotOverride } : {},
      );
      limitsHint = `当前覆盖 · 自动压缩阈值 ${formatTokenCount(threshold)} tokens${overrideDirty ? "（保存后生效）" : ""}`;
    }
  } else if (activeEdit && !parsedLimitInputs?.override) {
    limitsHint = "手动覆盖未完成 · 请修正输入后查看自动压缩阈值";
  } else if (currentAuto) {
    const sourceLabel = modelLimitSourceLabel(currentAuto.source);
    limitsHint =
      currentAuto.auto_compact_threshold !== null && currentAuto.auto_compact_threshold > 0
        ? `自动填充自 ${sourceLabel} · 自动压缩阈值 ${formatTokenCount(currentAuto.auto_compact_threshold)} tokens`
        : `自动填充自 ${sourceLabel}`;
  } else if (autoLoading) {
    limitsHint = "正在读取模型上下文元数据…";
  } else {
    limitsHint = "未找到该模型的上下文窗口元数据，可手动填写覆盖值。";
  }

  return (
    <div className={cn("space-y-5", dirty && "pb-20 sm:pb-24")}>
      <datalist id="model-options">
        {modelChoices.map((id) => (
          <option key={id} value={id}>
            {id}
          </option>
        ))}
      </datalist>

      {/* 1. 模型与推理 */}
      <Card className="gap-0 py-0">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <CardTitle className="flex items-center gap-2 text-base">
            <Brain className="size-icon text-muted-foreground" />
            模型与推理
          </CardTitle>
          <CardDescription>默认对话模型、推理强度、轮次与输出上限</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-x-6 gap-y-5 px-5 py-5 md:grid-cols-2">
          <div className="space-y-2 md:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label htmlFor="cfg-model">模型</Label>
              <span className="font-mono text-2xs text-muted-foreground/80">model</span>
            </div>
            <Input
              id="cfg-model"
              list="model-options"
              type="text"
              placeholder="输入模型 ID 或从下拉建议中选择"
              value={draft.model}
              title={trimmedModel || undefined}
              aria-invalid={Boolean(errors.model)}
              aria-describedby={errors.model ? "cfg-model-error" : "cfg-model-hint"}
              autoComplete="off"
              className="font-mono text-xs md:text-sm"
              onChange={(event) => handleModelInputChange(event.target.value)}
            />
            {showLongModelValue ? (
              <p
                className="rounded-md border bg-muted/30 px-2 py-2 font-mono text-2xs leading-relaxed break-all text-muted-foreground"
                data-testid="cfg-model-full-value"
              >
                当前模型 ID：<span className="text-foreground">{trimmedModel}</span>
              </p>
            ) : null}
            {errors.model ? (
              <p id="cfg-model-error" role="alert" className="text-xs text-destructive">
                {errors.model}
              </p>
            ) : (
              <p id="cfg-model-hint" className="text-xs text-muted-foreground">
                支持从 /api/meta 模型目录下拉建议中选择，也可以自由输入模型 ID。保存后对后续会话即时生效。
              </p>
            )}
          </div>

          {trimmedModel ? (
            <div className="space-y-3 md:col-span-2" data-testid="cfg-model-limits">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-medium text-muted-foreground">模型上下文限制</span>
                  <span className="text-2xs text-muted-foreground/80">来自模型元数据，可手动覆盖</span>
                </div>
                {currentOverride || activeEdit ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    data-testid="cfg-model-limits-reset"
                    disabled={saving}
                    onClick={handleResetModelLimits}
                    className="h-control-sm px-2 text-2xs"
                    title="清除当前模型的覆盖值，恢复为自动填充"
                  >
                    <RotateCcw className="size-icon" />
                    恢复自动
                  </Button>
                ) : null}
              </div>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <NumberInputField
                  id="cfg-context-window"
                  testId="cfg-context-window"
                  label="上下文窗口 Tokens"
                  monoFieldName="context_window"
                  min={MODEL_LIMIT_FIELD_LIMITS.context_window.min}
                  value={contextInput}
                  error={errors.context_window}
                  onChange={(value) => handleLimitInputChange("context_window", value)}
                />
                <NumberInputField
                  id="cfg-max-output-tokens"
                  testId="cfg-max-output-tokens"
                  label="压缩预留输出 Tokens"
                  monoFieldName="max_output_tokens"
                  min={MODEL_LIMIT_FIELD_LIMITS.max_output_tokens.min}
                  value={maxOutputInput}
                  error={errors.max_output_tokens}
                  hint="只影响自动压缩阈值（计算阈值时预留的输出空间），不修改实际请求的 max_tokens；模型回复的实际输出上限由上方「最大输出 Tokens」（max_tokens）控制。"
                  onChange={(value) => handleLimitInputChange("max_output_tokens", value)}
                />
              </div>
              <p
                id="cfg-model-limits-hint"
                data-testid="cfg-model-limits-hint"
                className="text-xs leading-relaxed text-muted-foreground"
              >
                {limitsHint}
              </p>
            </div>
          ) : null}

          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label htmlFor="cfg-reasoning-effort">推理强度</Label>
              <span className="font-mono text-2xs text-muted-foreground/80">reasoning_effort</span>
            </div>
            <Select value={draft.reasoning_effort} onValueChange={(value) => patchDraft("reasoning_effort", value)}>
              <SelectTrigger id="cfg-reasoning-effort" className="w-full">
                <SelectValue placeholder="选择推理强度" />
              </SelectTrigger>
              <SelectContent>
                {REASONING_LEVELS.map((level) => (
                  <SelectItem key={level} value={level}>
                    {REASONING_LABELS[level]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground">
              可选：无 / 低 / 中 / 高 / 超高 / 最高（具体可用档位取决于模型）。
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <NumberInputField
              id="cfg-max-turns"
              label="最大轮数"
              monoFieldName="max_turns"
              min={NUMERIC_FIELD_LIMITS.max_turns.min}
              max={NUMERIC_FIELD_LIMITS.max_turns.max}
              value={draft.max_turns}
              error={errors.max_turns}
              hint="单次任务允许的最大工具调用轮数，整数 ≥ 1。"
              onChange={(value) => patchDraft("max_turns", value)}
            />
            <NumberInputField
              id="cfg-max-tokens"
              label="最大输出 Tokens"
              monoFieldName="max_tokens"
              min={NUMERIC_FIELD_LIMITS.max_tokens.min}
              value={draft.max_tokens}
              error={errors.max_tokens}
              restartRequired={restartRequiredKeys.has("max_tokens")}
              hint="单次模型回复的最大输出 token 数，整数 ≥ 256。"
              onChange={(value) => patchDraft("max_tokens", value)}
            />
          </div>

          <div className="md:col-span-2 md:max-w-sm">
            <NumberInputField
              id="cfg-subagent-max-turns"
              label="子 Agent 最大轮数"
              monoFieldName="subagent_max_turns"
              min={NUMERIC_FIELD_LIMITS.subagent_max_turns.min}
              max={NUMERIC_FIELD_LIMITS.subagent_max_turns.max}
              value={draft.subagent_max_turns}
              error={errors.subagent_max_turns}
              hint="每次派发子 Agent 的默认最大轮数（整数 1 – 500）；Agent 定义的 max_turns 或 agent 工具调用的 max_turns 参数可覆盖。保存后即时热更新。"
              onChange={(value) => patchDraft("subagent_max_turns", value)}
            />
          </div>

          <div className="space-y-2 md:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Label htmlFor="cfg-models">备用模型链</Label>
                {restartRequiredKeys.has("llm_fallback_models") ? <RestartBadge /> : null}
              </div>
              <span className="font-mono text-2xs text-muted-foreground/80">逗号分隔</span>
            </div>
            <Input
              id="cfg-models"
              type="text"
              placeholder="model-1, model-2"
              value={draft.llm_models_text}
              autoComplete="off"
              className="font-mono text-xs md:text-sm"
              onChange={(event) => patchDraft("llm_models_text", event.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              主模型失败时按顺序尝试的备用模型 ID 列表；多个模型用英文逗号分隔，留空表示不使用备用模型。
            </p>
          </div>
        </CardContent>
      </Card>

      {/* 2. 权限与工作目录 */}
      <Card className="gap-0 py-0">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheck className="size-icon text-muted-foreground" />
            权限与工作目录
          </CardTitle>
          <CardDescription>工具执行审批策略与会话工作目录</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-x-6 gap-y-5 px-5 py-5 md:grid-cols-2">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label htmlFor="cfg-permission-mode">权限模式</Label>
              <span className="font-mono text-2xs text-muted-foreground/80">permission_mode</span>
            </div>
            <Select value={draft.permission_mode} onValueChange={(value) => patchDraft("permission_mode", value)}>
              <SelectTrigger id="cfg-permission-mode" className="w-full">
                <SelectValue placeholder="选择权限模式" />
              </SelectTrigger>
              <SelectContent>
                {permissionValues.map((value) => (
                  <SelectItem key={value} value={value}>
                    {PERMISSION_OPTIONS.find((option) => option.value === value)?.label ?? value}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className="text-xs leading-relaxed text-muted-foreground">
              注意：在 default 模式下 Web 端没有审批弹窗，需要询问（ask）的操作会被直接拒绝。
            </p>
          </div>

          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label htmlFor="cfg-cwd">工作目录</Label>
              <span className="font-mono text-2xs text-muted-foreground/80">cwd（只读）</span>
            </div>
            <Input id="cfg-cwd" type="text" value={snapshot.cwd} disabled readOnly className="font-mono text-xs" />
            <p className="text-xs text-muted-foreground">工作目录在 Agent 服务启动时指定，此处仅展示、不可修改。</p>
          </div>
        </CardContent>
      </Card>

      {/* 3. 危险操作拦截 */}
      <Card className="gap-0 py-0" data-testid="cfg-risk-gate-section">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldAlert className="size-icon text-muted-foreground" />
            危险操作拦截
          </CardTitle>
          <CardDescription>在工具执行前拦截删除、移动、覆盖等危险操作，并要求确认</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-x-6 gap-y-5 px-5 py-5 md:grid-cols-2">
          <div className="md:col-span-2">
            <SwitchField
              id="cfg-risk-gate-enabled"
              label="启用危险操作拦截（risk_gate.enabled）"
              description={
                draft.risk_gate_enabled
                  ? "删除、移动、覆盖等危险操作执行前需要确认。关闭后，移动和覆盖类操作不再确认；删除类操作始终需要确认。"
                  : "当前已关闭：移动和覆盖类操作不再确认，删除类操作仍然需要确认。计划模式和不询问模式下，被拦截的操作直接拒绝。"
              }
              checked={draft.risk_gate_enabled}
              onCheckedChange={(checked) => patchDraft("risk_gate_enabled", checked)}
            />
          </div>

          <div className="space-y-2 md:max-w-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label htmlFor="cfg-risk-gate-level">严格程度</Label>
              <span className="font-mono text-2xs text-muted-foreground/80">risk_gate.level</span>
            </div>
            <Select
              value={draft.risk_gate_level}
              onValueChange={(value) => patchDraft("risk_gate_level", value as ConfigDraft["risk_gate_level"])}
            >
              <SelectTrigger id="cfg-risk-gate-level" aria-invalid={Boolean(errors.risk_gate_level)} className="w-full">
                <SelectValue placeholder="选择严格程度" />
              </SelectTrigger>
              <SelectContent>
                {RISK_GATE_LEVEL_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {errors.risk_gate_level ? (
              <p role="alert" className="text-xs text-destructive">
                {errors.risk_gate_level}
              </p>
            ) : (
              <p className="text-xs leading-relaxed text-muted-foreground">
                只拦高风险：删除与高风险操作需要确认；拦高和中风险（推荐）：还包括覆盖、权限变更、数据库语句等；拦截所有写操作：无法解析的命令也会要求确认。
              </p>
            )}
          </div>

          <div className="space-y-2 md:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label htmlFor="cfg-risk-gate-exempt-paths">免确认路径</Label>
              <span className="font-mono text-2xs text-muted-foreground/80">risk_gate.exempt_paths</span>
            </div>
            <Textarea
              id="cfg-risk-gate-exempt-paths"
              rows={4}
              value={draft.risk_gate_exempt_paths_text}
              placeholder={"/tmp/scratch\n/workspace/build-output"}
              aria-invalid={Boolean(errors.risk_gate_exempt_paths)}
              aria-describedby={
                errors.risk_gate_exempt_paths ? "cfg-risk-gate-exempt-paths-error" : "cfg-risk-gate-exempt-paths-hint"
              }
              className="font-mono text-xs"
              onChange={(event) => patchDraft("risk_gate_exempt_paths_text", event.target.value)}
            />
            {errors.risk_gate_exempt_paths ? (
              <p id="cfg-risk-gate-exempt-paths-error" role="alert" className="text-xs text-destructive">
                {errors.risk_gate_exempt_paths}
              </p>
            ) : (
              <p id="cfg-risk-gate-exempt-paths-hint" className="text-xs leading-relaxed text-muted-foreground">
                每行一个绝对路径（以 /
                开头），命中这些路径前缀的移动、覆盖类操作不再确认；删除类操作始终需要确认。留空表示没有免确认路径。
              </p>
            )}
          </div>

          <div
            className="rounded-md border border-border/60 bg-muted/20 px-4 py-3 text-xs md:col-span-2"
            data-testid="cfg-risk-gate-categories"
          >
            <p className="font-medium text-foreground">被拦截的操作类别</p>
            <ul className="mt-2 flex flex-wrap gap-2">
              {RISK_GATE_CATEGORY_ITEMS.map((item) => (
                <li
                  key={item.code}
                  className="inline-flex items-center gap-2 rounded-full border border-border/70 bg-background/60 px-3 py-1 text-2xs text-muted-foreground"
                >
                  <span className="text-foreground">{item.label}</span>
                  <span className="font-mono text-2xs text-muted-foreground/80">{item.code}</span>
                </li>
              ))}
            </ul>
            <p className="mt-3 leading-relaxed text-muted-foreground">
              计划模式和不询问模式下，被拦截的操作直接拒绝。保存后立即生效。
            </p>
          </div>

          {errors.risk_gate ? (
            <p role="alert" className="text-xs text-destructive md:col-span-2">
              {errors.risk_gate}
            </p>
          ) : null}
        </CardContent>
      </Card>

      {/* 4. 上下文与压缩 */}
      <Card className="gap-0 py-0">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <CardTitle className="text-base">上下文与压缩</CardTitle>
          <CardDescription>长对话历史自动精简与压缩阈值</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 px-5 py-5 md:grid-cols-2">
          <SwitchField
            id="cfg-auto-compact"
            label="自动压缩（auto_compact）"
            description="上下文接近阈值时自动总结压缩历史消息。"
            checked={draft.auto_compact}
            onCheckedChange={(checked) => patchDraft("auto_compact", checked)}
          />
          <SwitchField
            id="cfg-microcompact"
            label="微压缩（microcompact）"
            description="自动清理较早的工具输出内容以节省上下文空间。"
            checked={draft.microcompact}
            onCheckedChange={(checked) => patchDraft("microcompact", checked)}
          />
          <SwitchField
            id="cfg-memory-auto-extract"
            label="长期记忆自动提取（memory_auto_extract）"
            description="成功的主对话轮次结束后，后台调用同模型提取可复用事实并写入项目 .0xsy/memory。保存后热更新到运行中的会话，后续轮次即按新开关生效。"
            checked={draft.memory_auto_extract}
            onCheckedChange={(checked) => patchDraft("memory_auto_extract", checked)}
          />
          <SwitchField
            id="cfg-memory-auto-consolidate"
            label="长期记忆自动整理（memory_auto_consolidate）"
            description="项目记忆达到数量门槛且距上次整理满 24 小时后，后台合并重复、清理过期事实并维护 MEMORY.md 索引。保存后热更新，后续轮次即按新开关生效。"
            checked={draft.memory_auto_consolidate}
            onCheckedChange={(checked) => patchDraft("memory_auto_consolidate", checked)}
          />
          <div className="md:col-span-2 md:max-w-sm">
            <NumberInputField
              id="cfg-auto-compact-threshold"
              label="自动压缩阈值 Tokens"
              monoFieldName="auto_compact_threshold_tokens"
              min={NUMERIC_FIELD_LIMITS.auto_compact_threshold_tokens.min}
              value={draft.auto_compact_threshold_tokens}
              error={errors.auto_compact_threshold_tokens}
              hint="上下文 token 占用达到该阈值（整数 ≥ 1000）时触发自动压缩。"
              onChange={(value) => patchDraft("auto_compact_threshold_tokens", value)}
            />
          </div>
        </CardContent>
      </Card>

      {/* 5. Shell 与浏览器 */}
      <Card className="gap-0 py-0">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <CardTitle className="flex items-center gap-2 text-base">
            <Terminal className="size-icon text-muted-foreground" />
            Shell 与浏览器
          </CardTitle>
          <CardDescription>命令执行超时与内置浏览器安全策略</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 px-5 py-5 md:grid-cols-2">
          <NumberInputField
            id="cfg-bash-timeout"
            label="Shell 命令超时（ms）"
            monoFieldName="bash_timeout_ms"
            min={NUMERIC_FIELD_LIMITS.bash_timeout_ms.min}
            value={draft.bash_timeout_ms}
            error={errors.bash_timeout_ms}
            hint="单次 Bash 命令允许执行的最长时间（毫秒），整数 ≥ 1000。"
            onChange={(value) => patchDraft("bash_timeout_ms", value)}
          />
          <NumberInputField
            id="cfg-browser-idle-timeout"
            label="浏览器空闲回收超时（ms）"
            monoFieldName="browser_idle_timeout_ms"
            min={NUMERIC_FIELD_LIMITS.browser_idle_timeout_ms.min}
            value={draft.browser_idle_timeout_ms}
            error={errors.browser_idle_timeout_ms}
            restartRequired={restartRequiredKeys.has("browser_idle_timeout_ms")}
            hint="浏览器空闲多久后自动回收关闭（毫秒），0 表示禁用空闲回收。"
            onChange={(value) => patchDraft("browser_idle_timeout_ms", value)}
          />
          <SwitchField
            id="cfg-browser-headless"
            label="无头浏览器（browser_headless）"
            description="以无界面模式运行浏览器；新启动的浏览器生效。"
            checked={draft.browser_headless}
            restartRequired={restartRequiredKeys.has("browser_headless")}
            onCheckedChange={(checked) => patchDraft("browser_headless", checked)}
          />
          <SwitchField
            id="cfg-browser-block-private"
            label="拦截内网地址（browser_block_private）"
            description="拦截内网与回环段地址访问；云元数据地址始终拦截。"
            checked={draft.browser_block_private}
            restartRequired={restartRequiredKeys.has("browser_block_private")}
            onCheckedChange={(checked) => patchDraft("browser_block_private", checked)}
          />
        </CardContent>
      </Card>

      {/* 6. 日志 */}
      <Card className="gap-0 py-0" data-testid="cfg-log-card">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <CardTitle className="flex items-center gap-2 text-base">
            <ScrollText className="size-icon text-muted-foreground" />
            日志
          </CardTitle>
          <CardDescription>日志中心的保留与自动清理策略</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 px-5 py-5 md:grid-cols-2">
          <NumberInputField
            id="cfg-log-retention-days"
            testId="cfg-log-retention-days"
            label="日志保留天数"
            monoFieldName="log_retention_days"
            min={NUMERIC_FIELD_LIMITS.log_retention_days.min}
            max={NUMERIC_FIELD_LIMITS.log_retention_days.max}
            value={draft.log_retention_days}
            error={errors.log_retention_days}
            hint="超过这个天数的日志会被自动清理；必须为正整数，默认 30。"
            onChange={(value) => patchDraft("log_retention_days", value)}
          />
        </CardContent>
      </Card>

      {/* 7. 模型请求重试 */}
      <Card className="gap-0 py-0">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <CardTitle className="flex items-center gap-2 text-base">
            <ListRestart className="size-icon text-muted-foreground" />
            模型请求重试
          </CardTitle>
          <CardDescription>LLM 请求失败时的自动重试次数与退避间隔</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 px-5 py-5 md:grid-cols-3">
          <NumberInputField
            id="cfg-llm-max-retries"
            label="最大重试次数"
            monoFieldName="llm_max_retries"
            min={NUMERIC_FIELD_LIMITS.llm_max_retries.min}
            max={NUMERIC_FIELD_LIMITS.llm_max_retries.max}
            value={draft.llm_max_retries}
            error={errors.llm_max_retries}
            restartRequired={restartRequiredKeys.has("llm_max_retries")}
            hint="0 表示关闭自动重试；范围 0 – 20。"
            onChange={(value) => patchDraft("llm_max_retries", value)}
          />
          <NumberInputField
            id="cfg-llm-retry-base"
            label="重试基础间隔（ms）"
            monoFieldName="llm_retry_base_ms"
            min={NUMERIC_FIELD_LIMITS.llm_retry_base_ms.min}
            value={draft.llm_retry_base_ms}
            error={errors.llm_retry_base_ms}
            restartRequired={restartRequiredKeys.has("llm_retry_base_ms")}
            hint="首次重试前的基础等待毫秒数。"
            onChange={(value) => patchDraft("llm_retry_base_ms", value)}
          />
          <NumberInputField
            id="cfg-llm-retry-max"
            label="重试最大间隔（ms）"
            monoFieldName="llm_retry_max_ms"
            min={NUMERIC_FIELD_LIMITS.llm_retry_max_ms.min}
            value={draft.llm_retry_max_ms}
            error={errors.llm_retry_max_ms}
            restartRequired={restartRequiredKeys.has("llm_retry_max_ms")}
            hint="指数退避后的单次重试最大等待毫秒数。"
            onChange={(value) => patchDraft("llm_retry_max_ms", value)}
          />
        </CardContent>
      </Card>

      {/* 8. 0xSY Recon 同步 */}
      <Card className="gap-0 py-0" data-testid="cfg-recon-card">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <CardTitle className="flex items-center gap-2 text-base">
            <Globe className="size-icon text-muted-foreground" />
            0xSY Recon 同步
          </CardTitle>
          <CardDescription>0xSY Recon 资产收集服务地址，用于在项目授权范围旁同步范围与资产</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 px-5 py-5 md:grid-cols-2">
          <div className="space-y-2 md:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label htmlFor="cfg-recon-base-url">Recon 服务地址</Label>
              <span className="font-mono text-2xs text-muted-foreground/80">recon_base_url</span>
            </div>
            <Input
              id="cfg-recon-base-url"
              data-testid="cfg-recon-base-url"
              type="url"
              inputMode="url"
              value={draft.recon_base_url}
              placeholder={DEFAULT_RECON_BASE_URL}
              aria-invalid={Boolean(errors.recon_base_url)}
              aria-describedby={errors.recon_base_url ? "cfg-recon-base-url-error" : "cfg-recon-base-url-hint"}
              autoComplete="off"
              spellCheck={false}
              className="font-mono text-xs md:text-sm"
              onChange={(event) => patchDraft("recon_base_url", event.target.value)}
            />
            {errors.recon_base_url ? (
              <p id="cfg-recon-base-url-error" role="alert" className="text-xs text-destructive">
                {errors.recon_base_url}
              </p>
            ) : (
              <p id="cfg-recon-base-url-hint" className="text-xs leading-relaxed text-muted-foreground">
                默认 {DEFAULT_RECON_BASE_URL}；修改后点击「保存更改」写入 PUT /api/config，后续「从 0xSY Recon
                同步」使用该地址访问 Recon 服务。
              </p>
            )}
          </div>
        </CardContent>
      </Card>

      {saveError ? (
        <div
          role="alert"
          className="rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3 text-xs text-destructive"
        >
          保存失败：{saveError}（已保留当前编辑内容，可修改后重试或放弃更改）
        </div>
      ) : null}

      {/* Sticky action bar — only rendered while there are unsaved edits so it never covers the
          form on first load; compact single-row layout on mobile. */}
      {dirty ? (
        <div className="glass-strong sticky bottom-2 z-20 flex items-center justify-between gap-2 rounded-lg px-3 py-2 sm:bottom-3 sm:px-4 sm:py-3">
          <div className="flex min-w-0 items-center gap-2">
            <span className="inline-flex shrink-0 items-center gap-2 text-xs font-medium text-amber-700 sm:text-sm dark:text-amber-400">
              <span className="size-2 rounded-full bg-amber-500" />
              <span className="sm:hidden">未保存</span>
              <span className="hidden sm:inline">有未保存更改</span>
            </span>
            {!valid && errorMessages[0] ? (
              <span
                className="line-clamp-2 min-w-0 text-2xs leading-snug break-words text-destructive sm:text-xs"
                title={errorMessages[0]}
              >
                {errorMessages[0]}
              </span>
            ) : null}
          </div>

          <div className="flex shrink-0 items-center justify-end gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleDiscard}
              disabled={saving}
              aria-label="放弃更改"
              className="h-control-sm px-3 text-xs"
            >
              <RotateCcw />
              <span className="hidden sm:inline">放弃更改</span>
              <span className="sm:hidden">放弃</span>
            </Button>
            <Button
              type="button"
              size="sm"
              onClick={() => void handleSave()}
              disabled={saving || !valid}
              className="h-control-sm px-3 text-xs"
            >
              {saving ? <Loader2 className="animate-spin" /> : <Save />}
              {saving ? "保存中" : "保存更改"}
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
