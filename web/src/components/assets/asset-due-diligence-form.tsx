"use client";

import { CircleAlert, Loader2, Play } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { AppLink } from "@/components/app-link";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { type AssetProviderStatus, DUE_DILIGENCE_LIMITS, startDueDiligence } from "@/lib/assets";
import { errorMessage } from "@/lib/utils";
import { parseStrictInt, rangeError, type StartedAssetTask, TaskFormError } from "./asset-task-shared";

export interface DueDiligenceFormProps {
  projectId: string | null;
  sessionId: string | null;
  providerStatus?: AssetProviderStatus | null;
  onStarted: (started: StartedAssetTask) => void;
}

export function DueDiligenceForm({ projectId, sessionId, providerStatus, onStarted }: DueDiligenceFormProps) {
  const [company, setCompany] = React.useState("");
  const [entid, setEntid] = React.useState("");
  const [maxQueriesInput, setMaxQueriesInput] = React.useState(String(DUE_DILIGENCE_LIMITS.max_queries.default));
  const [starting, setStarting] = React.useState(false);
  const [startError, setStartError] = React.useState<string | null>(null);

  const hasScope = Boolean(projectId || sessionId);
  const fengniao = providerStatus?.providers.find((provider) => provider.key === "fengniao");
  const fengniaoUnconfigured = Boolean(fengniao && !fengniao.configured);

  const companyLength = [...company.trim()].length;
  const companyError =
    companyLength > DUE_DILIGENCE_LIMITS.company_max_length
      ? `企业名称最多 ${DUE_DILIGENCE_LIMITS.company_max_length} 个字符`
      : null;
  const trimmedEntid = entid.trim();
  const entidError =
    trimmedEntid !== "" && (trimmedEntid.length > 128 || !/^[A-Za-z0-9._-]+$/.test(trimmedEntid))
      ? "企业标识只能包含字母、数字、点、下划线或连字符（最多 128 个字符）"
      : null;
  const maxQueries = parseStrictInt(maxQueriesInput);
  const maxQueriesError =
    maxQueriesInput.trim() === ""
      ? null
      : maxQueries === null ||
          maxQueries < DUE_DILIGENCE_LIMITS.max_queries.min ||
          maxQueries > DUE_DILIGENCE_LIMITS.max_queries.max
        ? rangeError("最大查询次数", DUE_DILIGENCE_LIMITS.max_queries.min, DUE_DILIGENCE_LIMITS.max_queries.max)
        : null;

  const handleStart = async () => {
    const trimmed = company.trim();
    if (!trimmed) {
      toast.error("请输入要尽调的企业名称");
      return;
    }
    if (!hasScope) {
      toast.error("请先选择项目或会话范围", { description: "尽调报告需要归属到具体项目或会话" });
      return;
    }
    if (companyError) {
      setStartError(companyError);
      toast.error("企业名称无效", { description: companyError });
      return;
    }
    if (entidError) {
      setStartError(entidError);
      toast.error("企业标识无效", { description: entidError });
      return;
    }
    if (maxQueriesError) {
      setStartError(maxQueriesError);
      toast.error("参数无效", { description: maxQueriesError });
      return;
    }
    if (starting) return;
    setStarting(true);
    setStartError(null);
    try {
      const task = await startDueDiligence({
        company: trimmed,
        entid: trimmedEntid || undefined,
        max_queries: maxQueries ?? undefined,
        project_id: projectId,
        session_id: sessionId,
      });
      onStarted({
        kind: "due_diligence",
        task,
        target: trimmed,
        note: `企业尽调${trimmedEntid ? ` · 企业标识 ${trimmedEntid}` : ""}${maxQueries ? ` · 最多查询 ${maxQueries} 次` : ""}`,
      });
    } catch (error) {
      const message = errorMessage(error);
      setStartError(message);
      toast.error("启动一键尽调失败", { description: message });
    } finally {
      setStarting(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-col gap-2 sm:flex-row">
        <div className="min-w-0 flex-1 space-y-1">
          <Input
            value={company}
            onChange={(event) => setCompany(event.target.value)}
            placeholder="中文企业名称，例如 腾讯科技（深圳）有限公司"
            aria-label="要尽调的企业名称"
            disabled={starting}
            aria-invalid={Boolean(companyError)}
            data-testid="asset-dd-company"
            className="h-control-sm text-xs"
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                event.preventDefault();
                void handleStart();
              }
            }}
          />
          {companyError ? (
            <p role="alert" className="text-[11px] text-destructive" data-testid="asset-dd-company-error">
              {companyError}
            </p>
          ) : null}
        </div>
        <Button
          type="button"
          size="sm"
          onClick={() => void handleStart()}
          disabled={
            starting ||
            !company.trim() ||
            !hasScope ||
            Boolean(companyError) ||
            Boolean(entidError) ||
            Boolean(maxQueriesError)
          }
          data-testid="asset-dd-start"
          className="h-control-sm shrink-0 gap-1 text-xs"
        >
          {starting ? (
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
          ) : (
            <Play className="size-icon" aria-hidden="true" />
          )}
          {starting ? "启动中…" : "开始尽调"}
        </Button>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="asset-dd-entid" className="text-xs">
            企业标识（entid，可选）
          </Label>
          <Input
            id="asset-dd-entid"
            value={entid}
            onChange={(event) => setEntid(event.target.value)}
            placeholder="留空时按企业名称搜索"
            disabled={starting}
            aria-invalid={Boolean(entidError)}
            data-testid="asset-dd-entid"
            className="h-control-sm font-mono text-xs"
          />
          {entidError ? (
            <p role="alert" className="text-[11px] text-destructive" data-testid="asset-dd-entid-error">
              {entidError}
            </p>
          ) : (
            <p className="text-[11px] leading-relaxed text-muted-foreground">
              填入后直接使用该企业标识发起尽调，不再执行企业搜索；可从任务候选列表或其它记录中获取。
            </p>
          )}
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="asset-dd-max-queries" className="text-xs">
            最大查询次数
          </Label>
          <Input
            id="asset-dd-max-queries"
            type="number"
            inputMode="numeric"
            min={DUE_DILIGENCE_LIMITS.max_queries.min}
            max={DUE_DILIGENCE_LIMITS.max_queries.max}
            step={1}
            value={maxQueriesInput}
            onChange={(event) => setMaxQueriesInput(event.target.value)}
            disabled={starting}
            aria-invalid={Boolean(maxQueriesError)}
            data-testid="asset-dd-max-queries"
            className="h-control-sm text-xs"
          />
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            默认 {DUE_DILIGENCE_LIMITS.max_queries.default}，范围 1 – {DUE_DILIGENCE_LIMITS.max_queries.max}
            ；留空使用默认值。
          </p>
          {maxQueriesError ? (
            <p role="alert" className="text-[11px] text-destructive" data-testid="asset-dd-max-queries-error">
              {maxQueriesError}
            </p>
          ) : null}
        </div>
      </div>

      <p className="text-[11px] leading-relaxed text-muted-foreground">
        输入中文企业名称，先确认企业主体再查询 11 个风鸟维度并生成结构化报告（写入「尽调报告」资产）。
        搜索结果有多个候选时任务会失败并展示候选企业，可直接在下方任务列表中点击候选重新发起；也可以在上方手工填写企业标识后重新发起。
      </p>

      {fengniaoUnconfigured ? (
        <p
          className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] leading-relaxed text-amber-800 dark:text-amber-200"
          role="status"
          data-testid="asset-dd-credential-hint"
        >
          <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
          <span>
            当前配置状态显示风鸟凭证未配置，企业尽调暂不可用。请前往
            <AppLink
              href="/settings#provider-fengniao"
              className="mx-1 font-medium text-primary hover:underline"
              data-testid="asset-dd-go-configure-fengniao"
            >
              设置 → 测绘平台
            </AppLink>
            填写风鸟 Key，保存后立即生效。
          </span>
        </p>
      ) : null}

      {startError ? <TaskFormError testId="asset-dd-start-error">启动失败：{startError}</TaskFormError> : null}
    </div>
  );
}
