"use client";

import { Loader2, Play } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { DOMAIN_BRUTE_LIMITS, DOMAIN_BRUTE_SOURCES, startDomainBrute } from "@/lib/assets";
import { errorMessage } from "@/lib/utils";
import {
  dedupeTokens,
  parseStrictInt,
  rangeError,
  type StartedAssetTask,
  splitTokenList,
  TaskFormError,
  TaskPill,
} from "./asset-task-shared";

const DEFAULT_SOURCES = ["roots", "suffixes", "permute", "company", "builtin"];

export interface DomainBruteFormProps {
  projectId: string | null;
  sessionId: string | null;
  onStarted: (started: StartedAssetTask) => void;
}

export function DomainBruteForm({ projectId, sessionId, onStarted }: DomainBruteFormProps) {
  const [domain, setDomain] = React.useState("");
  const [wordsText, setWordsText] = React.useState("");
  const [selectedSources, setSelectedSources] = React.useState<string[]>(DEFAULT_SOURCES);
  const [statusProbe, setStatusProbe] = React.useState(true);
  const [maxCandidatesInput, setMaxCandidatesInput] = React.useState(
    String(DOMAIN_BRUTE_LIMITS.max_candidates.default),
  );
  const [starting, setStarting] = React.useState(false);
  const [startError, setStartError] = React.useState<string | null>(null);

  const hasScope = Boolean(projectId || sessionId);
  const words = React.useMemo(() => dedupeTokens(splitTokenList(wordsText)), [wordsText]);
  const wordsError =
    words.length > DOMAIN_BRUTE_LIMITS.words_max
      ? `自定义候选词最多 ${DOMAIN_BRUTE_LIMITS.words_max} 个（当前 ${words.length} 个）`
      : words.some((word) => word.length > DOMAIN_BRUTE_LIMITS.word_max_length)
        ? `单个候选词最多 ${DOMAIN_BRUTE_LIMITS.word_max_length} 个字符`
        : null;
  const maxCandidates = parseStrictInt(maxCandidatesInput);
  const maxCandidatesError =
    maxCandidates === null ||
    maxCandidates < DOMAIN_BRUTE_LIMITS.max_candidates.min ||
    maxCandidates > DOMAIN_BRUTE_LIMITS.max_candidates.max
      ? rangeError("候选数量上限", DOMAIN_BRUTE_LIMITS.max_candidates.min, DOMAIN_BRUTE_LIMITS.max_candidates.max)
      : null;

  const toggleSource = (id: string) => {
    setSelectedSources((prev) => (prev.includes(id) ? prev.filter((entry) => entry !== id) : [...prev, id]));
  };

  const handleStart = async () => {
    const trimmed = domain.trim();
    if (!trimmed) {
      toast.error("请输入要爆破的域名");
      return;
    }
    if (!hasScope) {
      toast.error("请先选择项目或会话范围", { description: "爆破结果需要归属到具体项目或会话" });
      return;
    }
    if (selectedSources.length === 0) {
      const message = "请至少选择一种候选生成方式";
      setStartError(message);
      toast.error(message);
      return;
    }
    if (wordsError) {
      setStartError(wordsError);
      toast.error("自定义候选词无效", { description: wordsError });
      return;
    }
    if (maxCandidatesError || maxCandidates === null) {
      const message = maxCandidatesError ?? rangeError("候选数量上限", 1, DOMAIN_BRUTE_LIMITS.max_candidates.max);
      setStartError(message);
      toast.error("参数无效", { description: message });
      return;
    }
    if (starting) return;
    setStarting(true);
    setStartError(null);
    try {
      const task = await startDomainBrute({
        domain: trimmed,
        words,
        sources: selectedSources,
        status_probe: statusProbe,
        max_candidates: maxCandidates,
        project_id: projectId,
        session_id: sessionId,
      });
      onStarted({
        kind: "domain_brute",
        task,
        target: trimmed,
        note: `方式：${selectedSources.join(", ")}${words.length > 0 ? ` · 自定义词 ${words.length}` : ""}${statusProbe ? " · 状态探测" : ""}`,
      });
    } catch (error) {
      const message = errorMessage(error);
      setStartError(message);
      toast.error("启动域名爆破失败", { description: message });
    } finally {
      setStarting(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-col gap-2 sm:flex-row">
        <Input
          value={domain}
          onChange={(event) => setDomain(event.target.value)}
          placeholder="目标域名，例如 example.com"
          aria-label="要爆破的目标域名"
          disabled={starting}
          data-testid="asset-brute-domain"
          className="h-control-sm flex-1 text-xs"
          onKeyDown={(event) => {
            if (event.key === "Enter" && !event.nativeEvent.isComposing) {
              event.preventDefault();
              void handleStart();
            }
          }}
        />
        <Button
          type="button"
          size="sm"
          onClick={() => void handleStart()}
          disabled={starting || !domain.trim() || !hasScope || selectedSources.length === 0}
          data-testid="asset-brute-start"
          className="h-control-sm shrink-0 gap-1 text-xs"
        >
          {starting ? (
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
          ) : (
            <Play className="size-icon" aria-hidden="true" />
          )}
          {starting ? "启动中…" : "开始爆破"}
        </Button>
      </div>

      <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_170px]">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <Label htmlFor="asset-brute-words" className="text-xs">
              自定义候选词（可选）
            </Label>
            <span className="font-mono text-[10px] text-muted-foreground">
              {words.length}/{DOMAIN_BRUTE_LIMITS.words_max}
            </span>
          </div>
          <Textarea
            id="asset-brute-words"
            value={wordsText}
            onChange={(event) => setWordsText(event.target.value)}
            placeholder="每行或逗号 / 空格分隔，例如 api, dev, staging"
            disabled={starting}
            data-testid="asset-brute-words"
            aria-invalid={Boolean(wordsError)}
            className="min-h-16 font-mono text-xs"
          />
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            提供自定义词时始终参与生成；最多 {DOMAIN_BRUTE_LIMITS.words_max} 个。
          </p>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="asset-brute-max-candidates" className="text-xs">
            候选数量上限
          </Label>
          <Input
            id="asset-brute-max-candidates"
            type="number"
            inputMode="numeric"
            min={DOMAIN_BRUTE_LIMITS.max_candidates.min}
            max={DOMAIN_BRUTE_LIMITS.max_candidates.max}
            step={1}
            value={maxCandidatesInput}
            onChange={(event) => setMaxCandidatesInput(event.target.value)}
            disabled={starting}
            aria-invalid={Boolean(maxCandidatesError)}
            data-testid="asset-brute-max-candidates"
            className="h-control-sm text-xs"
          />
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            默认 {DOMAIN_BRUTE_LIMITS.max_candidates.default}，范围 1 – {DOMAIN_BRUTE_LIMITS.max_candidates.max}。
          </p>
        </div>
      </div>
      {wordsError ? (
        <p role="alert" className="text-[11px] text-destructive" data-testid="asset-brute-words-error">
          {wordsError}
        </p>
      ) : null}
      {maxCandidatesError ? (
        <p role="alert" className="text-[11px] text-destructive" data-testid="asset-brute-max-candidates-error">
          {maxCandidatesError}
        </p>
      ) : null}

      <fieldset className="m-0 flex flex-wrap items-center gap-2 border-0 p-0" aria-label="候选生成方式">
        <legend className="sr-only">候选生成方式</legend>
        <span className="text-[11px] text-muted-foreground">生成方式</span>
        {DOMAIN_BRUTE_SOURCES.map((option) => (
          <TaskPill
            key={option.id}
            active={selectedSources.includes(option.id)}
            disabled={starting}
            title={option.hint}
            onClick={() => toggleSource(option.id)}
            testId={`asset-brute-source-${option.id}`}
          >
            {option.label}
          </TaskPill>
        ))}
      </fieldset>

      <fieldset className="m-0 flex flex-wrap items-center gap-2 border-0 p-0" aria-label="爆破选项">
        <legend className="sr-only">爆破选项</legend>
        <span className="text-[11px] text-muted-foreground">收集选项</span>
        <TaskPill
          active={statusProbe}
          disabled={starting}
          title="对授权范围内的候选域名探测 HTTP 状态（范围外不发起请求）"
          onClick={() => setStatusProbe((value) => !value)}
          testId="asset-brute-status-probe"
        >
          HTTP 状态探测
        </TaskPill>
      </fieldset>

      {startError ? <TaskFormError testId="asset-brute-start-error">启动失败：{startError}</TaskFormError> : null}
    </div>
  );
}
