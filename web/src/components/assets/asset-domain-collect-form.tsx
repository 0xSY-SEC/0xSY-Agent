"use client";

import { Loader2, Play } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  type AssetProviderStatus,
  DOMAIN_COLLECT_SOURCES,
  domainCollectSourceLabel,
  startDomainCollect,
} from "@/lib/assets";
import { errorMessage } from "@/lib/utils";
import { type StartedAssetTask, TaskFormError, TaskPill } from "./asset-task-shared";

export interface DomainCollectFormProps {
  projectId: string | null;
  sessionId: string | null;
  providerStatus?: AssetProviderStatus | null;
  onStarted: (started: StartedAssetTask) => void;
}

export function DomainCollectForm({ projectId, sessionId, providerStatus, onStarted }: DomainCollectFormProps) {
  const [domain, setDomain] = React.useState("");
  const [selectedSources, setSelectedSources] = React.useState<string[]>(() =>
    DOMAIN_COLLECT_SOURCES.map((option) => option.id),
  );
  const [statusProbe, setStatusProbe] = React.useState(true);
  const [whois, setWhois] = React.useState(true);
  const [starting, setStarting] = React.useState(false);
  const [startError, setStartError] = React.useState<string | null>(null);

  const hasScope = Boolean(projectId || sessionId);

  const toggleSource = (id: string) => {
    setSelectedSources((prev) => (prev.includes(id) ? prev.filter((entry) => entry !== id) : [...prev, id]));
  };

  const handleStart = async () => {
    const trimmed = domain.trim();
    if (!trimmed) {
      toast.error("请输入要收集的域名");
      return;
    }
    if (!hasScope) {
      toast.error("请先选择项目或会话范围", { description: "收集到的资产需要归属到具体项目或会话" });
      return;
    }
    if (selectedSources.length === 0) {
      const message = "请至少选择一种收集来源";
      setStartError(message);
      toast.error(message);
      return;
    }
    if (starting) return;
    setStarting(true);
    setStartError(null);
    try {
      const task = await startDomainCollect({
        domain: trimmed,
        sources: selectedSources,
        status_probe: statusProbe,
        whois,
        project_id: projectId,
        session_id: sessionId,
      });
      onStarted({
        kind: "domain_collect",
        task,
        target: trimmed,
        note: `来源：${selectedSources.join(", ")}${statusProbe ? " · 状态探测" : ""}${whois ? " · Whois" : ""}`,
      });
    } catch (error) {
      const message = errorMessage(error);
      setStartError(message);
      toast.error("启动域名收集失败", { description: message });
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
          aria-label="要收集的目标域名"
          disabled={starting}
          data-testid="asset-collect-domain"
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
          data-testid="asset-collect-start"
          className="h-control-sm shrink-0 gap-1 text-xs"
        >
          {starting ? (
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
          ) : (
            <Play className="size-icon" aria-hidden="true" />
          )}
          {starting ? "启动中…" : "开始收集"}
        </Button>
      </div>

      <fieldset className="m-0 flex flex-wrap items-center gap-2 border-0 p-0" aria-label="收集来源">
        <legend className="sr-only">收集来源</legend>
        <span className="text-[11px] text-muted-foreground">收集来源</span>
        {DOMAIN_COLLECT_SOURCES.map((option) => (
          <TaskPill
            key={option.id}
            active={selectedSources.includes(option.id)}
            disabled={starting}
            title={option.hint}
            onClick={() => toggleSource(option.id)}
            testId={`asset-collect-source-${option.id}`}
          >
            {domainCollectSourceLabel(option, providerStatus)}
          </TaskPill>
        ))}
      </fieldset>

      <fieldset className="m-0 flex flex-wrap items-center gap-2 border-0 p-0" aria-label="收集选项">
        <legend className="sr-only">收集选项</legend>
        <span className="text-[11px] text-muted-foreground">收集选项</span>
        <TaskPill
          active={statusProbe}
          disabled={starting}
          title="对授权范围内的域名探测 HTTP 状态（范围外不发起请求）"
          onClick={() => setStatusProbe((value) => !value)}
          testId="asset-collect-status-probe"
        >
          HTTP 状态探测
        </TaskPill>
        <TaskPill
          active={whois}
          disabled={starting}
          title="查询目标域名的 Whois 信息"
          onClick={() => setWhois((value) => !value)}
          testId="asset-collect-whois"
        >
          Whois 查询
        </TaskPill>
      </fieldset>

      {startError ? <TaskFormError testId="asset-collect-start-error">启动失败：{startError}</TaskFormError> : null}
    </div>
  );
}
