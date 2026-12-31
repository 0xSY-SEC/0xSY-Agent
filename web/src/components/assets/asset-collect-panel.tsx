"use client";

import { CircleAlert, Radar } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  ASSET_TASK_KIND_LABELS,
  ASSET_TASK_KINDS,
  type AssetCollectTask,
  type AssetProviderStatus,
  type AssetTaskKind,
  type DueDiligenceCandidate,
  isCollectTaskActive,
  startDueDiligence,
  type TrackedAssetTask,
  taskMatchesScope,
} from "@/lib/assets";
import { cn } from "@/lib/utils";
import { DomainBruteForm } from "./asset-domain-brute-form";
import { DomainCollectForm } from "./asset-domain-collect-form";
import { DueDiligenceForm } from "./asset-due-diligence-form";
import { HostCollideForm } from "./asset-host-collide-form";
import { PortScanForm } from "./asset-port-scan-form";
import { AssetTaskList } from "./asset-task-list";
import type { StartedAssetTask } from "./asset-task-shared";

export interface AssetCollectPanelProps {
  /** Project scope for new tasks (null = none selected). */
  projectId: string | null;
  /** Session scope for new tasks (null = all sessions / none selected). */
  sessionId: string | null;
  /** Provider status supplies mapping-platform labels (backend label preferred). */
  providerStatus?: AssetProviderStatus | null;
  /** Called once when a task reaches a terminal status (refresh the dashboard). */
  onTaskFinished?: () => void;
}

/**
 * Generic asset task hub: domain collection / domain brute-force / HOST collision / port scan,
 * plus a locally tracked task list for the current ownership scope. The backend has no task-list
 * endpoint, so only tasks started while this page has been open are recorded.
 */
export function AssetCollectPanel({ projectId, sessionId, providerStatus, onTaskFinished }: AssetCollectPanelProps) {
  const [mode, setMode] = React.useState<AssetTaskKind>("domain_collect");
  const [tasks, setTasks] = React.useState<TrackedAssetTask[]>([]);
  const notifiedRef = React.useRef<Set<string>>(new Set());
  const onTaskFinishedRef = React.useRef(onTaskFinished);
  onTaskFinishedRef.current = onTaskFinished;

  const hasScope = Boolean(projectId || sessionId);

  const handleStarted = React.useCallback(
    (started: StartedAssetTask) => {
      setTasks((prev) => {
        if (prev.some((entry) => entry.id === started.task.id)) return prev;
        const tracked: TrackedAssetTask = {
          id: started.task.id,
          kind: started.kind,
          task: started.task,
          scope: started.scope ?? { project_id: projectId, session_id: sessionId },
          target: started.target || started.task.domain,
          note: started.note,
          started_at: Date.now(),
        };
        return [tracked, ...prev];
      });
    },
    [projectId, sessionId],
  );

  const handleUpdate = React.useCallback((taskId: string, next: AssetCollectTask) => {
    setTasks((prev) => prev.map((entry) => (entry.id === taskId ? { ...entry, task: next } : entry)));
  }, []);

  const handleRetryDueDiligence = React.useCallback(
    async (tracked: TrackedAssetTask, candidate: DueDiligenceCandidate) => {
      const company = (tracked.target || tracked.task.domain).trim();
      if (!company) throw new Error("缺少企业名称，无法重新发起尽调");
      const task = await startDueDiligence({
        company,
        entid: candidate.entid,
        project_id: tracked.scope.project_id,
        session_id: tracked.scope.session_id,
      });
      setTasks((prev) => {
        if (prev.some((entry) => entry.id === task.id)) return prev;
        const next: TrackedAssetTask = {
          id: task.id,
          kind: "due_diligence",
          task,
          scope: tracked.scope,
          target: company,
          note: `已选择候选企业：${candidate.name}（${candidate.entid}）`,
          started_at: Date.now(),
        };
        return [next, ...prev];
      });
      toast.success("已按所选企业重新发起尽调", { description: candidate.name });
    },
    [],
  );

  // Refresh the dashboard once per task when it reaches a terminal status.
  React.useEffect(() => {
    let hasNewTerminal = false;
    for (const entry of tasks) {
      if (!isCollectTaskActive(entry.task.status) && !notifiedRef.current.has(entry.id)) {
        notifiedRef.current.add(entry.id);
        hasNewTerminal = true;
      }
    }
    if (hasNewTerminal) onTaskFinishedRef.current?.();
  }, [tasks]);

  const visibleTasks = React.useMemo(
    () => tasks.filter((entry) => taskMatchesScope(entry, projectId, sessionId)),
    [tasks, projectId, sessionId],
  );

  return (
    <Card className="gap-0 py-0" data-testid="asset-collect-panel">
      <CardHeader className="border-b px-4 py-4 [.border-b]:pb-4">
        <CardTitle className="flex items-center gap-2 text-sm font-semibold">
          <Radar className="size-icon text-sky-500" aria-hidden="true" />
          资产任务
        </CardTitle>
        <CardDescription className="text-xs leading-relaxed">
          域名收集、域名爆破、HOST 碰撞与端口扫描；新任务与结果归属当前项目 / 会话范围，可同时运行多个任务。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 px-4 py-4">
        <div
          role="tablist"
          aria-label="资产任务类型"
          className="flex flex-wrap gap-1 rounded-md border border-border/60 bg-muted/30 p-1"
        >
          {ASSET_TASK_KINDS.map((kind) => {
            const active = mode === kind;
            return (
              <button
                key={kind}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setMode(kind)}
                data-testid={`asset-task-tab-${kind}`}
                className={cn(
                  "inline-flex h-control-sm items-center rounded-sm px-2.5 text-xs transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
                  active
                    ? "bg-background font-medium text-foreground shadow-xs"
                    : "text-muted-foreground hover:bg-background/60 hover:text-foreground",
                )}
              >
                {ASSET_TASK_KIND_LABELS[kind]}
              </button>
            );
          })}
        </div>

        {!hasScope ? (
          <p
            className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] leading-relaxed text-amber-800 dark:text-amber-200"
            role="status"
            data-testid="asset-collect-scope-hint"
          >
            <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
            <span>请先在上方筛选栏选择项目或会话范围，再启动任务；任务结果会归属到该范围。</span>
          </p>
        ) : null}

        <div role="tabpanel" data-testid={`asset-task-panel-${mode}`}>
          {mode === "domain_collect" ? (
            <DomainCollectForm
              projectId={projectId}
              sessionId={sessionId}
              providerStatus={providerStatus}
              onStarted={handleStarted}
            />
          ) : null}
          {mode === "domain_brute" ? (
            <DomainBruteForm projectId={projectId} sessionId={sessionId} onStarted={handleStarted} />
          ) : null}
          {mode === "host_collide" ? (
            <HostCollideForm projectId={projectId} sessionId={sessionId} onStarted={handleStarted} />
          ) : null}
          {mode === "port_scan" ? (
            <PortScanForm projectId={projectId} sessionId={sessionId} onStarted={handleStarted} />
          ) : null}
          {mode === "due_diligence" ? (
            <DueDiligenceForm
              projectId={projectId}
              sessionId={sessionId}
              providerStatus={providerStatus}
              onStarted={handleStarted}
            />
          ) : null}
        </div>
      </CardContent>

      <div className="border-t px-4 py-4" data-testid="asset-tasks-section">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold">
            任务列表
            <span className="font-mono text-[11px] font-normal text-muted-foreground" data-testid="asset-task-count">
              当前范围 · {visibleTasks.length}
            </span>
          </h3>
          <span className="text-[10px] text-muted-foreground">仅记录本次打开页面后启动的任务</span>
        </div>
        <AssetTaskList tasks={visibleTasks} onUpdate={handleUpdate} onRetryDueDiligence={handleRetryDueDiligence} />
      </div>
    </Card>
  );
}
