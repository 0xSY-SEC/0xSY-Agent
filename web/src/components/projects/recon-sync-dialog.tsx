"use client";

import { CheckCircle2, CircleAlert, Globe, Loader2, RefreshCw } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { listReconProjects, syncProjectRecon } from "@/lib/api";
import {
  formatSkippedInvalid,
  isReconEmptyScopeConflict,
  RECON_SKIPPED_DISPLAY_LIMIT,
  RECON_SYNC_MODE_OPTIONS,
  type ReconProject,
  type ReconSkippedInvalid,
  type ReconSyncMode,
  type ReconSyncResult,
  reconSyncSummary,
  reconSyncSummaryText,
  validateReconSyncRequest,
} from "@/lib/recon";
import type { ProjectSummary } from "@/lib/types";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

export interface ReconSyncDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  project: ProjectSummary | null;
  onSynced?: (result: ReconSyncResult) => void;
}

/** Stable keys for duplicate skipped-invalid entries without relying on array indexes. */
function keyedSkippedEntries(entries: ReconSkippedInvalid[]): { key: string; label: string }[] {
  const counts = new Map<string, number>();
  return entries.slice(0, RECON_SKIPPED_DISPLAY_LIMIT).map((entry) => {
    const base = `${entry.field}\u0000${entry.value}\u0000${entry.reason}`;
    const count = counts.get(base) ?? 0;
    counts.set(base, count + 1);
    return { key: `${base}#${count}`, label: formatSkippedInvalid(entry) };
  });
}

/** Load a 0xSY Recon project list and sync its scope/assets into the current project. */
export function ReconSyncDialog({ open, onOpenChange, project, onSynced }: ReconSyncDialogProps) {
  const { refreshProjects } = useAppStore();
  const projectId = project?.id ?? null;
  const [reconProjects, setReconProjects] = React.useState<ReconProject[]>([]);
  const [selectedProjectId, setSelectedProjectId] = React.useState("");
  const [mode, setMode] = React.useState<ReconSyncMode>("merge");
  const [includeAssets, setIncludeAssets] = React.useState(false);
  const [includePrivateIps, setIncludePrivateIps] = React.useState(false);
  const [listLoading, setListLoading] = React.useState(false);
  const [listError, setListError] = React.useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = React.useState(0);
  const [syncing, setSyncing] = React.useState(false);
  const [submitError, setSubmitError] = React.useState<string | null>(null);
  const [emptyScopeConflict, setEmptyScopeConflict] = React.useState<string | null>(null);
  const [result, setResult] = React.useState<ReconSyncResult | null>(null);
  const submitAbortRef = React.useRef<AbortController | null>(null);

  // Reset the dialog state whenever it opens (or the target project changes).
  // biome-ignore lint/correctness/useExhaustiveDependencies: only reset when the dialog opens or the target project changes
  React.useEffect(() => {
    if (!open) return;
    setReconProjects([]);
    setSelectedProjectId("");
    setMode("merge");
    setIncludeAssets(false);
    setIncludePrivateIps(false);
    setListError(null);
    setSubmitError(null);
    setEmptyScopeConflict(null);
    setResult(null);
    setSyncing(false);
  }, [open, projectId]);

  // Any input change invalidates a pending empty-replace confirmation.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset the confirmation whenever a sync input changes
  React.useEffect(() => {
    setEmptyScopeConflict(null);
  }, [selectedProjectId, mode, includeAssets, includePrivateIps]);

  // Load the Recon project list; `reloadNonce` is a deliberate retry trigger.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadNonce is a deliberate retry trigger
  React.useEffect(() => {
    if (!open || !projectId) {
      setListLoading(false);
      return;
    }
    const controller = new AbortController();
    let disposed = false;
    setListLoading(true);
    setListError(null);
    listReconProjects(controller.signal)
      .then((list) => {
        if (disposed || controller.signal.aborted) return;
        setReconProjects(list);
        setSelectedProjectId((prev) => (prev && list.some((entry) => entry.id === prev) ? prev : (list[0]?.id ?? "")));
      })
      .catch((err: unknown) => {
        if (disposed || controller.signal.aborted || isAbortError(err)) return;
        setListError(errorMessage(err));
      })
      .finally(() => {
        if (!disposed && !controller.signal.aborted) setListLoading(false);
      });
    return () => {
      disposed = true;
      controller.abort();
    };
  }, [open, projectId, reloadNonce]);

  React.useEffect(
    () => () => {
      submitAbortRef.current?.abort();
      submitAbortRef.current = null;
    },
    [],
  );

  const handleOpenChange = (next: boolean) => {
    if (!next && syncing) return;
    onOpenChange(next);
  };

  const handleSync = async (allowEmptyScope = false) => {
    if (!projectId || syncing) return;
    const validation = validateReconSyncRequest({ projectId, reconProjectId: selectedProjectId, mode });
    if (validation) {
      setSubmitError(validation);
      return;
    }
    submitAbortRef.current?.abort();
    const controller = new AbortController();
    submitAbortRef.current = controller;
    setSyncing(true);
    setSubmitError(null);
    setEmptyScopeConflict(null);
    if (!allowEmptyScope) setResult(null);
    try {
      const next = await syncProjectRecon(
        projectId,
        {
          reconProjectId: selectedProjectId,
          mode,
          includeAssets,
          includePrivateIps,
          ...(allowEmptyScope ? { allowEmptyScope: true } : {}),
        },
        controller.signal,
      );
      if (controller.signal.aborted) return;
      setResult(next);
      onSynced?.(next);
      void refreshProjects();
      toast.success("已从 0xSY Recon 同步", { description: reconSyncSummaryText(next) });
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      const message = errorMessage(err);
      if (!allowEmptyScope && isReconEmptyScopeConflict(err, mode)) {
        // Empty replace is guarded by the backend (409). Show an explicit second confirmation;
        // only a confirmed retry sends `allow_empty_scope: true`.
        setEmptyScopeConflict(message);
        return;
      }
      setSubmitError(message);
    } finally {
      if (submitAbortRef.current === controller) submitAbortRef.current = null;
      if (!controller.signal.aborted) setSyncing(false);
    }
  };

  const selectedMode = RECON_SYNC_MODE_OPTIONS.find((option) => option.value === mode) ?? RECON_SYNC_MODE_OPTIONS[0];
  const summary = result ? reconSyncSummary(result) : null;
  const submitDisabled =
    syncing || listLoading || Boolean(listError) || reconProjects.length === 0 || !selectedProjectId.trim();

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg" data-testid="recon-sync-dialog">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <Globe className="size-icon text-muted-foreground" aria-hidden="true" />从 0xSY Recon 同步
          </DialogTitle>
          <DialogDescription className="text-xs leading-relaxed">
            {project
              ? `将 0xSY Recon 项目中的域名、单个 IP、IP 段同步到「${project.name}」的授权范围（Scope）。`
              : "选择 0xSY Recon 项目并同步到当前项目的授权范围（Scope）。"}
          </DialogDescription>
        </DialogHeader>

        {listLoading ? (
          <div
            className="space-y-4"
            role="status"
            aria-label="正在加载 0xSY Recon 项目"
            data-testid="recon-sync-loading"
          >
            <div className="space-y-2">
              <Skeleton className="h-4 w-24" />
              <Skeleton className="h-control w-full" />
            </div>
            <div className="space-y-2">
              <Skeleton className="h-4 w-20" />
              <Skeleton className="h-control w-full" />
            </div>
            <Skeleton className="h-control w-full" />
          </div>
        ) : listError ? (
          <div
            className="flex flex-col gap-3 rounded-md border border-destructive/30 bg-destructive/5 p-3"
            role="alert"
            data-testid="recon-sync-list-error"
          >
            <div className="flex items-start gap-2 text-destructive">
              <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
              <div className="min-w-0 space-y-1">
                <p className="text-xs font-medium">加载 0xSY Recon 项目失败</p>
                <p className="text-xs leading-relaxed break-words">{listError}</p>
                <p className="text-2xs leading-relaxed text-muted-foreground">
                  请确认 0xSY Recon 服务已启动，并在「设置 → 0xSY Recon 同步」中检查服务地址。
                </p>
              </div>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-control-sm gap-1 self-start px-2 text-xs"
              onClick={() => setReloadNonce((value) => value + 1)}
              data-testid="recon-sync-list-retry"
            >
              <RefreshCw className="size-icon" aria-hidden="true" />
              重试
            </Button>
          </div>
        ) : reconProjects.length === 0 ? (
          <Empty className="p-6" data-testid="recon-sync-empty">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <Globe />
              </EmptyMedia>
              <EmptyTitle>0xSY Recon 暂无项目</EmptyTitle>
              <EmptyDescription>请先在 0xSY Recon 中创建或收集项目，然后重试加载项目列表。</EmptyDescription>
            </EmptyHeader>
            <EmptyContent className="items-center">
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-control-sm gap-1 px-3 text-xs"
                onClick={() => setReloadNonce((value) => value + 1)}
                data-testid="recon-sync-empty-retry"
              >
                <RefreshCw className="size-icon" aria-hidden="true" />
                重试
              </Button>
            </EmptyContent>
          </Empty>
        ) : (
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="recon-project-select" className="text-xs font-medium">
                0xSY Recon 项目
              </Label>
              <Select value={selectedProjectId} onValueChange={setSelectedProjectId} disabled={syncing}>
                <SelectTrigger id="recon-project-select" className="w-full" data-testid="recon-project-select">
                  <SelectValue placeholder="选择要同步的 Recon 项目" />
                </SelectTrigger>
                <SelectContent>
                  {reconProjects.map((entry) => (
                    <SelectItem key={entry.id} value={entry.id}>
                      {entry.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-2xs leading-relaxed text-muted-foreground">
                共 {reconProjects.length} 个 Recon 项目；同步会更新当前项目的授权范围（Scope）。
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="recon-sync-mode" className="text-xs font-medium">
                同步方式
              </Label>
              <Select
                value={mode}
                onValueChange={(value) => setMode(value === "replace" ? "replace" : "merge")}
                disabled={syncing}
              >
                <SelectTrigger id="recon-sync-mode" className="w-full" data-testid="recon-sync-mode">
                  <SelectValue placeholder="选择同步方式" />
                </SelectTrigger>
                <SelectContent>
                  {RECON_SYNC_MODE_OPTIONS.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-2xs leading-relaxed text-muted-foreground">{selectedMode.description}</p>
            </div>

            {mode === "replace" ? (
              <div
                className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-2xs leading-relaxed text-amber-800 dark:text-amber-200"
                data-testid="recon-sync-replace-warning"
              >
                <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
                <span>
                  替换会用 Recon 的域名 / 单个 IP / IP 段覆盖当前项目已有的对应列表；排除域名、端口限制和裸 IP
                  直连设置保持不变。
                </span>
              </div>
            ) : null}

            <div className="space-y-2">
              <div className="flex items-start justify-between gap-3 rounded-md border border-border/70 bg-muted/20 px-3 py-3">
                <div className="min-w-0 space-y-1">
                  <Label htmlFor="recon-sync-include-assets" className="text-xs font-medium">
                    包含资产（include_assets）
                  </Label>
                  <p className="text-2xs leading-relaxed text-muted-foreground">
                    默认关闭：仅同步 Recon 的授权范围；开启后同时同步 Recon 收集到的资产条目。
                  </p>
                </div>
                <Switch
                  id="recon-sync-include-assets"
                  checked={includeAssets}
                  onCheckedChange={(checked) => {
                    setIncludeAssets(checked);
                    if (!checked) setIncludePrivateIps(false);
                  }}
                  disabled={syncing}
                  aria-label="包含资产"
                  data-testid="recon-sync-include-assets"
                  className="shrink-0"
                />
              </div>
              {includeAssets ? (
                <>
                  <div
                    className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-2xs leading-relaxed text-amber-800 dark:text-amber-200"
                    data-testid="recon-sync-include-assets-warning"
                  >
                    <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
                    <span>将把 Recon 发现的资产域名/IP 并入授权 Scope</span>
                  </div>
                  <div className="flex items-start justify-between gap-3 rounded-md border border-border/70 bg-background/50 px-3 py-2">
                    <div className="min-w-0 space-y-1">
                      <Label htmlFor="recon-sync-include-private-ips" className="text-xs font-medium">
                        包含私网 IP（include_private_ips）
                      </Label>
                      <p className="text-2xs leading-relaxed text-muted-foreground">
                        包含私网 IP（10/8、172.16/12、192.168/16 等）
                      </p>
                    </div>
                    <Switch
                      id="recon-sync-include-private-ips"
                      checked={includePrivateIps}
                      onCheckedChange={setIncludePrivateIps}
                      disabled={syncing}
                      aria-label="包含私网 IP"
                      data-testid="recon-sync-include-private-ips"
                      className="shrink-0"
                    />
                  </div>
                </>
              ) : null}
            </div>

            {summary && result ? (
              <div
                className="space-y-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3"
                role="status"
                data-testid="recon-sync-result"
              >
                <div className="flex items-start gap-2">
                  <CheckCircle2
                    className="size-icon shrink-0 icon-first-line text-emerald-700 dark:text-emerald-300"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 space-y-1">
                    <p className="text-sm font-medium text-emerald-800 dark:text-emerald-200">
                      同步完成 · {summary.reconProjectName}（{summary.modeLabel}）
                    </p>
                    <p className="text-2xs leading-relaxed text-emerald-800/90 dark:text-emerald-200/90">
                      {reconSyncSummaryText(result)}
                    </p>
                  </div>
                </div>
                <div className="grid grid-cols-3 gap-2">
                  {[
                    { label: "域名", value: summary.domains },
                    { label: "单个 IP", value: summary.ips },
                    { label: "CIDR", value: summary.cidrs },
                  ].map((item) => (
                    <div
                      key={item.label}
                      className="rounded-md border border-emerald-500/25 bg-background/60 px-2 py-2 text-center"
                    >
                      <div className="text-2xs text-muted-foreground">{item.label}</div>
                      <div className="text-base font-semibold text-foreground tabular-nums">{item.value}</div>
                    </div>
                  ))}
                </div>
                {summary.ipCounts ? (
                  <div className="space-y-2" data-testid="recon-sync-ip-counts">
                    <div className="grid grid-cols-3 gap-2">
                      {[
                        { label: "公网 IP", value: summary.ipCounts.public },
                        { label: "私网已排除", value: summary.ipCounts.private_excluded },
                        { label: "不安全地址已排除", value: summary.ipCounts.unsafe_excluded },
                      ].map((item) => (
                        <div
                          key={item.label}
                          className="rounded-md border border-border/60 bg-background/50 px-2 py-2 text-center"
                        >
                          <div className="text-2xs text-muted-foreground">{item.label}</div>
                          <div className="text-xs font-semibold text-foreground tabular-nums">{item.value}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}
                {summary.overLimit.length > 0 ? (
                  <div
                    className="space-y-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-2xs leading-relaxed text-amber-800 dark:text-amber-200"
                    data-testid="recon-sync-over-limit"
                  >
                    {summary.overLimit.map((entry) => (
                      <p key={`${entry.field}-${entry.count}`}>
                        超过上限未同步：{entry.field} ×{entry.count}
                      </p>
                    ))}
                  </div>
                ) : null}
                <p className="text-xs text-muted-foreground">
                  跳过非法条目：
                  <span
                    className={cn(
                      "font-medium tabular-nums",
                      summary.skippedCount > 0 ? "text-amber-700 dark:text-amber-300" : "text-foreground",
                    )}
                  >
                    {summary.skippedCount}
                  </span>{" "}
                  条
                </p>
                {summary.skippedInvalid.length > 0 ? (
                  <ul
                    className="max-h-28 space-y-1 overflow-y-auto rounded-md border border-border/60 bg-background/50 p-2 text-2xs leading-relaxed break-words text-muted-foreground"
                    data-testid="recon-sync-skipped-invalid"
                  >
                    {keyedSkippedEntries(summary.skippedInvalid).map((item) => (
                      <li key={item.key}>{item.label}</li>
                    ))}
                  </ul>
                ) : null}
                {summary.skippedTruncated ? (
                  <p className="text-2xs text-muted-foreground" data-testid="recon-sync-skipped-truncated">
                    共 {summary.skippedCount} 条，仅展示前 {summary.skippedShownCount} 条
                  </p>
                ) : null}
              </div>
            ) : null}

            {emptyScopeConflict ? (
              <div
                role="alert"
                data-testid="recon-sync-empty-confirm"
                className="space-y-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs leading-relaxed text-destructive"
              >
                <div className="flex items-start gap-2">
                  <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
                  <div className="min-w-0 space-y-1">
                    <p className="font-medium">替换结果为空，会清空当前项目的授权范围（Scope）</p>
                    <p className="text-2xs break-words">{emptyScopeConflict}</p>
                    <p className="text-2xs leading-relaxed text-muted-foreground">
                      确认后会以 allow_empty_scope=true
                      重新提交，清空域名 / 单个 IP / CIDR 列表并解除授权范围硬门。
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-end gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-control-sm text-xs"
                    disabled={syncing}
                    onClick={() => setEmptyScopeConflict(null)}
                    data-testid="recon-sync-empty-cancel"
                  >
                    取消
                  </Button>
                  <Button
                    type="button"
                    variant="destructive"
                    size="sm"
                    className="h-control-sm gap-1 text-xs"
                    disabled={syncing}
                    onClick={() => void handleSync(true)}
                    data-testid="recon-sync-empty-confirm-submit"
                  >
                    仍要替换（清空 Scope）
                  </Button>
                </div>
              </div>
            ) : null}

            {submitError ? (
              <p
                role="alert"
                data-testid="recon-sync-error"
                className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs leading-relaxed break-words text-destructive"
              >
                同步失败：{submitError}
              </p>
            ) : null}
          </div>
        )}

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-control-sm text-xs"
            disabled={syncing}
            onClick={() => onOpenChange(false)}
            data-testid="recon-sync-close"
          >
            关闭
          </Button>
          <Button
            type="button"
            size="sm"
            className="h-control-sm gap-1 text-xs"
            disabled={submitDisabled}
            onClick={() => void handleSync()}
            data-testid="recon-sync-submit"
          >
            {syncing ? (
              <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            ) : (
              <RefreshCw className="size-icon" aria-hidden="true" />
            )}
            {syncing ? "同步中…" : "同步"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
