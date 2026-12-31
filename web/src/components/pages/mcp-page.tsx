"use client";

import { AlertTriangle, CircleAlert, Loader2, Plus, RefreshCw } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { McpEmptyState } from "@/components/mcp/empty-mcp";
import { type McpCardBusyAction, McpServerCard } from "@/components/mcp/server-card";
import { McpServerFormDialog } from "@/components/mcp/server-form-dialog";
import { ErrorState, PageContainer, PageHeader } from "@/components/page-chrome";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api";
import {
  deleteMcpServer,
  formatMcpError,
  listMcpServers,
  type McpServerInfo,
  reconnectMcpServer,
  toggleMcpServer,
} from "@/lib/mcp-admin";
import { errorMessage, isAbortError } from "@/lib/utils";

const CONNECTING_POLL_MS = 2000;
const IDLE_POLL_MS = 5000;
const UNAVAILABLE_TEXT = "MCP 管理接口暂不可用（后端未升级或重启中）";

interface LoadError {
  status: number;
  message: string;
}

export function McpPage() {
  const [servers, setServers] = React.useState<McpServerInfo[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [loadError, setLoadError] = React.useState<LoadError | null>(null);
  const [actionError, setActionError] = React.useState<string | null>(null);
  const [actionUnavailable, setActionUnavailable] = React.useState(false);
  const [busyMap, setBusyMap] = React.useState<Record<string, Exclude<McpCardBusyAction, null>>>({});
  const [formDialog, setFormDialog] = React.useState<
    { mode: "create" } | { mode: "edit"; server: McpServerInfo } | null
  >(null);
  const [deleteTarget, setDeleteTarget] = React.useState<McpServerInfo | null>(null);
  const [deleteSubmitting, setDeleteSubmitting] = React.useState(false);
  const [deleteError, setDeleteError] = React.useState<string | null>(null);

  const serversRef = React.useRef<McpServerInfo[]>(servers);
  const refreshRef = React.useRef<(manual?: boolean) => Promise<boolean>>(async () => false);

  const commitServers = React.useCallback((next: McpServerInfo[]) => {
    serversRef.current = next;
    setServers(next);
  }, []);

  React.useEffect(() => {
    let disposed = false;
    let timer: number | null = null;
    let controller: AbortController | null = null;
    let seq = 0;
    // Set when the backend reports the MCP admin endpoints are unavailable (404): stop polling
    // until a later manual refresh succeeds.
    let unsupported = false;

    const clearTimer = () => {
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
    };

    const nextDelay = () =>
      serversRef.current.some((server) => server.status === "connecting") ? CONNECTING_POLL_MS : IDLE_POLL_MS;

    const schedule = () => {
      clearTimer();
      if (disposed || unsupported || document.hidden) return;
      timer = window.setTimeout(() => {
        void runRefresh(false);
      }, nextDelay());
    };

    const runRefresh = async (manual = false): Promise<boolean> => {
      if (disposed) return false;
      clearTimer();
      if (manual) {
        setRefreshing(true);
        if (serversRef.current.length === 0) setLoading(true);
      }
      controller?.abort();
      const ctrl = new AbortController();
      controller = ctrl;
      const mySeq = ++seq;
      try {
        const list = await listMcpServers(ctrl.signal);
        if (disposed || mySeq !== seq) return false;
        unsupported = false;
        commitServers(list);
        setLoadError(null);
        setActionUnavailable(false);
        return true;
      } catch (error) {
        if (disposed || ctrl.signal.aborted || isAbortError(error)) return false;
        const status = error instanceof ApiError ? error.status : 0;
        if (status === 404) unsupported = true;
        setLoadError({
          status,
          message: formatMcpError(error),
        });
        return false;
      } finally {
        if (!disposed && mySeq === seq) {
          setLoading(false);
          // Any settled latest refresh ends the manual spinner: a superseding visibility refresh
          // (`manual=false`) aborts an in-flight manual call whose finally is skipped.
          setRefreshing(false);
          if (unsupported) clearTimer();
          else schedule();
        }
      }
    };

    refreshRef.current = runRefresh;

    const onVisibilityChange = () => {
      if (document.hidden) clearTimer();
      else if (!unsupported) void runRefresh(false);
    };

    document.addEventListener("visibilitychange", onVisibilityChange);
    void runRefresh(false);

    return () => {
      disposed = true;
      clearTimer();
      controller?.abort();
      document.removeEventListener("visibilitychange", onVisibilityChange);
      refreshRef.current = async () => false;
    };
  }, [commitServers]);

  const handleManualRefresh = React.useCallback(() => {
    void refreshRef.current(true);
  }, []);

  const clearBusy = React.useCallback((name: string) => {
    setBusyMap((prev) => {
      const next = { ...prev };
      delete next[name];
      return next;
    });
  }, []);

  const handleReconnect = React.useCallback(
    async (name: string) => {
      const target = serversRef.current.find((server) => server.name === name);
      if (target && (!target.enabled || target.status === "disabled")) {
        toast.info("请先启用服务器后再重连", { description: name });
        return;
      }
      setBusyMap((prev) => ({ ...prev, [name]: "reconnect" }));
      setActionError(null);
      try {
        const updated = await reconnectMcpServer(name);
        commitServers(serversRef.current.map((server) => (server.name === name ? updated : server)));
        if (updated.status === "connected") {
          toast.success("重连成功", { description: name });
        } else if (updated.status === "failed") {
          toast.warning("重连后仍未连接成功", { description: updated.error || name });
        } else {
          toast.info("已发起重连", { description: name });
        }
        void refreshRef.current(false);
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) {
          if (/unknown mcp server/i.test(errorMessage(error))) {
            toast.info("服务器已不存在", { description: name });
            commitServers(serversRef.current.filter((server) => server.name !== name));
            void refreshRef.current(false);
          } else {
            setActionUnavailable(true);
            toast.error(UNAVAILABLE_TEXT);
          }
        } else if (error instanceof ApiError && error.status === 409) {
          const message = formatMcpError(error);
          const hint = /disabled|禁用/i.test(message) ? `服务器已禁用，请先启用后再重连（${message}）` : message;
          setActionError(`无法重连：${hint}`);
          toast.warning("无法重连", { description: hint });
          void refreshRef.current(false);
        } else {
          const message = formatMcpError(error);
          setActionError(`重连失败：${message}`);
          toast.error("重连失败", { description: message });
        }
      } finally {
        clearBusy(name);
      }
    },
    [clearBusy, commitServers],
  );

  const handleToggle = React.useCallback(
    async (name: string, enabled: boolean) => {
      setBusyMap((prev) => ({ ...prev, [name]: "toggle" }));
      setActionError(null);
      try {
        const updated = await toggleMcpServer(name, enabled);
        commitServers(serversRef.current.map((server) => (server.name === name ? updated : server)));
        toast.success(enabled ? "已开启服务器" : "已禁用服务器", { description: name });
        void refreshRef.current(false);
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) {
          if (/unknown mcp server/i.test(errorMessage(error))) {
            toast.info("服务器已不存在", { description: name });
            commitServers(serversRef.current.filter((server) => server.name !== name));
            void refreshRef.current(false);
          } else {
            setActionUnavailable(true);
            toast.error(UNAVAILABLE_TEXT);
          }
        } else {
          const message = formatMcpError(error);
          setActionError(`${enabled ? "启用" : "禁用"}失败：${message}`);
          toast.error(enabled ? "启用失败" : "禁用失败", { description: message });
        }
      } finally {
        clearBusy(name);
      }
    },
    [clearBusy, commitServers],
  );

  const handleOpenCreate = React.useCallback(() => {
    setFormDialog({ mode: "create" });
  }, []);

  const handleOpenEdit = React.useCallback((server: McpServerInfo) => {
    setFormDialog({ mode: "edit", server });
  }, []);

  const handleSaved = React.useCallback(async () => {
    await refreshRef.current(true);
  }, []);

  const handleConfirmDelete = React.useCallback(async () => {
    if (!deleteTarget || deleteSubmitting) return;
    const name = deleteTarget.name;
    setDeleteSubmitting(true);
    setDeleteError(null);
    setBusyMap((prev) => ({ ...prev, [name]: "delete" }));
    try {
      await deleteMcpServer(name);
      commitServers(serversRef.current.filter((server) => server.name !== name));
      toast.success("已删除 MCP 服务器", { description: name });
      setDeleteTarget(null);
      void refreshRef.current(false);
    } catch (error) {
      const message = formatMcpError(error);
      if (error instanceof ApiError && error.status === 404) {
        if (/unknown mcp server/i.test(message)) {
          toast.info("服务器已不存在", { description: name });
          commitServers(serversRef.current.filter((server) => server.name !== name));
          setDeleteTarget(null);
          void refreshRef.current(false);
        } else {
          setActionUnavailable(true);
          toast.error(UNAVAILABLE_TEXT);
          setDeleteTarget(null);
        }
      } else {
        setDeleteError(message);
        toast.error("删除失败", { description: message });
      }
    } finally {
      setDeleteSubmitting(false);
      clearBusy(name);
    }
  }, [clearBusy, commitServers, deleteSubmitting, deleteTarget]);

  const total = servers.length;
  const connectedCount = servers.filter((s) => s.status === "connected").length;
  const connectingCount = servers.filter((s) => s.status === "connecting").length;
  const failedCount = servers.filter((s) => s.status === "failed").length;
  const disconnectedCount = servers.filter((s) => s.status === "disconnected").length;
  const disabledCount = servers.filter((s) => !s.enabled || s.status === "disabled").length;

  const showSkeleton = loading && servers.length === 0 && (!loadError || refreshing);
  const showBlockingError = servers.length === 0 && loadError !== null && (!loading || !refreshing);

  return (
    <PageContainer>
      <PageHeader
        title="MCP 服务器"
        description="管理 Model Context Protocol 服务器，为 Agent 扩展外部工具、提示词与资源。"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" size="sm" onClick={handleOpenCreate} data-testid="mcp-add-server">
              <Plus />
              新增服务器
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={handleManualRefresh} disabled={refreshing}>
              <RefreshCw className={refreshing ? "animate-spin" : undefined} />
              刷新
            </Button>
          </div>
        }
      />

      <Card className="gap-2 bg-muted/20 py-3 shadow-none">
        <CardContent className="space-y-2 px-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p data-slot="mcp-summary" className="text-sm font-medium">
              {`共 ${total} 个 · 已连接 ${connectedCount} · 连接中 ${connectingCount} · 失败 ${failedCount} · 未连接 ${disconnectedCount}`}
            </p>
            {disabledCount > 0 ? (
              <span className="text-xs text-muted-foreground tabular-nums">{`已禁用 ${disabledCount}`}</span>
            ) : null}
          </div>
          <p className="text-xs leading-relaxed text-muted-foreground">
            支持 stdio 与 Streamable HTTP 传输，可直接在页面新增、编辑、删除服务器，保存后即时连接/断开，无需重启。
          </p>
        </CardContent>
      </Card>

      {actionUnavailable || (loadError?.status === 404 && servers.length > 0) ? (
        <div
          data-slot="mcp-unavailable-banner"
          className="flex flex-col gap-3 rounded-lg border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-sm sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="flex items-start gap-3 text-amber-800 dark:text-amber-300">
            <CircleAlert className="size-icon shrink-0 icon-first-line" />
            <span>{UNAVAILABLE_TEXT}</span>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleManualRefresh}
            className="self-start sm:self-auto"
          >
            <RefreshCw />
            重试
          </Button>
        </div>
      ) : null}

      {actionError ? (
        <div className="flex flex-col gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3 text-xs text-destructive sm:flex-row sm:items-center sm:justify-between">
          <span className="flex items-start gap-2">
            <CircleAlert className="size-icon shrink-0 icon-first-line" />
            {actionError}
          </span>
          <button
            type="button"
            onClick={() => setActionError(null)}
            className="shrink-0 self-start font-medium hover:underline sm:self-auto"
          >
            关闭
          </button>
        </div>
      ) : null}

      {loadError && loadError.status !== 404 && servers.length > 0 ? (
        <div className="flex flex-col gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
          <span className="flex items-start gap-2">
            <CircleAlert className="size-icon shrink-0 icon-first-line text-destructive" />
            列表刷新失败：{loadError.message}（当前展示最近一次成功获取的状态）
          </span>
          <button
            type="button"
            onClick={handleManualRefresh}
            className="shrink-0 self-start font-medium text-foreground hover:underline sm:self-auto"
          >
            重试
          </button>
        </div>
      ) : null}

      {showSkeleton ? (
        <div role="status" className="space-y-4" aria-label="正在加载 MCP 服务器">
          {[0, 1].map((item) => (
            <Card key={item} className="py-0">
              <CardHeader className="flex items-center justify-between border-b px-5 py-4 [.border-b]:pb-4">
                <Skeleton className="h-5 w-56" />
                <Skeleton className="h-7 w-28" />
              </CardHeader>
              <CardContent className="space-y-3 px-5 py-4">
                <Skeleton className="h-control w-full" />
                <Skeleton className="h-4 w-48" />
              </CardContent>
            </Card>
          ))}
        </div>
      ) : showBlockingError && loadError ? (
        <ErrorState
          title={loadError.status === 404 ? UNAVAILABLE_TEXT : "无法加载 MCP 服务器列表"}
          description={
            loadError.status === 404
              ? "请确认后端已升级到支持 MCP 管理的版本并重启完成，然后点击重试。"
              : loadError.message
          }
          onRetry={handleManualRefresh}
        />
      ) : servers.length === 0 ? (
        <McpEmptyState onRefresh={handleManualRefresh} refreshing={refreshing} onCreate={handleOpenCreate} />
      ) : (
        <div className="space-y-4">
          {servers.map((server) => (
            <McpServerCard
              key={server.name}
              server={server}
              busyAction={busyMap[server.name] ?? null}
              onReconnect={(name) => void handleReconnect(name)}
              onToggle={(name, enabled) => void handleToggle(name, enabled)}
              onEdit={handleOpenEdit}
              onDelete={(name) => {
                const target = serversRef.current.find((s) => s.name === name);
                if (!target) return;
                setDeleteError(null);
                setDeleteTarget(target);
              }}
            />
          ))}
        </div>
      )}

      <McpServerFormDialog
        open={formDialog !== null}
        mode={formDialog?.mode ?? "create"}
        server={formDialog?.mode === "edit" ? formDialog.server : null}
        onOpenChange={(open) => {
          if (!open) setFormDialog(null);
        }}
        onSaved={handleSaved}
      />

      <Dialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (open || deleteSubmitting) return;
          setDeleteTarget(null);
          setDeleteError(null);
        }}
      >
        <DialogContent className="sm:max-w-md" data-testid="mcp-delete-dialog">
          <DialogHeader>
            <DialogTitle>删除 MCP 服务器</DialogTitle>
            <DialogDescription>确定要删除 MCP 服务器「{deleteTarget?.name}」吗？</DialogDescription>
          </DialogHeader>
          <div className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs leading-relaxed text-destructive">
            <AlertTriangle className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
            <span>将移除该服务器配置，立即断开连接并注销其全部 MCP 工具与 Prompts。</span>
          </div>
          {deleteError ? (
            <p
              role="alert"
              className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
            >
              {deleteError}
            </p>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={deleteSubmitting} onClick={() => setDeleteTarget(null)}>
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={deleteSubmitting || !deleteTarget}
              onClick={() => void handleConfirmDelete()}
              data-testid="mcp-delete-confirm"
            >
              {deleteSubmitting ? <Loader2 className="animate-spin" /> : null}
              确认删除
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </PageContainer>
  );
}
