"use client";

import { CircleAlert, RefreshCw } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { McpEmptyState } from "@/components/mcp/empty-mcp";
import { type McpCardBusyAction, McpServerCard } from "@/components/mcp/server-card";
import { ErrorState, PageContainer, PageHeader } from "@/components/page-chrome";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api";
import { listMcpServers, type McpServerInfo, reconnectMcpServer, toggleMcpServer } from "@/lib/mcp-admin";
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
          message: errorMessage(error),
        });
        return false;
      } finally {
        if (!disposed && mySeq === seq) {
          setLoading(false);
          if (manual) setRefreshing(false);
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
          setActionUnavailable(true);
          toast.error(UNAVAILABLE_TEXT);
        } else if (error instanceof ApiError && error.status === 409) {
          const message = errorMessage(error);
          const hint = /disabled|禁用/i.test(message) ? `服务器已禁用，请先启用后再重连（${message}）` : message;
          setActionError(`无法重连：${hint}`);
          toast.warning("无法重连", { description: hint });
          void refreshRef.current(false);
        } else {
          const message = errorMessage(error);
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
          setActionUnavailable(true);
          toast.error(UNAVAILABLE_TEXT);
        } else {
          const message = errorMessage(error);
          setActionError(`${enabled ? "启用" : "禁用"}失败：${message}`);
          toast.error(enabled ? "启用失败" : "禁用失败", { description: message });
        }
      } finally {
        clearBusy(name);
      }
    },
    [clearBusy, commitServers],
  );

  const total = servers.length;
  const connectedCount = servers.filter((s) => s.status === "connected").length;
  const connectingCount = servers.filter((s) => s.status === "connecting").length;
  const failedCount = servers.filter((s) => s.status === "failed").length;
  const disconnectedCount = servers.filter((s) => s.status === "disconnected").length;
  const disabledCount = servers.filter((s) => !s.enabled || s.status === "disabled").length;

  const showSkeleton = loading && servers.length === 0 && !loadError;
  const showBlockingError = !loading && servers.length === 0 && loadError !== null;

  return (
    <PageContainer>
      <PageHeader
        title="MCP 服务器"
        description="管理 Model Context Protocol 服务器，为 Agent 扩展外部工具、提示词与资源。"
        actions={
          <Button type="button" variant="outline" size="sm" onClick={handleManualRefresh} disabled={refreshing}>
            <RefreshCw className={refreshing ? "animate-spin" : undefined} />
            刷新
          </Button>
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
            支持 stdio 与 Streamable HTTP 传输；支持 <code className="font-mono">tools</code> /{" "}
            <code className="font-mono">prompts</code> 与 <code className="font-mono">list_changed</code> 热更新。请在{" "}
            <code className="font-mono">~/.0xsy/settings.json</code> 或{" "}
            <code className="font-mono">.0xsy/settings.json</code> 的 <code className="font-mono">mcp_servers</code>{" "}
            中配置；HTTP 的 Token 建议使用{" "}
            <code className="rounded bg-muted px-1 py-0.5 font-mono text-[11px]">{`\${ENV_NAME}`}</code> 环境变量引用。
          </p>
        </CardContent>
      </Card>

      {actionUnavailable || (loadError?.status === 404 && servers.length > 0) ? (
        <div
          data-slot="mcp-unavailable-banner"
          className="flex flex-col gap-3 rounded-xl border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-sm sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="flex items-center gap-2.5 text-amber-800 dark:text-amber-300">
            <CircleAlert className="size-4 shrink-0" />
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
        <div className="flex flex-col gap-2 rounded-xl border border-destructive/30 bg-destructive/5 px-4 py-2.5 text-xs text-destructive sm:flex-row sm:items-center sm:justify-between">
          <span className="flex items-center gap-2">
            <CircleAlert className="size-3.5 shrink-0" />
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
        <div className="flex flex-col gap-2 rounded-xl border border-destructive/30 bg-destructive/5 px-4 py-2.5 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
          <span className="flex items-center gap-2">
            <CircleAlert className="size-3.5 shrink-0 text-destructive" />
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
                <Skeleton className="h-9 w-full" />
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
        <McpEmptyState onRefresh={handleManualRefresh} refreshing={refreshing} />
      ) : (
        <div className="space-y-4">
          {servers.map((server) => (
            <McpServerCard
              key={server.name}
              server={server}
              busyAction={busyMap[server.name] ?? null}
              onReconnect={(name) => void handleReconnect(name)}
              onToggle={(name, enabled) => void handleToggle(name, enabled)}
            />
          ))}
        </div>
      )}
    </PageContainer>
  );
}
