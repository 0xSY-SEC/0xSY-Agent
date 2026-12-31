"use client";

import { Check, CircleAlert, Copy, Loader2, Pencil, Plug, RefreshCw, Trash2 } from "lucide-react";
import { Tabs as TabsPrimitive } from "radix-ui";
import * as React from "react";
import { toast } from "sonner";
import { ExpandableText } from "@/components/mcp/expandable-text";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type { McpServerInfo, McpServerStatus } from "@/lib/mcp-admin";
import { cn, copyText } from "@/lib/utils";

export type McpCardBusyAction = "reconnect" | "toggle" | "delete" | null;

export interface McpServerCardProps {
  server: McpServerInfo;
  busyAction?: McpCardBusyAction;
  onReconnect: (name: string) => void;
  onToggle: (name: string, enabled: boolean) => void;
  onEdit?: (server: McpServerInfo) => void;
  onDelete?: (name: string) => void;
}

function transportLabel(transport: string): string {
  if (transport === "stdio") return "stdio";
  if (transport === "sse") return "SSE";
  if (transport === "http" || transport === "streamable-http") return "HTTP";
  return transport.toUpperCase();
}

function StatusBadge({ status }: { status: McpServerStatus }) {
  switch (status) {
    case "connected":
      return (
        <Badge
          variant="outline"
          data-status="connected"
          className="gap-2 border-emerald-500/30 bg-emerald-500/10 font-normal text-emerald-700 dark:text-emerald-400"
        >
          <span className="size-2 rounded-full bg-emerald-500" />
          已连接
        </Badge>
      );
    case "connecting":
      return (
        <Badge
          variant="outline"
          data-status="connecting"
          className="gap-2 border-orange-500/30 bg-orange-500/10 font-normal text-orange-600 dark:text-orange-400"
        >
          <Loader2 className="size-icon animate-spin text-orange-500" />
          连接中
        </Badge>
      );
    case "failed":
      return (
        <Badge
          variant="outline"
          data-status="failed"
          className="gap-2 border-destructive/30 bg-destructive/10 font-normal text-destructive"
        >
          <span className="size-2 rounded-full bg-destructive" />
          失败
        </Badge>
      );
    case "disabled":
      return (
        <Badge variant="outline" data-status="disabled" className="gap-2 font-normal text-muted-foreground">
          <span className="size-2 rounded-full bg-muted-foreground/40" />
          已禁用
        </Badge>
      );
    default:
      return (
        <Badge variant="outline" data-status="disconnected" className="gap-2 font-normal text-muted-foreground">
          <span className="size-2 rounded-full bg-muted-foreground/50" />
          未连接
        </Badge>
      );
  }
}

const tabTriggerClass =
  "inline-flex items-center justify-center rounded-sm px-3 py-1 text-xs font-medium whitespace-nowrap transition-all outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 data-[state=active]:bg-background data-[state=active]:text-foreground data-[state=active]:shadow-xs hover:text-foreground";

function promptCommand(serverName: string, promptName: string): string {
  if (promptName.startsWith("mcp__")) return `/${promptName}`;
  return `/mcp__${serverName}__${promptName}`;
}

export function McpServerCard({
  server,
  busyAction = null,
  onReconnect,
  onToggle,
  onEdit,
  onDelete,
}: McpServerCardProps) {
  const reactId = React.useId();
  const switchId = `mcp-switch-${reactId}`;
  const [copiedTarget, setCopiedTarget] = React.useState(false);
  const [copiedPrompt, setCopiedPrompt] = React.useState<string | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(
    () => () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    },
    [],
  );

  const busy = busyAction !== null;
  const reconnectDisabled = !server.enabled || server.status === "disabled";

  const flashCopied = (kind: "target" | "prompt", key?: string) => {
    if (kind === "target") setCopiedTarget(true);
    else setCopiedPrompt(key ?? "");
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedTarget(false);
      setCopiedPrompt(null);
    }, 1800);
  };

  const handleCopyTarget = async () => {
    if (!server.target) return;
    const ok = await copyText(server.target);
    if (ok) {
      flashCopied("target");
      toast.success("已复制服务器地址/命令");
    } else {
      toast.error("复制失败", { description: "无法访问剪贴板" });
    }
  };

  const handleCopyPrompt = async (command: string) => {
    const ok = await copyText(command);
    if (ok) {
      flashCopied("prompt", command);
      toast.success("已复制，粘贴到对话框使用");
    } else {
      toast.error("复制失败", { description: "无法访问剪贴板" });
    }
  };

  return (
    <Card
      data-slot="mcp-server-card"
      data-server={server.name}
      data-status={server.status}
      className={cn("gap-0 overflow-hidden py-0 transition-colors", !server.enabled && "bg-muted/15")}
    >
      <CardHeader className="flex flex-col gap-3 border-b px-5 py-4 [.border-b]:pb-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <div className="flex size-icon-lg shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
            <Plug className="size-icon" />
          </div>
          <span className="font-semibold tracking-tight break-all">{server.name}</span>
          <Badge
            variant="outline"
            className="font-mono text-2xs font-normal text-muted-foreground"
            title={server.transport}
          >
            {transportLabel(server.transport)}
          </Badge>
          <StatusBadge status={server.status} />
          {server.latency_ms !== null ? (
            <span className="text-xs text-muted-foreground tabular-nums">{Math.round(server.latency_ms)} ms</span>
          ) : null}
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <Switch
              id={switchId}
              size="sm"
              checked={server.enabled}
              disabled={busy}
              onCheckedChange={(checked) => onToggle(server.name, checked)}
              aria-label={server.enabled ? `禁用 ${server.name}` : `启用 ${server.name}`}
            />
            <Label htmlFor={switchId} className="cursor-pointer text-xs font-normal text-muted-foreground">
              {server.enabled ? "已启用" : "已停用"}
            </Label>
            {busyAction === "toggle" ? (
              <Loader2 className="size-icon animate-spin text-muted-foreground" aria-label="正在切换" />
            ) : null}
          </div>

          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={busy || reconnectDisabled}
            onClick={() => onReconnect(server.name)}
            title={reconnectDisabled ? "服务器已禁用，请先启用后再重连" : "重新连接 MCP 服务器"}
            aria-label={reconnectDisabled ? `重连 ${server.name}（请先启用）` : `重连 ${server.name}`}
            className="min-w-18"
          >
            {busyAction === "reconnect" ? <Loader2 className="animate-spin" /> : <RefreshCw />}
            {busyAction === "reconnect" ? "重连中" : "重连"}
          </Button>

          {onEdit ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => onEdit(server)}
              aria-label={`编辑 ${server.name}`}
            >
              <Pencil />
              编辑
            </Button>
          ) : null}

          {onDelete ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => onDelete(server.name)}
              aria-label={`删除 ${server.name}`}
              className="text-destructive hover:bg-destructive/10 hover:text-destructive"
            >
              {busyAction === "delete" ? <Loader2 className="animate-spin" /> : <Trash2 />}
              {busyAction === "delete" ? "删除中" : "删除"}
            </Button>
          ) : null}
        </div>
      </CardHeader>

      <CardContent className="space-y-3 px-5 py-4">
        <div className="flex items-start gap-2 rounded-md border bg-muted/30 px-3 py-2">
          <div className="min-w-0 flex-1">
            <ExpandableText text={server.target || "—"} className="font-mono text-xs leading-relaxed" />
          </div>
          {server.target ? (
            <button
              type="button"
              onClick={() => void handleCopyTarget()}
              aria-label="复制服务器地址或命令"
              title="复制"
              className="relative flex size-control-sm shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors after:absolute after:-inset-1 after:content-[''] hover:bg-accent hover:text-foreground"
            >
              {copiedTarget ? (
                <Check className="size-icon text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-icon" />
              )}
            </button>
          ) : null}
        </div>

        {server.status === "failed" && server.error ? (
          <div
            data-slot="mcp-error-detail"
            className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-3 text-destructive"
          >
            <div className="flex items-center gap-2 text-xs font-medium">
              <CircleAlert className="size-icon shrink-0" />
              错误详情
            </div>
            <div className="mt-1 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap">{server.error}</div>
          </div>
        ) : null}

        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
          <span>{`工具 ${server.tools_count}`}</span>
          <span aria-hidden="true" className="text-muted-foreground/50">
            ·
          </span>
          <span>{`Prompts ${server.prompts_count}`}</span>
          <span aria-hidden="true" className="text-muted-foreground/50">
            ·
          </span>
          <span>{`Resources ${server.has_resources ? "支持" : "不支持"}`}</span>
        </div>
      </CardContent>

      <TabsPrimitive.Root defaultValue="tools" className="w-full border-t">
        <div className="border-b bg-muted/20 px-5 py-2">
          <TabsPrimitive.List
            aria-label={`${server.name} 能力`}
            className="inline-flex h-control-sm items-center gap-1 rounded-sm bg-muted p-1 text-muted-foreground"
          >
            <TabsPrimitive.Trigger value="tools" className={tabTriggerClass}>
              工具
            </TabsPrimitive.Trigger>
            <TabsPrimitive.Trigger value="prompts" className={tabTriggerClass}>
              Prompts
            </TabsPrimitive.Trigger>
          </TabsPrimitive.List>
        </div>

        <TabsPrimitive.Content value="tools" className="outline-none">
          {server.tools.length === 0 ? (
            <p className="px-5 py-4 text-xs text-muted-foreground">该服务器未提供工具</p>
          ) : (
            <ul className="divide-y divide-border/60 px-5">
              {server.tools.map((tool) => (
                <li key={tool.name} className="space-y-1 py-3">
                  <div className="font-mono text-xs font-medium break-all">{tool.name}</div>
                  {tool.description ? (
                    <ExpandableText
                      text={tool.description}
                      lines={1}
                      className="text-xs leading-relaxed text-muted-foreground"
                    />
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </TabsPrimitive.Content>

        <TabsPrimitive.Content value="prompts" className="outline-none">
          {server.prompts.length === 0 ? (
            <p className="px-5 py-4 text-xs text-muted-foreground">该服务器未提供 Prompts</p>
          ) : (
            <ul className="divide-y divide-border/60 px-5">
              {server.prompts.map((prompt) => {
                const command = promptCommand(server.name, prompt.name);
                return (
                  <li key={prompt.name} className="space-y-2 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-semibold">{prompt.name}</span>
                      {prompt.arguments.length === 0 ? (
                        <span className="text-2xs text-muted-foreground">无参数</span>
                      ) : (
                        prompt.arguments.map((arg) => (
                          <Badge
                            key={arg.name}
                            variant="secondary"
                            title={arg.description ?? undefined}
                            className="font-mono text-2xs font-normal"
                          >
                            {arg.name}
                            {arg.required ? "*" : ""}
                          </Badge>
                        ))
                      )}
                    </div>
                    {prompt.description ? (
                      <p className="text-xs leading-relaxed text-muted-foreground">{prompt.description}</p>
                    ) : null}
                    <div className="flex items-center justify-between gap-2 rounded-md bg-muted/45 px-3 py-2">
                      <code className="min-w-0 flex-1 font-mono text-2xs break-all select-all">{command}</code>
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        onClick={() => void handleCopyPrompt(command)}
                        className="shrink-0"
                      >
                        {copiedPrompt === command ? (
                          <Check className="text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy />
                        )}
                        复制命令
                      </Button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </TabsPrimitive.Content>
      </TabsPrimitive.Root>
    </Card>
  );
}
