"use client";

import { Loader2, RefreshCw } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { KeyValueEditor, type KeyValuePair, makeKeyValuePair } from "@/components/mcp/key-value-editor";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { ApiError } from "@/lib/api";
import {
  buildMcpSecretCreate,
  buildMcpSecretPatch,
  createMcpServer,
  formatMcpError,
  getMcpServerConfig,
  type McpServerConfigPatch,
  type McpServerConfigPayload,
  type McpServerInfo,
  type McpServerStoredConfig,
  mcpSecretRowsError,
  updateMcpServer,
} from "@/lib/mcp-admin";
import { errorMessage, isAbortError } from "@/lib/utils";

const SERVER_NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;

export interface McpServerFormDialogProps {
  open: boolean;
  mode: "create" | "edit";
  /** Target server in edit mode (ignored for create). */
  server?: McpServerInfo | null;
  onOpenChange: (open: boolean) => void;
  /** Refresh server list after a successful save. */
  onSaved: () => void | Promise<void>;
}

function normalizeTransport(value: string): "stdio" | "streamable-http" {
  return value.toLowerCase() === "stdio" ? "stdio" : "streamable-http";
}

function parseArgsText(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function sameList(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

export function McpServerFormDialog({ open, mode, server, onOpenChange, onSaved }: McpServerFormDialogProps) {
  const [name, setName] = React.useState("");
  const [transport, setTransport] = React.useState<"stdio" | "streamable-http">("stdio");
  const [command, setCommand] = React.useState("");
  const [argsText, setArgsText] = React.useState("");
  const [url, setUrl] = React.useState("");
  const [cwd, setCwd] = React.useState("");
  const [envPairs, setEnvPairs] = React.useState<KeyValuePair[]>([]);
  const [headerPairs, setHeaderPairs] = React.useState<KeyValuePair[]>([]);
  const [enabled, setEnabled] = React.useState(true);

  const [original, setOriginal] = React.useState<McpServerStoredConfig | null>(null);
  const [loadingConfig, setLoadingConfig] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = React.useState(0);

  const [submitting, setSubmitting] = React.useState(false);
  const [submitError, setSubmitError] = React.useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = React.useState<Record<string, string>>({});

  const targetName = server?.name ?? "";
  const switchId = React.useId();

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadNonce is an explicit retry trigger
  React.useEffect(() => {
    if (!open) return;
    setName("");
    setTransport("stdio");
    setCommand("");
    setArgsText("");
    setUrl("");
    setCwd("");
    setEnvPairs([]);
    setHeaderPairs([]);
    setEnabled(true);
    setOriginal(null);
    setLoadError(null);
    setSubmitError(null);
    setFieldErrors({});

    if (mode !== "edit" || !targetName) {
      setLoadingConfig(false);
      return;
    }

    const controller = new AbortController();
    setLoadingConfig(true);
    getMcpServerConfig(targetName, controller.signal)
      .then((detail) => {
        if (controller.signal.aborted) return;
        const cfg = detail.config;
        setName(cfg.name || targetName);
        setTransport(normalizeTransport(cfg.transport));
        setCommand(cfg.command);
        setArgsText(cfg.args.join("\n"));
        setUrl(cfg.url);
        setCwd(cfg.cwd);
        setEnvPairs(cfg.env.map((entry) => makeKeyValuePair(entry.name, "", { existing: true, isSet: entry.is_set })));
        setHeaderPairs(
          cfg.headers.map((entry) => makeKeyValuePair(entry.name, "", { existing: true, isSet: entry.is_set })),
        );
        setEnabled(!cfg.disabled);
        setOriginal(cfg);
        setLoadingConfig(false);
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted || isAbortError(error)) return;
        setLoadingConfig(false);
        setLoadError(errorMessage(error));
      });
    return () => controller.abort();
  }, [open, mode, targetName, reloadNonce]);

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitting || loadingConfig) return;
    if (mode === "edit" && (loadError || !original)) return;

    const errors: Record<string, string> = {};
    const trimmedName = name.trim();
    if (mode === "create") {
      if (!trimmedName || !SERVER_NAME_RE.test(trimmedName) || trimmedName.includes("__")) {
        errors.name = "名称需为 1–64 位字母、数字、_ 或 -，且不能包含连续 __";
      }
    }
    const envError = mcpSecretRowsError(envPairs);
    const headersError = mcpSecretRowsError(headerPairs);
    if (envError) errors.env = envError;
    if (headersError) errors.headers = headersError;

    if (transport === "stdio") {
      if (!command.trim()) errors.command = "stdio 模式需填写启动命令";
    } else {
      const trimmedUrl = url.trim();
      if (!trimmedUrl || !/^https?:\/\//i.test(trimmedUrl)) {
        errors.url = "HTTP 模式需填写 http:// 或 https:// 开头的地址";
      }
    }

    setFieldErrors(errors);
    setSubmitError(null);
    if (Object.keys(errors).length > 0) return;

    setSubmitting(true);
    try {
      const args = parseArgsText(argsText);
      const disabled = !enabled;
      const trimmedCwd = cwd.trim();
      const envCreate = buildMcpSecretCreate(envPairs);
      const headersCreate = buildMcpSecretCreate(headerPairs);
      if (mode === "create") {
        const payload: McpServerConfigPayload =
          transport === "stdio"
            ? {
                name: trimmedName,
                transport: "stdio",
                command: command.trim(),
                args,
                ...(trimmedCwd ? { cwd: trimmedCwd } : {}),
                ...(envCreate ? { env: envCreate } : {}),
                disabled,
              }
            : {
                name: trimmedName,
                transport: "streamable-http",
                url: url.trim(),
                ...(trimmedCwd ? { cwd: trimmedCwd } : {}),
                ...(headersCreate ? { headers: headersCreate } : {}),
                disabled,
              };
        const created = await createMcpServer(payload);
        toast.success("已添加 MCP 服务器", {
          description:
            created.status === "failed" ? `${created.name}（连接失败，可稍后查看错误详情并重连）` : created.name,
        });
      } else if (original) {
        const origTransport = normalizeTransport(original.transport);
        const patch: McpServerConfigPatch = {};
        if (transport !== origTransport) patch.transport = transport;
        if (disabled !== original.disabled) patch.disabled = disabled;
        if (trimmedCwd !== original.cwd.trim()) patch.cwd = trimmedCwd || null;

        if (transport === "stdio") {
          if (command.trim() !== original.command.trim()) patch.command = command.trim();
          if (!sameList(args, original.args)) patch.args = args;
          const envPatch = buildMcpSecretPatch(original.env, envPairs);
          if (envPatch !== undefined) patch.env = envPatch;
          if (origTransport !== "stdio") {
            if (original.url) patch.url = null;
            // Drop HTTP-only fields (possibly containing secrets) from the stored config.
            if (original.headers.length > 0) patch.headers = null;
          }
        } else {
          if (url.trim() !== original.url.trim()) patch.url = url.trim();
          const headersPatch = buildMcpSecretPatch(original.headers, headerPairs);
          if (headersPatch !== undefined) patch.headers = headersPatch;
          if (origTransport !== "streamable-http") {
            if (original.command) {
              patch.command = null;
              if (original.args.length > 0) patch.args = [];
            }
            // Drop stdio-only env vars from the stored config.
            if (original.env.length > 0) patch.env = null;
          }
        }

        if (Object.keys(patch).length === 0) {
          toast.info("配置未变更", { description: original.name });
          onOpenChange(false);
          return;
        }
        const updated = await updateMcpServer(original.name, patch);
        toast.success("已保存服务器配置", {
          description:
            updated.status === "failed"
              ? `${updated.name}（连接失败，配置已保存）`
              : `${updated.name}（${updated.enabled ? "已连接/可用" : "已停用"}）`,
        });
      }

      onOpenChange(false);
      await onSaved();
    } catch (error) {
      const message = formatMcpError(error);
      setSubmitError(message);
      if (error instanceof ApiError && error.status === 409) {
        setFieldErrors((prev) => ({ ...prev, name: message }));
      }
      toast.error(mode === "create" ? "添加失败" : "保存失败", { description: message });
    } finally {
      setSubmitting(false);
    }
  };

  const formBusy = submitting || loadingConfig;

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && submitting) return;
        onOpenChange(next);
      }}
    >
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl" data-testid="mcp-server-form-dialog">
        <DialogHeader>
          <DialogTitle>{mode === "create" ? "新增 MCP 服务器" : "编辑 MCP 服务器"}</DialogTitle>
          <DialogDescription>保存后立即应用到当前服务，无需重启。</DialogDescription>
        </DialogHeader>

        {mode === "edit" && loadingConfig ? (
          <div className="flex items-center justify-center gap-2 py-10 text-xs text-muted-foreground" role="status">
            <Loader2 className="size-icon animate-spin" />
            正在读取服务器配置…
          </div>
        ) : mode === "edit" && loadError ? (
          <div
            className="space-y-3 rounded-md border border-destructive/30 bg-destructive/5 p-4 text-xs text-destructive"
            role="alert"
          >
            <p>读取原配置失败：{loadError}</p>
            <p className="text-muted-foreground">为避免覆盖原有密钥/参数，配置加载失败时不允许直接保存。</p>
            <Button type="button" variant="outline" size="sm" onClick={() => setReloadNonce((n) => n + 1)}>
              <RefreshCw className="size-icon" />
              重试加载
            </Button>
          </div>
        ) : (
          <form onSubmit={(event) => void handleSubmit(event)} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="mcp-form-name">服务器名称</Label>
              <Input
                id="mcp-form-name"
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                  setFieldErrors((prev) => ({ ...prev, name: "" }));
                }}
                placeholder="例如 filesystem 或 remote-api"
                disabled={mode === "edit" || formBusy}
                autoFocus={mode === "create"}
                aria-invalid={Boolean(fieldErrors.name)}
                aria-label="服务器名称"
                className="font-mono"
                data-testid="mcp-form-name"
              />
              {fieldErrors.name ? (
                <p className="text-xs text-destructive" role="alert">
                  {fieldErrors.name}
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">
                  1–64 位字母、数字、<code className="font-mono">_</code> 或 <code className="font-mono">-</code>
                  （不能含连续 <code className="font-mono">__</code>
                  ）；名称决定工具前缀 <code className="font-mono">mcp__名称__*</code>。
                </p>
              )}
            </div>

            <div className="space-y-2">
              <Label htmlFor="mcp-form-transport">传输方式</Label>
              <Select
                value={transport}
                onValueChange={(value) => setTransport(normalizeTransport(value))}
                disabled={formBusy}
              >
                <SelectTrigger id="mcp-form-transport" aria-label="传输方式" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="stdio">stdio（本地命令）</SelectItem>
                  <SelectItem value="streamable-http">Streamable HTTP（远程服务）</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-2">
              <Label htmlFor="mcp-form-cwd">工作目录（cwd，可选）</Label>
              <Input
                id="mcp-form-cwd"
                value={cwd}
                onChange={(e) => setCwd(e.target.value)}
                placeholder="留空使用平台工作目录"
                disabled={formBusy}
                className="font-mono"
                data-testid="mcp-form-cwd"
              />
              <p className="text-xs text-muted-foreground">
                启动该 MCP 服务器时使用的工作目录；不填写时使用平台的工作目录。
              </p>
            </div>

            {transport === "stdio" ? (
              <>
                <div className="space-y-2">
                  <Label htmlFor="mcp-form-command">启动命令（command）</Label>
                  <Input
                    id="mcp-form-command"
                    value={command}
                    onChange={(e) => {
                      setCommand(e.target.value);
                      setFieldErrors((prev) => ({ ...prev, command: "" }));
                    }}
                    placeholder="例如 npx 或 python"
                    disabled={formBusy}
                    aria-invalid={Boolean(fieldErrors.command)}
                    className="font-mono"
                    data-testid="mcp-form-command"
                  />
                  {fieldErrors.command ? (
                    <p className="text-xs text-destructive" role="alert">
                      {fieldErrors.command}
                    </p>
                  ) : null}
                </div>
                <div className="space-y-2">
                  <Label htmlFor="mcp-form-args">命令参数（args，每行一个）</Label>
                  <Textarea
                    id="mcp-form-args"
                    value={argsText}
                    onChange={(e) => setArgsText(e.target.value)}
                    placeholder={"-y\n@modelcontextprotocol/server-filesystem\n."}
                    disabled={formBusy}
                    rows={3}
                    className="font-mono text-xs"
                    data-testid="mcp-form-args"
                  />
                </div>
                <KeyValueEditor
                  label="环境变量（env，可选）"
                  pairs={envPairs}
                  keyPlaceholder="KEY（例如 API_TOKEN）"
                  valuePlaceholder="输入值"
                  hint="已设置的值只显示「已设置」，留空保持不变，输入新值则覆盖，删除该行会清除。"
                  error={fieldErrors.env}
                  disabled={formBusy}
                  onChange={setEnvPairs}
                />
              </>
            ) : (
              <>
                <div className="space-y-2">
                  <Label htmlFor="mcp-form-url">服务地址（url）</Label>
                  <Input
                    id="mcp-form-url"
                    value={url}
                    onChange={(e) => {
                      setUrl(e.target.value);
                      setFieldErrors((prev) => ({ ...prev, url: "" }));
                    }}
                    placeholder="https://example.com/mcp"
                    disabled={formBusy}
                    aria-invalid={Boolean(fieldErrors.url)}
                    className="font-mono"
                    data-testid="mcp-form-url"
                  />
                  {fieldErrors.url ? (
                    <p className="text-xs text-destructive" role="alert">
                      {fieldErrors.url}
                    </p>
                  ) : null}
                </div>
                <KeyValueEditor
                  label="HTTP 请求头（headers，可选）"
                  pairs={headerPairs}
                  keyPlaceholder="Header 名，如 Authorization"
                  valuePlaceholder="输入请求头值"
                  hint="已设置的值只显示「已设置」，留空保持不变，输入新值则覆盖，删除该行会清除。"
                  error={fieldErrors.headers}
                  disabled={formBusy}
                  onChange={setHeaderPairs}
                />
              </>
            )}

            <div className="flex items-center justify-between rounded-md border bg-muted/20 px-3 py-3">
              <div className="space-y-1">
                <Label htmlFor={switchId} className="cursor-pointer text-xs font-medium">
                  启用服务器
                </Label>
                <p className="text-[11px] text-muted-foreground">关闭后保存为已禁用（disabled），不会立即连接。</p>
              </div>
              <Switch
                id={switchId}
                checked={enabled}
                onCheckedChange={setEnabled}
                disabled={formBusy}
                aria-label="启用服务器"
              />
            </div>

            {submitError ? (
              <div
                role="alert"
                data-testid="mcp-form-error"
                className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs break-words text-destructive"
              >
                保存失败：{submitError}
              </div>
            ) : null}

            <DialogFooter>
              <Button type="button" variant="outline" disabled={submitting} onClick={() => onOpenChange(false)}>
                取消
              </Button>
              <Button type="submit" disabled={formBusy} data-testid="mcp-form-submit">
                {submitting ? <Loader2 className="animate-spin" /> : null}
                {submitting ? "保存中…" : mode === "create" ? "添加并连接" : "保存配置"}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
