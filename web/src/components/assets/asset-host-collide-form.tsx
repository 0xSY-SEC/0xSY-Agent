"use client";

import { Loader2, Play } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { HOST_COLLIDE_DEFAULTS, HOST_COLLIDE_LIMITS, startHostCollide } from "@/lib/assets";
import { errorMessage } from "@/lib/utils";
import {
  dedupeTokens,
  parseStrictInt,
  rangeError,
  type StartedAssetTask,
  splitTokenList,
  TaskFormError,
} from "./asset-task-shared";

function parsePortsInput(raw: string): { ports: number[]; error: string | null } {
  const tokens = splitTokenList(raw);
  if (tokens.length === 0) return { ports: [], error: null };
  const ports: number[] = [];
  for (const token of tokens) {
    const port = parseStrictInt(token);
    if (port === null || port < HOST_COLLIDE_LIMITS.port.min || port > HOST_COLLIDE_LIMITS.port.max) {
      return {
        ports: [],
        error: `端口需为 ${HOST_COLLIDE_LIMITS.port.min} 到 ${HOST_COLLIDE_LIMITS.port.max} 的整数，用逗号分隔（例如 80,443）`,
      };
    }
    if (!ports.includes(port)) ports.push(port);
  }
  return { ports, error: null };
}

function hasControlChar(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function parsePathsInput(raw: string): { paths: string[]; error: string | null } {
  const tokens = splitTokenList(raw);
  if (tokens.length === 0) return { paths: [], error: null };
  const paths: string[] = [];
  for (const token of tokens) {
    if (hasControlChar(token)) {
      return { paths: [], error: `路径包含非法控制字符：${token}` };
    }
    const path = token.startsWith("/") ? token : `/${token}`;
    if (!paths.includes(path)) paths.push(path);
  }
  return { paths, error: null };
}

export interface HostCollideFormProps {
  projectId: string | null;
  sessionId: string | null;
  onStarted: (started: StartedAssetTask) => void;
}

export function HostCollideForm({ projectId, sessionId, onStarted }: HostCollideFormProps) {
  const [targetsText, setTargetsText] = React.useState("");
  const [hostsText, setHostsText] = React.useState("");
  const [portsText, setPortsText] = React.useState(HOST_COLLIDE_DEFAULTS.ports.join(", "));
  const [pathsText, setPathsText] = React.useState(HOST_COLLIDE_DEFAULTS.paths.join(", "));
  const [maxRequestsInput, setMaxRequestsInput] = React.useState(String(HOST_COLLIDE_DEFAULTS.max_requests));
  const [timeoutInput, setTimeoutInput] = React.useState("");
  const [starting, setStarting] = React.useState(false);
  const [startError, setStartError] = React.useState<string | null>(null);

  const hasScope = Boolean(projectId || sessionId);
  const targets = React.useMemo(() => dedupeTokens(splitTokenList(targetsText)), [targetsText]);
  const hosts = React.useMemo(() => dedupeTokens(splitTokenList(hostsText)), [hostsText]);
  const invalidHost = hosts.find((host) => host.includes("/") || host.includes("\\") || host.includes("@"));
  const hostsError = invalidHost ? `额外候选 Host 不能包含 /、\\ 或 @：${invalidHost}` : null;
  const { ports, error: portsError } = React.useMemo(() => parsePortsInput(portsText), [portsText]);
  const { paths, error: pathsError } = React.useMemo(() => parsePathsInput(pathsText), [pathsText]);

  const maxRequestsRaw = maxRequestsInput.trim();
  const maxRequests = maxRequestsRaw === "" ? null : parseStrictInt(maxRequestsRaw);
  const maxRequestsError =
    maxRequestsRaw !== "" &&
    (maxRequests === null ||
      maxRequests < HOST_COLLIDE_LIMITS.max_requests.min ||
      maxRequests > HOST_COLLIDE_LIMITS.max_requests.max)
      ? rangeError("最大请求数", HOST_COLLIDE_LIMITS.max_requests.min, HOST_COLLIDE_LIMITS.max_requests.max)
      : null;

  const timeoutRaw = timeoutInput.trim();
  const timeoutMs = timeoutRaw === "" ? null : parseStrictInt(timeoutRaw);
  const timeoutError =
    timeoutRaw !== "" &&
    (timeoutMs === null ||
      timeoutMs < HOST_COLLIDE_LIMITS.timeout_ms.min ||
      timeoutMs > HOST_COLLIDE_LIMITS.timeout_ms.max)
      ? rangeError("请求超时（ms）", HOST_COLLIDE_LIMITS.timeout_ms.min, HOST_COLLIDE_LIMITS.timeout_ms.max)
      : null;

  const formInvalid = Boolean(hostsError || portsError || pathsError || maxRequestsError || timeoutError);

  const handleStart = async () => {
    if (!hasScope) {
      toast.error("请先选择项目或会话范围", { description: "碰撞结果需要归属到具体项目或会话" });
      return;
    }
    if (targets.length === 0) {
      const message = "请至少填写一个目标 IP 或域名";
      setStartError(message);
      toast.error("缺少目标", { description: message });
      return;
    }
    const validationError = hostsError ?? portsError ?? pathsError ?? maxRequestsError ?? timeoutError;
    if (validationError) {
      setStartError(validationError);
      toast.error("参数无效", { description: validationError });
      return;
    }
    if (starting) return;
    setStarting(true);
    setStartError(null);
    try {
      const task = await startHostCollide({
        targets,
        hosts,
        ports: ports.length > 0 ? ports : undefined,
        paths: paths.length > 0 ? paths : undefined,
        max_requests: maxRequests ?? undefined,
        timeout_ms: timeoutMs ?? undefined,
        project_id: projectId,
        session_id: sessionId,
      });
      onStarted({
        kind: "host_collide",
        task,
        target: targets.join(", "),
        note: `Host ${hosts.length} 个 · 端口 ${ports.length > 0 ? ports.join(",") : "默认"} · 路径 ${paths.length > 0 ? paths.length : "默认"} 个 · 最多 ${maxRequests ?? HOST_COLLIDE_DEFAULTS.max_requests} 请求`,
      });
    } catch (error) {
      const message = errorMessage(error);
      setStartError(message);
      toast.error("启动 HOST 碰撞失败", { description: message });
    } finally {
      setStarting(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="space-y-1.5">
        <Label htmlFor="asset-collide-targets" className="text-xs">
          目标（必填，IP 或域名）
        </Label>
        <Textarea
          id="asset-collide-targets"
          value={targetsText}
          onChange={(event) => setTargetsText(event.target.value)}
          placeholder="每行或逗号分隔，例如 example.com, 10.0.0.5"
          disabled={starting}
          data-testid="asset-collide-targets"
          className="min-h-16 font-mono text-xs"
        />
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          只请求授权范围内的目标；范围外目标会被跳过并记录。
        </p>
      </div>

      <div className="space-y-1.5">
        <Label htmlFor="asset-collide-hosts" className="text-xs">
          额外候选 Host（可选）
        </Label>
        <Textarea
          id="asset-collide-hosts"
          value={hostsText}
          onChange={(event) => setHostsText(event.target.value)}
          placeholder="每行或逗号分隔，例如 admin.example.com, internal.example.com"
          disabled={starting}
          aria-invalid={Boolean(hostsError)}
          data-testid="asset-collide-hosts"
          className="min-h-14 font-mono text-xs"
        />
        {hostsError ? (
          <p role="alert" className="text-[11px] text-destructive" data-testid="asset-collide-hosts-error">
            {hostsError}
          </p>
        ) : null}
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="asset-collide-ports" className="text-xs">
            端口
          </Label>
          <Input
            id="asset-collide-ports"
            value={portsText}
            onChange={(event) => setPortsText(event.target.value)}
            placeholder="80,443"
            disabled={starting}
            aria-invalid={Boolean(portsError)}
            data-testid="asset-collide-ports"
            className="h-control-sm font-mono text-xs"
          />
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            默认 {HOST_COLLIDE_DEFAULTS.ports.join("、")}；逗号分隔，范围 1 – 65535。
          </p>
          {portsError ? (
            <p role="alert" className="text-[11px] text-destructive" data-testid="asset-collide-ports-error">
              {portsError}
            </p>
          ) : null}
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="asset-collide-paths" className="text-xs">
            探测路径
          </Label>
          <Input
            id="asset-collide-paths"
            value={pathsText}
            onChange={(event) => setPathsText(event.target.value)}
            placeholder="/, /admin, /login, /api"
            disabled={starting}
            aria-invalid={Boolean(pathsError)}
            data-testid="asset-collide-paths"
            className="h-control-sm font-mono text-xs"
          />
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            默认 {HOST_COLLIDE_DEFAULTS.paths.join("、")}；逗号或空格分隔，缺少前导 / 会自动补全。
          </p>
          {pathsError ? (
            <p role="alert" className="text-[11px] text-destructive" data-testid="asset-collide-paths-error">
              {pathsError}
            </p>
          ) : null}
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="asset-collide-max-requests" className="text-xs">
            最大请求数
          </Label>
          <Input
            id="asset-collide-max-requests"
            type="number"
            inputMode="numeric"
            min={HOST_COLLIDE_LIMITS.max_requests.min}
            max={HOST_COLLIDE_LIMITS.max_requests.max}
            step={1}
            value={maxRequestsInput}
            onChange={(event) => setMaxRequestsInput(event.target.value)}
            disabled={starting}
            aria-invalid={Boolean(maxRequestsError)}
            data-testid="asset-collide-max-requests"
            className="h-control-sm text-xs"
          />
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            默认 {HOST_COLLIDE_DEFAULTS.max_requests}，范围 1 – {HOST_COLLIDE_LIMITS.max_requests.max}；留空使用默认值。
          </p>
          {maxRequestsError ? (
            <p role="alert" className="text-[11px] text-destructive" data-testid="asset-collide-max-requests-error">
              {maxRequestsError}
            </p>
          ) : null}
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="asset-collide-timeout" className="text-xs">
            请求超时（ms，可选）
          </Label>
          <Input
            id="asset-collide-timeout"
            type="number"
            inputMode="numeric"
            min={HOST_COLLIDE_LIMITS.timeout_ms.min}
            max={HOST_COLLIDE_LIMITS.timeout_ms.max}
            step={100}
            value={timeoutInput}
            onChange={(event) => setTimeoutInput(event.target.value)}
            placeholder={`${HOST_COLLIDE_DEFAULTS.timeout_ms}（默认）`}
            disabled={starting}
            aria-invalid={Boolean(timeoutError)}
            data-testid="asset-collide-timeout"
            className="h-control-sm text-xs"
          />
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            范围 {HOST_COLLIDE_LIMITS.timeout_ms.min} – {HOST_COLLIDE_LIMITS.timeout_ms.max}；留空使用默认{" "}
            {HOST_COLLIDE_DEFAULTS.timeout_ms}。
          </p>
          {timeoutError ? (
            <p role="alert" className="text-[11px] text-destructive" data-testid="asset-collide-timeout-error">
              {timeoutError}
            </p>
          ) : null}
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-end gap-2">
        <Button
          type="button"
          size="sm"
          onClick={() => void handleStart()}
          disabled={starting || !hasScope || targets.length === 0 || formInvalid}
          data-testid="asset-collide-start"
          className="h-control-sm shrink-0 gap-1 text-xs"
        >
          {starting ? (
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
          ) : (
            <Play className="size-icon" aria-hidden="true" />
          )}
          {starting ? "启动中…" : "开始碰撞"}
        </Button>
      </div>

      {startError ? <TaskFormError testId="asset-collide-start-error">启动失败：{startError}</TaskFormError> : null}
    </div>
  );
}
