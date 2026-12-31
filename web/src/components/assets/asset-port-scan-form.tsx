"use client";

import { CircleAlert, Loader2, Play } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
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
import { Textarea } from "@/components/ui/textarea";
import { PORT_SCAN_LIMITS, PORT_SCAN_MODES, type PortScanMode, startPortScan } from "@/lib/assets";
import { cn, errorMessage } from "@/lib/utils";
import {
  dedupeTokens,
  parseStrictInt,
  rangeError,
  type StartedAssetTask,
  splitTokenList,
  TaskFormError,
  TaskPill,
} from "./asset-task-shared";

export interface PortScanFormProps {
  projectId: string | null;
  sessionId: string | null;
  onStarted: (started: StartedAssetTask) => void;
}

export function PortScanForm({ projectId, sessionId, onStarted }: PortScanFormProps) {
  const [mode, setMode] = React.useState<PortScanMode>("import");
  const [targetsText, setTargetsText] = React.useState("");
  const [portsText, setPortsText] = React.useState("");
  const [verifyOutOfScope, setVerifyOutOfScope] = React.useState(false);
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const [maxHostsInput, setMaxHostsInput] = React.useState(String(PORT_SCAN_LIMITS.max_hosts.default));
  const [starting, setStarting] = React.useState(false);
  const [startError, setStartError] = React.useState<string | null>(null);

  const hasScope = Boolean(projectId || sessionId);
  const targets = React.useMemo(() => dedupeTokens(splitTokenList(targetsText)), [targetsText]);
  const ports = portsText.trim();
  const activeMode = PORT_SCAN_MODES.find((entry) => entry.id === mode) ?? PORT_SCAN_MODES[0];

  const maxHostsRaw = maxHostsInput.trim();
  const maxHosts = maxHostsRaw === "" ? null : parseStrictInt(maxHostsRaw);
  const maxHostsError =
    maxHostsRaw !== "" &&
    (maxHosts === null || maxHosts < PORT_SCAN_LIMITS.max_hosts.min || maxHosts > PORT_SCAN_LIMITS.max_hosts.max)
      ? rangeError("最大地址数量", PORT_SCAN_LIMITS.max_hosts.min, PORT_SCAN_LIMITS.max_hosts.max)
      : null;

  const verifyAvailable = mode !== "import";

  const handleModeChange = (next: PortScanMode) => {
    setMode(next);
    if (next === "import") setVerifyOutOfScope(false);
  };

  const handleToggleVerifyOutOfScope = () => {
    if (!verifyAvailable) return;
    if (verifyOutOfScope) {
      setVerifyOutOfScope(false);
      return;
    }
    // Enabling out-of-scope active scanning always requires explicit confirmation.
    setConfirmOpen(true);
  };

  const handleConfirmVerifyOutOfScope = () => {
    setVerifyOutOfScope(true);
    setConfirmOpen(false);
  };

  const handleStart = async () => {
    if (!hasScope) {
      toast.error("请先选择项目或会话范围", { description: "扫描结果需要归属到具体项目或会话" });
      return;
    }
    if (maxHostsError) {
      setStartError(maxHostsError);
      toast.error("参数无效", { description: maxHostsError });
      return;
    }
    if (starting) return;
    setStarting(true);
    setStartError(null);
    try {
      const task = await startPortScan({
        mode,
        targets,
        ports: ports || undefined,
        verify_out_of_scope: verifyOutOfScope,
        max_hosts: maxHosts ?? undefined,
        project_id: projectId,
        session_id: sessionId,
      });
      onStarted({
        kind: "port_scan",
        task,
        target: targets.length > 0 ? targets.join(", ") : "imported",
        note: `模式：${mode}${verifyOutOfScope ? " · 已确认允许范围外主动验证" : ""}${ports ? ` · 端口 ${ports}` : ""}${maxHosts ? ` · 最多 ${maxHosts} 地址` : ""}`,
      });
    } catch (error) {
      const message = errorMessage(error);
      setStartError(message);
      toast.error("启动端口扫描失败", { description: message });
    } finally {
      setStarting(false);
    }
  };

  return (
    <div className="space-y-3">
      <fieldset className="m-0 flex flex-wrap items-center gap-2 border-0 p-0" aria-label="扫描模式">
        <legend className="sr-only">扫描模式</legend>
        <span className="text-[11px] text-muted-foreground">扫描模式</span>
        {PORT_SCAN_MODES.map((entry) => (
          <TaskPill
            key={entry.id}
            active={mode === entry.id}
            disabled={starting}
            title={entry.description}
            onClick={() => handleModeChange(entry.id)}
            testId={`asset-port-mode-${entry.id}`}
          >
            {entry.label}
          </TaskPill>
        ))}
      </fieldset>
      <p className="text-[11px] leading-relaxed text-muted-foreground" data-testid="asset-port-mode-desc">
        {activeMode.description}
      </p>

      <div className="space-y-1.5">
        <Label htmlFor="asset-port-targets" className="text-xs">
          目标（可选，IP / 域名 / CIDR）
        </Label>
        <Textarea
          id="asset-port-targets"
          value={targetsText}
          onChange={(event) => setTargetsText(event.target.value)}
          placeholder="每行或逗号分隔，例如 10.0.0.5, example.com, 10.0.0.0/24"
          disabled={starting}
          data-testid="asset-port-targets"
          className="min-h-14 font-mono text-xs"
        />
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          留空时优先使用当前资产库中已有地址；verify 模式只会主动扫描授权范围内的地址。
        </p>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="asset-port-ports" className="text-xs">
            端口（可选）
          </Label>
          <Input
            id="asset-port-ports"
            value={portsText}
            onChange={(event) => setPortsText(event.target.value)}
            placeholder="例如 80,443,1000-2000"
            disabled={starting}
            data-testid="asset-port-ports"
            className="h-control-sm font-mono text-xs"
          />
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            逗号分隔，支持范围（如 1000-2000）；留空按已有端口或内置常用端口。
          </p>
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="asset-port-max-hosts" className="text-xs">
            最大地址数量
          </Label>
          <Input
            id="asset-port-max-hosts"
            type="number"
            inputMode="numeric"
            min={PORT_SCAN_LIMITS.max_hosts.min}
            max={PORT_SCAN_LIMITS.max_hosts.max}
            step={1}
            value={maxHostsInput}
            onChange={(event) => setMaxHostsInput(event.target.value)}
            disabled={starting}
            aria-invalid={Boolean(maxHostsError)}
            data-testid="asset-port-max-hosts"
            className="h-control-sm text-xs"
          />
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            默认 {PORT_SCAN_LIMITS.max_hosts.default}，范围 1 – {PORT_SCAN_LIMITS.max_hosts.max}；留空使用默认值。
          </p>
          {maxHostsError ? (
            <p role="alert" className="text-[11px] text-destructive" data-testid="asset-port-max-hosts-error">
              {maxHostsError}
            </p>
          ) : null}
        </div>
      </div>

      <div className="space-y-2 rounded-md border border-border/60 bg-muted/20 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium text-foreground">范围外地址主动验证</span>
              <span className="font-mono text-[10px] text-muted-foreground">verify_out_of_scope</span>
              {verifyOutOfScope ? (
                <span className="inline-flex h-control-xs items-center rounded-full border border-destructive/40 bg-destructive/10 px-2 text-[10px] text-destructive">
                  已开启
                </span>
              ) : (
                <span className="inline-flex h-control-xs items-center rounded-full border border-border/70 px-2 text-[10px] text-muted-foreground">
                  默认关闭
                </span>
              )}
            </div>
            <p className="text-[11px] leading-relaxed text-muted-foreground">
              {verifyAvailable
                ? "开启前需确认；开启后会对授权范围外的地址发起主动端口扫描。"
                : "仅 verify / both 模式生效；import 模式不会主动连接目标。"}
            </p>
          </div>
          <TaskPill
            active={verifyOutOfScope}
            disabled={starting || !verifyAvailable}
            title={verifyAvailable ? "开启前会弹出确认框，说明范围外地址将受到主动扫描" : "仅 verify / both 模式可开启"}
            onClick={handleToggleVerifyOutOfScope}
            testId="asset-port-verify-out-of-scope"
          >
            {verifyOutOfScope ? "关闭范围外验证" : "开启范围外验证"}
          </TaskPill>
        </div>
        {verifyOutOfScope ? (
          <p
            className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-2 py-1.5 text-[11px] leading-relaxed text-destructive"
            role="status"
            data-testid="asset-port-verify-on-note"
          >
            <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
            <span>
              已开启 verify_out_of_scope：本次任务会对授权范围外的地址发起主动端口扫描，请确保已获得明确授权。
            </span>
          </p>
        ) : null}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          端口扫描依赖本机 naabu（WSL / Linux）；未安装时任务会返回完整安装提示。
        </p>
        <Button
          type="button"
          size="sm"
          onClick={() => void handleStart()}
          disabled={starting || !hasScope || Boolean(maxHostsError)}
          data-testid="asset-port-start"
          className="h-control-sm shrink-0 gap-1 text-xs"
        >
          {starting ? (
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
          ) : (
            <Play className="size-icon" aria-hidden="true" />
          )}
          {starting ? "启动中…" : "开始扫描"}
        </Button>
      </div>

      {startError ? <TaskFormError testId="asset-port-start-error">启动失败：{startError}</TaskFormError> : null}

      <Dialog
        open={confirmOpen}
        onOpenChange={(open) => {
          if (!starting) setConfirmOpen(open);
        }}
      >
        <DialogContent data-testid="asset-port-confirm-dialog" showCloseButton={false} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <CircleAlert className="size-icon text-destructive" aria-hidden="true" />
              确认开启范围外主动扫描？
            </DialogTitle>
            <DialogDescription className="space-y-2 text-xs leading-relaxed">
              <span className="block">
                开启后，verify / both 模式会对<strong className="text-foreground">不在项目授权范围内的地址</strong>
                发起主动端口连接扫描（naabu CONNECT 扫描），而不仅是导入公开端口。
              </span>
              <span className="block text-muted-foreground">
                范围外地址将受到主动扫描；请确认你已获得对这些地址进行主动探测的明确授权。该开关默认关闭。
              </span>
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setConfirmOpen(false)}
              data-testid="asset-port-confirm-cancel"
              className="h-control-sm text-xs"
            >
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={handleConfirmVerifyOutOfScope}
              data-testid="asset-port-confirm-ok"
              className={cn("h-control-sm text-xs")}
            >
              确认开启
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
