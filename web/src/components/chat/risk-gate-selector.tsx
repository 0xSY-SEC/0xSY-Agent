"use client";

import { ChevronDown, ShieldAlert } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  configSaveToast,
  normalizeRiskGateConfig,
  RISK_GATE_LEVEL_OPTIONS,
  type RiskGateConfig,
  updateConfig,
} from "@/lib/config-api";
import { cn, errorMessage } from "@/lib/utils";

const triggerClass =
  "inline-flex h-control-sm max-w-full items-center gap-1.5 rounded-md border border-transparent px-2 text-xs outline-none transition-colors hover:bg-accent hover:text-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:pointer-events-none disabled:opacity-50";

/**
 * Standalone dangerous-operation gate controls, independent of the permission mode.
 * `delete` / overwrite / SQL / non-safe HTTP replay (PUT/PATCH/DELETE/POST) stay gated by
 * this switch even when the permission mode is `bypassPermissions`.
 */
export function RiskGateControls() {
  const { meta, refreshMeta } = useAppStore();
  const [saving, setSaving] = React.useState(false);
  if (!meta) return null;

  const gate = normalizeRiskGateConfig(meta.risk_gate);
  const enabled = gate.enabled;
  const levelLabel = RISK_GATE_LEVEL_OPTIONS.find((option) => option.value === gate.level)?.label ?? gate.level;

  const save = async (next: RiskGateConfig) => {
    if (saving) return;
    setSaving(true);
    try {
      const response = await updateConfig({ risk_gate: next });
      const notice = configSaveToast(response);
      toast.success(notice.title, { description: notice.description });
      await refreshMeta();
    } catch (error) {
      toast.error("更新危险操作拦截失败", { description: errorMessage(error) });
    } finally {
      setSaving(false);
    }
  };

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          disabled={saving}
          aria-label="危险操作拦截设置"
          title={
            enabled
              ? `危险操作拦截：开启（${levelLabel}）；删除、覆盖、SQL、PUT/PATCH/DELETE/POST 重放等执行前确认`
              : "危险操作拦截：已关闭"
          }
          data-testid="chat-risk-gate-btn"
          className={cn(triggerClass, enabled ? "text-amber-700 dark:text-amber-300" : "text-muted-foreground")}
        >
          <ShieldAlert
            className={cn("size-icon shrink-0", enabled ? "text-amber-500" : "text-muted-foreground")}
            aria-hidden="true"
          />
          <span className="whitespace-nowrap text-foreground/75">危险拦截</span>
          <span
            className={cn(
              "whitespace-nowrap font-medium",
              enabled ? "text-amber-700 dark:text-amber-300" : "text-muted-foreground",
            )}
          >
            {enabled ? "开启" : "关闭"}
          </span>
          <ChevronDown className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent side="top" align="start" sideOffset={6} className="w-80">
        <DropdownMenuLabel className="px-2 py-2 text-xs font-normal text-muted-foreground">
          危险操作拦截（独立于权限模式）
        </DropdownMenuLabel>
        <DropdownMenuCheckboxItem
          checked={enabled}
          disabled={saving}
          onCheckedChange={(checked) => void save({ ...gate, enabled: checked === true })}
          onSelect={(event) => event.preventDefault()}
          data-testid="chat-risk-gate-enabled"
          className="items-start py-2"
        >
          <div className="flex min-w-0 flex-1 flex-col gap-0.5">
            <span className="text-sm font-medium">启用危险操作拦截</span>
            <span className="text-2xs leading-snug text-muted-foreground">
              删除、覆盖、SQL、PUT/PATCH/DELETE/POST 重放等执行前确认；关闭后整体停用
            </span>
          </div>
        </DropdownMenuCheckboxItem>
        <DropdownMenuSeparator />
        <DropdownMenuLabel className="px-2 py-1.5 text-2xs font-normal text-muted-foreground">
          拦截级别（开启时生效）
        </DropdownMenuLabel>
        <DropdownMenuRadioGroup
          value={gate.level}
          onValueChange={(value) => {
            const level = RISK_GATE_LEVEL_OPTIONS.find((option) => option.value === value)?.value;
            if (level) void save({ ...gate, level });
          }}
        >
          {RISK_GATE_LEVEL_OPTIONS.map((option) => (
            <DropdownMenuRadioItem key={option.value} value={option.value} disabled={saving || !enabled}>
              {option.label}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
