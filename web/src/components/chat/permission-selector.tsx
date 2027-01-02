"use client";

import { ChevronDown, ShieldCheck } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { useAppStore } from "@/components/app-store";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { configSaveToast, updateConfig } from "@/lib/config-api";
import { errorMessage } from "@/lib/utils";

/** Permission modes exposed in the chat composer (mirrors backend `PermissionMode`). */
export const CHAT_PERMISSION_MODES = [
  {
    value: "bypassPermissions",
    label: "全部放行",
    hint: "普通工具权限全部放行；删除/覆盖/SQL/写请求重放由独立「危险拦截」控制",
  },
  {
    value: "default",
    label: "标准",
    hint: "需要确认的操作弹出审批卡片",
  },
  {
    value: "acceptEdits",
    label: "自动编辑",
    hint: "读写文件自动放行，其它操作按需确认",
  },
  {
    value: "plan",
    label: "仅规划",
    hint: "只读；需要确认的操作直接拒绝",
  },
  {
    value: "dontAsk",
    label: "不询问",
    hint: "不弹卡片；需要确认的操作直接拒绝",
  },
] as const;

export function permissionModeLabel(mode?: string | null): string {
  const normalized = (mode ?? "").trim();
  return CHAT_PERMISSION_MODES.find((item) => item.value === normalized)?.label ?? (normalized || "权限模式");
}

const triggerClass =
  "inline-flex h-control-sm max-w-full items-center gap-1.5 rounded-md border border-transparent px-2 text-xs outline-none transition-colors hover:bg-accent hover:text-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:pointer-events-none disabled:opacity-50";

/** Permission-mode selector shown in the chat composer so users do not need Settings. */
export function PermissionModeControls() {
  const { meta, refreshMeta } = useAppStore();
  const [saving, setSaving] = React.useState(false);
  if (!meta) return null;

  const current = (meta.permission_mode || "bypassPermissions").trim();
  const currentItem = CHAT_PERMISSION_MODES.find((item) => item.value === current);
  const label = currentItem?.label ?? current;
  const handleChange = async (next: string) => {
    if (next === current || saving) return;
    setSaving(true);
    try {
      const response = await updateConfig({ permission_mode: next });
      const notice = configSaveToast(response);
      toast.success(notice.title, { description: notice.description });
      // The config-saved event refreshes /api/meta, but refresh here too for immediate UI sync.
      await refreshMeta();
    } catch (error) {
      toast.error("切换权限模式失败", { description: errorMessage(error) });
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
          aria-label="选择权限模式"
          title={`权限模式：${label}${currentItem ? `（${currentItem.hint}）` : ""}`}
          data-testid="chat-permission-mode-btn"
          className={`${triggerClass} text-muted-foreground hover:text-foreground`}
        >
          <ShieldCheck className="size-icon shrink-0" aria-hidden="true" />
          <span className="whitespace-nowrap">{label}</span>
          <ChevronDown className="size-icon shrink-0" aria-hidden="true" />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent side="top" align="start" sideOffset={6} className="w-72">
        <DropdownMenuLabel className="px-2 py-2 text-xs font-normal text-muted-foreground">
          权限模式（普通工具审批，全局即时生效）
        </DropdownMenuLabel>
        <DropdownMenuRadioGroup value={current} onValueChange={(value) => void handleChange(value)}>
          {CHAT_PERMISSION_MODES.map((item) => (
            <DropdownMenuRadioItem
              key={item.value}
              value={item.value}
              disabled={saving}
              className="items-start py-2 [&>span:first-child]:top-3"
            >
              <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                <span className="text-sm font-medium">{item.label}</span>
                <span className="text-2xs leading-snug text-muted-foreground">{item.hint}</span>
              </div>
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
