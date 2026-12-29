"use client";

import { ChevronsUpDown, Cpu, Monitor, Moon, Settings, Sun } from "lucide-react";
import { useTheme } from "next-themes";
import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, SidebarMenuSkeleton } from "@/components/ui/sidebar";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { shortModelName } from "@/lib/format";
import { modelSourceLabel, reasoningLabel } from "@/lib/models";
import { cwdBasename } from "@/lib/nav";

export function SidebarFooterPanel({ onNavigate }: { onNavigate?: () => void }) {
  const { meta, loading, error, selectedModel, selectedModelInfo, selectedEffort } = useAppStore();
  const { theme, setTheme } = useTheme();

  if (loading && !meta) {
    return (
      <SidebarMenu>
        <SidebarMenuItem>
          <SidebarMenuSkeleton showIcon />
        </SidebarMenuItem>
      </SidebarMenu>
    );
  }

  const activeModel = meta ? selectedModel || meta.model : "";
  const modelShort =
    shortModelName(activeModel) || selectedModelInfo?.display_name || (error ? "后端未连接" : "未配置模型");
  const modelFull = activeModel.trim();
  const modelSource = activeModel ? modelSourceLabel({ id: activeModel, provider: selectedModelInfo?.provider }) : "";
  const modelFullWithSource = modelSource ? `${modelFull} · ${modelSource}` : modelFull;
  const effortPart =
    meta && selectedEffort && selectedEffort !== "none" ? `推理：${reasoningLabel(selectedEffort)}` : "";
  const secondary = meta
    ? [effortPart, meta.permission_mode?.trim() || cwdBasename(meta.cwd) || "Agent 控制台"].filter(Boolean).join(" · ")
    : error
      ? "无法连接服务"
      : "Agent 控制台";

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <SidebarMenuButton
              size="lg"
              title={modelFullWithSource || modelShort}
              className="data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
            >
              <div className="flex aspect-square size-icon-lg items-center justify-center rounded-sm bg-sidebar-accent text-sidebar-accent-foreground">
                <Cpu className="size-icon" />
              </div>
              <div className="grid min-w-0 flex-1 text-left text-sm leading-tight">
                {modelFull ? (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <span className="truncate font-medium">{modelShort}</span>
                    </TooltipTrigger>
                    <TooltipContent side="top" className="max-w-sm break-all">
                      {modelFullWithSource}
                    </TooltipContent>
                  </Tooltip>
                ) : (
                  <span className="truncate font-medium">{modelShort}</span>
                )}
                <span className="truncate text-xs text-muted-foreground">{secondary}</span>
              </div>
              <ChevronsUpDown className="size-icon shrink-0 text-muted-foreground" />
            </SidebarMenuButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent
            side="top"
            align="start"
            sideOffset={8}
            className="w-(--radix-dropdown-menu-trigger-width) min-w-60"
          >
            <DropdownMenuLabel className="p-0 font-normal">
              <div className="flex items-start gap-2 px-1 py-2 text-left text-sm">
                <div className="flex size-icon-lg shrink-0 items-center justify-center rounded-sm bg-sidebar-accent text-sidebar-accent-foreground">
                  <Cpu className="size-icon" />
                </div>
                <div className="grid min-w-0 flex-1 leading-tight">
                  <span className="truncate font-medium">{modelShort}</span>
                  <span className="mt-1 break-all text-xs leading-snug text-muted-foreground">
                    {modelFull || secondary}
                  </span>
                </div>
              </div>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">外观</DropdownMenuLabel>
            <DropdownMenuRadioGroup value={theme ?? "system"} onValueChange={setTheme}>
              <DropdownMenuRadioItem value="light">
                <Sun />
                浅色
              </DropdownMenuRadioItem>
              <DropdownMenuRadioItem value="dark">
                <Moon />
                深色
              </DropdownMenuRadioItem>
              <DropdownMenuRadioItem value="system">
                <Monitor />
                跟随系统
              </DropdownMenuRadioItem>
            </DropdownMenuRadioGroup>
            <DropdownMenuSeparator />
            <DropdownMenuGroup>
              <DropdownMenuItem asChild>
                <AppLink href="/settings" onClick={onNavigate}>
                  <Settings />
                  环境与设置
                </AppLink>
              </DropdownMenuItem>
            </DropdownMenuGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
