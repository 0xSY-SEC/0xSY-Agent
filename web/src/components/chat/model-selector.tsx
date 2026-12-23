"use client";

import { Brain, ChevronDown, Cpu } from "lucide-react";
import { useAppStore } from "@/components/app-store";
import { Badge } from "@/components/ui/badge";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { shortModelName } from "@/lib/format";
import { modelSourceLabel, reasoningLabel } from "@/lib/models";
import { cn } from "@/lib/utils";

const triggerClass =
  "inline-flex h-7 max-w-full items-center gap-1.5 rounded-lg border border-transparent px-2 text-xs outline-none transition-colors hover:bg-accent hover:text-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:pointer-events-none disabled:opacity-50";

/** Compact model + reasoning-effort selectors shown at the top of the chat composer. */
export function ModelControls({ disabled = false }: { disabled?: boolean }) {
  const { meta, selectedModel, selectedModelInfo, selectedEffort, selectModel, selectEffort } = useAppStore();
  if (!meta || !selectedModelInfo) return null;

  const models = meta.models;
  const modelLabel = selectedModelInfo.display_name || shortModelName(selectedModel) || selectedModel;
  const sourceLabel = modelSourceLabel({ id: selectedModel, provider: selectedModelInfo.provider });
  const triggerTitle = selectedModel ? `模型：${selectedModel}${sourceLabel ? ` · ${sourceLabel}` : ""}` : "选择模型";
  const levels = selectedModelInfo.reasoning_levels;
  const effortLabel = reasoningLabel(selectedEffort);
  const effortIsNone = selectedEffort === "none";
  const singleLevel = levels.length <= 1;

  return (
    <div className="flex min-w-0 flex-wrap items-center gap-0.5">
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            disabled={disabled}
            aria-label="选择模型"
            title={triggerTitle}
            className={cn(triggerClass, "min-w-0 text-foreground/85")}
          >
            <Cpu className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
            <span className="min-w-0 truncate font-medium">
              {modelLabel}
              {sourceLabel ? <span className="font-normal text-muted-foreground"> · {sourceLabel}</span> : null}
            </span>
            <ChevronDown className="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent
          side="top"
          align="start"
          sideOffset={6}
          className="scrollbar-thin max-h-80 w-96 max-w-[calc(100vw-2rem)] overflow-y-auto rounded-lg"
        >
          <DropdownMenuLabel className="px-2 py-1.5 text-xs font-normal text-muted-foreground">
            选择模型
          </DropdownMenuLabel>
          <DropdownMenuRadioGroup value={selectedModel} onValueChange={selectModel}>
            {models.map((model) => {
              const shortId = shortModelName(model.id) || model.id;
              const displayName = model.display_name || shortId;
              const itemSourceLabel = modelSourceLabel(model);
              const showFullId = model.id !== displayName;
              return (
                <DropdownMenuRadioItem
                  key={model.id}
                  value={model.id}
                  disabled={disabled}
                  title={model.id}
                  className="items-start py-2 [&>span:first-child]:top-1/2 [&>span:first-child]:-translate-y-1/2"
                >
                  <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                    <div className="flex min-w-0 items-baseline gap-1 text-sm leading-snug">
                      <span className="min-w-0 truncate font-medium" title={model.id}>
                        {displayName}
                      </span>
                      {itemSourceLabel ? (
                        <span className="shrink-0 whitespace-nowrap font-normal text-muted-foreground">
                          · {itemSourceLabel}
                        </span>
                      ) : null}
                    </div>
                    {showFullId ? (
                      <span
                        className="truncate font-mono text-[11px] leading-snug text-muted-foreground"
                        title={model.id}
                      >
                        {model.id}
                      </span>
                    ) : null}
                  </div>
                </DropdownMenuRadioItem>
              );
            })}
          </DropdownMenuRadioGroup>
        </DropdownMenuContent>
      </DropdownMenu>

      {singleLevel ? (
        <button
          type="button"
          disabled
          aria-label="推理等级"
          title="当前模型不支持调整推理等级"
          className={cn(triggerClass, "cursor-not-allowed text-muted-foreground")}
        >
          <Brain className="size-3.5 shrink-0" aria-hidden="true" />
          <span>推理：{effortLabel}</span>
        </button>
      ) : (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              disabled={disabled}
              aria-label="选择推理等级"
              title={`推理等级：${effortLabel}`}
              className={cn(triggerClass, effortIsNone ? "text-muted-foreground" : "text-foreground/85")}
            >
              <Brain className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
              <span className="whitespace-nowrap">推理：{effortLabel}</span>
              <ChevronDown className="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent side="top" align="start" sideOffset={6} className="w-48 rounded-lg">
            <DropdownMenuLabel className="px-2 py-1.5 text-xs font-normal text-muted-foreground">
              推理等级
            </DropdownMenuLabel>
            <DropdownMenuRadioGroup value={selectedEffort} onValueChange={selectEffort}>
              {levels.map((level) => (
                <DropdownMenuRadioItem key={level} value={level} disabled={disabled}>
                  <span>{reasoningLabel(level)}</span>
                  <span className="ml-auto font-mono text-[10px] text-muted-foreground">{level}</span>
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </div>
  );
}

/** Header badges showing the currently selected model (short name) + reasoning level. */
export function ChatModelBadges() {
  const { meta, selectedModel, selectedModelInfo, selectedEffort } = useAppStore();
  if (!meta) return null;

  const shortModel = shortModelName(selectedModel) || selectedModelInfo?.display_name || selectedModel || "未配置模型";
  const sourceLabel = modelSourceLabel({ id: selectedModel, provider: selectedModelInfo?.provider });
  const badgeTitle = selectedModel ? `${selectedModel}${sourceLabel ? ` · ${sourceLabel}` : ""}` : "当前模型";
  const effortIsNone = selectedEffort === "none";
  const effortLabel = reasoningLabel(selectedEffort);

  return (
    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
      <Badge
        variant="secondary"
        className="h-5 max-w-[16rem] gap-1 rounded-md px-2 font-mono text-[11px] font-medium"
        title={badgeTitle}
      >
        <Cpu className="size-3 shrink-0" aria-hidden="true" />
        <span className="truncate">
          {shortModel}
          {sourceLabel ? ` · ${sourceLabel}` : ""}
        </span>
      </Badge>
      <Badge
        variant="outline"
        className={cn(
          "h-5 gap-1 rounded-md px-2 text-[11px]",
          effortIsNone ? "font-normal text-muted-foreground" : "font-medium text-foreground",
        )}
        title={selectedEffort ? `推理等级：${selectedEffort}` : "推理等级"}
      >
        <Brain className="size-3 shrink-0" aria-hidden="true" />
        推理：{effortLabel}
      </Badge>
    </div>
  );
}
