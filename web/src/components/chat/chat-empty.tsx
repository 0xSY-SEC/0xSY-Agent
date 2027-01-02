"use client";

import { ArrowUpRight, BookOpen, Bug, FolderKanban, FolderSearch, Terminal } from "lucide-react";
import { AppLink } from "@/components/app-link";
import { Button } from "@/components/ui/button";
import {
  ENGAGEMENT_MODES,
  engagementModeBadgeClass,
  engagementModeDescription,
  engagementModeLabel,
} from "@/lib/engagement";
import { projectColorHex, projectInitial } from "@/lib/projects";
import type { EngagementMode, ProjectSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

const SUGGESTIONS = [
  { icon: FolderSearch, text: "分析这个项目的目录结构" },
  { icon: BookOpen, text: "解释当前代码库的整体架构" },
  { icon: Bug, text: "帮我查找并修复一个潜在 Bug" },
  { icon: Terminal, text: "运行测试并总结失败原因" },
] as const;

const COMMANDER_SUGGESTIONS = [
  { icon: FolderSearch, text: "查看 0xSY Recon 项目与授权 Scope" },
  { icon: Bug, text: "对目标下发子域爆破和空间搜索，汇总资产" },
  { icon: BookOpen, text: "读取 0xSY Recon 项目 Scope 与资产概览" },
  { icon: Terminal, text: "派发一次越权漏洞渗透测试" },
] as const;

export function ChatEmpty({
  onPick,
  disabled,
  project,
  commander = false,
  engagementMode = "red_team",
  availableModes = ENGAGEMENT_MODES,
  onEngagementModeChange,
}: {
  onPick: (prompt: string) => void;
  disabled?: boolean;
  project?: ProjectSummary | null;
  /** Render the 「指挥」 commander conversational empty state (asset platform + pentest dispatch). */
  commander?: boolean;
  /** Engagement mode used when the draft session is created (locked once the session exists). */
  engagementMode?: EngagementMode;
  /** Modes the connected backend reports as supported. */
  availableModes?: EngagementMode[];
  onEngagementModeChange?: (mode: EngagementMode) => void;
}) {
  if (!project) {
    return (
      <div className="flex min-h-full w-full flex-col items-center justify-center px-4 py-10 text-center sm:px-6">
        <div className="flex w-full max-w-xl flex-col items-center gap-3">
          <div className="flex size-icon-xl items-center justify-center rounded-md border bg-card text-foreground shadow-sm">
            <FolderKanban className="size-icon-md" />
          </div>
          <h2 className="mt-1 text-2xl font-semibold tracking-tight sm:text-3xl">先创建或选择项目</h2>
          <p className="max-w-md text-sm leading-relaxed text-muted-foreground">
            会话归属于项目。请先创建一个项目（可设置独立的工作目录），或从侧栏切换到已有项目，然后开始新对话。
          </p>
          <Button asChild className="mt-2">
            <AppLink href="/projects">
              <FolderKanban />
              前往项目管理
            </AppLink>
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="oxsy-hero-fade flex min-h-full w-full flex-col items-center justify-center px-4 py-10 text-center sm:px-6">
      <div className="flex w-full max-w-xl flex-col items-center gap-3">
        <div className="relative flex size-avatar-lg items-center justify-center rounded-full border border-border/60 bg-muted/40 text-xl font-semibold text-foreground">
          <span style={{ color: projectColorHex(project.color) }}>{projectInitial(project.name)}</span>
        </div>
        <span className="mt-1 inline-flex max-w-full items-center gap-2 rounded-full border border-border/50 bg-muted/30 px-3 py-1 text-xs font-medium">
          <span className="text-2xs font-normal tracking-wide text-muted-foreground uppercase">当前项目</span>
          <span
            className="size-2 shrink-0 rounded-full"
            style={{ backgroundColor: projectColorHex(project.color) }}
            aria-hidden="true"
          />
          <span className="truncate">{project.name}</span>
        </span>
        <h2 className="mt-1 text-2xl font-semibold tracking-tight sm:text-3xl">
          {commander ? "对指挥下达指令" : `在 ${project.name} 中开始新对话`}
        </h2>
        <p className="max-w-md text-sm leading-relaxed text-muted-foreground">
          {commander
            ? "用自然语言下达任务：让指挥对接 0xSY Recon 下发资产收集任务、拉取资产数据，或调度子 Agent 执行渗透测试并汇报结果。"
            : project.description?.trim() ||
              "读写文件、执行 Shell 命令、检索代码，也可以调度子 Agent 与技能，帮你把任务一步步做完。"}
        </p>
        {project.cwd && !commander ? (
          <p className="max-w-md truncate font-mono text-2xs text-muted-foreground/75" title={project.cwd}>
            工作目录：{project.cwd}
          </p>
        ) : null}
        <div className="mt-2 flex w-full max-w-md flex-col items-center gap-2">
          <fieldset className="inline-flex items-center rounded-full border border-border/60 bg-muted/30 p-1">
            <legend className="sr-only">新建会话模式</legend>
            {availableModes.map((mode) => {
              const selected = engagementMode === mode;
              return (
                <button
                  key={mode}
                  type="button"
                  disabled={disabled || !onEngagementModeChange}
                  aria-pressed={selected}
                  title={engagementModeDescription(mode)}
                  data-testid={`engagement-mode-option-${mode}`}
                  onClick={() => onEngagementModeChange?.(mode)}
                  className={cn(
                    "inline-flex items-center gap-1 rounded-full px-3 py-1 text-xs font-medium transition-colors outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:pointer-events-none disabled:opacity-50",
                    selected
                      ? engagementModeBadgeClass(mode)
                      : "text-muted-foreground hover:bg-accent/60 hover:text-foreground",
                  )}
                >
                  {engagementModeLabel(mode)}
                </button>
              );
            })}
          </fieldset>
          <p className="text-2xs leading-relaxed text-muted-foreground" data-testid="engagement-mode-description">
            {engagementModeDescription(engagementMode)}
          </p>
        </div>
        <div className="mt-4 flex max-w-lg flex-wrap items-center justify-center gap-2">
          {(commander ? COMMANDER_SUGGESTIONS : SUGGESTIONS).map(({ icon: Icon, text }, i) => (
            <button
              key={text}
              type="button"
              disabled={disabled}
              onClick={() => onPick(text)}
              style={{ animationDelay: `${140 + i * 70}ms` }}
              className="oxsy-stagger-pop group inline-flex items-center gap-2 rounded-full border border-border/50 bg-muted/40 px-4 py-2 text-xs text-foreground/85 transition-all duration-200 ease-out outline-none hover:-translate-y-0.5 hover:border-border hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/40 disabled:pointer-events-none disabled:opacity-50"
            >
              <Icon className="size-icon shrink-0 text-muted-foreground transition-colors group-hover:text-foreground" />
              <span className="leading-snug font-medium">{text}</span>
              <ArrowUpRight className="size-icon shrink-0 text-muted-foreground/40 transition-colors group-hover:text-muted-foreground" />
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
