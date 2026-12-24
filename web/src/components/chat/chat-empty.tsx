"use client";

import { ArrowUpRight, BookOpen, Bug, FolderKanban, FolderSearch, Terminal } from "lucide-react";
import { AppLink } from "@/components/app-link";
import { Button } from "@/components/ui/button";
import { projectColorHex, projectInitial } from "@/lib/projects";
import type { ProjectSummary } from "@/lib/types";

const SUGGESTIONS = [
  { icon: FolderSearch, text: "分析这个项目的目录结构" },
  { icon: BookOpen, text: "解释当前代码库的整体架构" },
  { icon: Bug, text: "帮我查找并修复一个潜在 Bug" },
  { icon: Terminal, text: "运行测试并总结失败原因" },
] as const;

export function ChatEmpty({
  onPick,
  disabled,
  project,
}: {
  onPick: (prompt: string) => void;
  disabled?: boolean;
  project?: ProjectSummary | null;
}) {
  if (!project) {
    return (
      <div className="flex min-h-full w-full flex-col items-center justify-center px-4 py-10 text-center sm:px-6">
        <div className="flex w-full max-w-xl flex-col items-center gap-3">
          <div className="flex size-12 items-center justify-center rounded-2xl border bg-card text-foreground shadow-sm">
            <FolderKanban className="size-6" />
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
    <div className="flex min-h-full w-full flex-col items-center justify-center px-4 py-10 text-center sm:px-6">
      <div className="flex w-full max-w-xl flex-col items-center gap-2">
        <div
          className="flex size-12 items-center justify-center rounded-2xl text-lg font-semibold text-white shadow-sm"
          style={{ backgroundColor: projectColorHex(project.color) }}
          aria-hidden="true"
        >
          {projectInitial(project.name)}
        </div>
        <span className="mt-1 inline-flex max-w-full items-center gap-1.5 rounded-full border bg-card px-2.5 py-0.5 text-xs font-medium">
          <span className="text-[10px] font-normal tracking-wide text-muted-foreground uppercase">当前项目</span>
          <span
            className="size-2 shrink-0 rounded-full"
            style={{ backgroundColor: projectColorHex(project.color) }}
            aria-hidden="true"
          />
          <span className="truncate">{project.name}</span>
        </span>
        <h2 className="mt-1 text-2xl font-semibold tracking-tight sm:text-3xl">在 {project.name} 中开始新对话</h2>
        <p className="max-w-md text-sm leading-relaxed text-muted-foreground">
          {project.description?.trim() ||
            "读写文件、执行 Shell 命令、检索代码，也可以调度子 Agent 与技能，帮你把任务一步步做完。"}
        </p>
        {project.cwd ? (
          <p className="max-w-md truncate font-mono text-[11px] text-muted-foreground/80" title={project.cwd}>
            工作目录：{project.cwd}
          </p>
        ) : null}
        <div className="mt-3 grid w-full grid-cols-1 gap-2.5 sm:grid-cols-2">
          {SUGGESTIONS.map(({ icon: Icon, text }) => (
            <button
              key={text}
              type="button"
              disabled={disabled}
              onClick={() => onPick(text)}
              className="group flex items-center gap-3 rounded-xl border bg-card px-3.5 py-3 text-left text-sm text-foreground shadow-xs transition-colors outline-none hover:bg-accent/60 focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:pointer-events-none disabled:opacity-50"
            >
              <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground transition-colors group-hover:text-foreground">
                <Icon className="size-4" />
              </span>
              <span className="min-w-0 flex-1 leading-snug font-medium">{text}</span>
              <ArrowUpRight className="size-3.5 shrink-0 text-muted-foreground/40 transition-all group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-muted-foreground" />
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
