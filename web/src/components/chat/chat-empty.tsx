"use client";

import { ArrowUpRight, BookOpen, Bug, FolderSearch, Terminal } from "lucide-react";
import { BrandMark } from "@/components/brand-mark";

const SUGGESTIONS = [
  { icon: FolderSearch, text: "分析这个项目的目录结构" },
  { icon: BookOpen, text: "解释当前代码库的整体架构" },
  { icon: Bug, text: "帮我查找并修复一个潜在 Bug" },
  { icon: Terminal, text: "运行测试并总结失败原因" },
] as const;

export function ChatEmpty({ onPick, disabled }: { onPick: (prompt: string) => void; disabled?: boolean }) {
  return (
    <div className="flex min-h-full w-full flex-col items-center justify-center px-4 py-10 text-center sm:px-6">
      <div className="flex w-full max-w-xl flex-col items-center gap-3">
        <div className="flex size-12 items-center justify-center rounded-2xl border bg-card text-foreground shadow-sm">
          <BrandMark className="size-6" />
        </div>
        <h2 className="mt-1 text-2xl font-semibold tracking-tight sm:text-3xl">有什么可以帮你的？</h2>
        <p className="max-w-md text-sm leading-relaxed text-muted-foreground">
          读写文件、执行 Shell 命令、检索代码，也可以调度子 Agent 与技能，帮你把任务一步步做完。
        </p>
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
