"use client";

import { Check, Copy, Loader2 } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { parseAgentResult } from "@/lib/subagent";
import { computeLineDiff } from "@/lib/tool-summary";
import type { ToolItem } from "@/lib/types";
import { cn, copyText } from "@/lib/utils";
import { IconSwap } from "./motion";

export function CopyIconButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = React.useState(false);
  const timerRef = React.useRef<number | null>(null);

  React.useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const handleCopy = async () => {
    const ok = await copyText(text);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopied(true);
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <Button
      type="button"
      variant="ghost"
      size="icon-xs"
      onClick={() => void handleCopy()}
      aria-label={label}
      title={label}
      className="text-muted-foreground/70 hover:bg-muted/70 hover:text-foreground"
    >
      <IconSwap iconKey={copied ? "check" : "copy"}>
        {copied ? (
          <Check className="size-icon text-soft-green" aria-hidden="true" />
        ) : (
          <Copy className="size-icon" aria-hidden="true" />
        )}
      </IconSwap>
    </Button>
  );
}

function SectionLabel({ children, action }: { children: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-[10.5px] font-medium tracking-wider text-muted-foreground/80">{children}</span>
      {action}
    </div>
  );
}

/** Bash detail: one soft terminal surface ($ command over hairline over tail output). */
function BashDetail({ item, inputText }: { item: ToolItem; inputText: string }) {
  const cmd = typeof item.input.command === "string" ? item.input.command : "";
  const extraKeys = Object.keys(item.input).filter((k) => k !== "command" && k !== "description");
  const hasResult = item.content !== undefined && item.content !== null;
  const isError = item.status === "error" || Boolean(item.isError);
  return (
    <div className="space-y-2">
      <div className="overflow-hidden rounded-md border border-border/50 bg-muted/25">
        {cmd ? (
          <div className="flex items-start gap-2 px-3 py-2">
            <span className="shrink-0 select-none font-mono text-xs text-muted-foreground/70">$</span>
            <pre className="min-w-0 flex-1 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all text-foreground/90">
              {cmd}
            </pre>
            <CopyIconButton text={cmd} label="复制输入" />
          </div>
        ) : null}
        <div className={cn("px-3 py-3", cmd && "border-t border-border/50")}>
          {hasResult ? (
            <pre
              className={cn(
                "scrollbar-thin max-h-64 overflow-auto font-mono text-xs leading-relaxed break-words whitespace-pre-wrap",
                isError ? "text-soft-red" : "text-muted-foreground",
              )}
            >
              {item.content || "（无输出）"}
            </pre>
          ) : (
            <div className="flex items-center gap-2 py-1 text-xs text-muted-foreground/80" role="status">
              {item.status === "running" ? (
                <>
                  <Loader2 className="size-icon animate-spin motion-reduce:animate-none" aria-hidden="true" />
                  <span>命令执行中，等待输出…</span>
                </>
              ) : (
                <span>（无输出）</span>
              )}
            </div>
          )}
        </div>
      </div>
      {extraKeys.length > 0 ? (
        <details className="text-[11px] text-muted-foreground">
          <summary className="w-fit cursor-pointer select-none rounded-sm px-2 py-1 hover:bg-muted/50 hover:text-foreground">
            其他参数（{extraKeys.length}）
          </summary>
          <pre className="scrollbar-thin mt-1 max-h-48 overflow-auto rounded-md bg-code-surface p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all">
            {inputText}
          </pre>
        </details>
      ) : null}
    </div>
  );
}

function DiffDetail({ item }: { item: ToolItem }) {
  const oldText = typeof item.input.old_string === "string" ? item.input.old_string : "";
  const newText = typeof item.input.new_string === "string" ? item.input.new_string : "";
  const diff = React.useMemo(() => computeLineDiff(oldText, newText, 200), [oldText, newText]);
  const rows = diff.lines.map((line, idx) => ({ ...line, key: `d-${idx}` }));
  return (
    <div className="overflow-hidden rounded-md border border-border/50">
      <div className="scrollbar-thin max-h-80 overflow-auto py-1 font-mono text-[11.5px] leading-[1.55]">
        {rows.map((line) => (
          <div
            key={line.key}
            className={cn(
              "flex px-3 whitespace-pre-wrap break-all",
              line.type === "add" && "bg-soft-green/12 text-soft-green",
              line.type === "del" && "bg-soft-red/12 text-soft-red",
              line.type === "same" && "text-muted-foreground/75",
            )}
          >
            <span className="w-4 shrink-0 select-none text-center opacity-80">
              {line.type === "add" ? "+" : line.type === "del" ? "-" : " "}
            </span>
            <span className="min-w-0 flex-1">{line.text || " "}</span>
          </div>
        ))}
      </div>
      {diff.truncated ? (
        <div className="border-t border-border/40 bg-muted/20 px-3 py-1 text-[10.5px] text-muted-foreground/70">
          仅显示部分差异，完整内容请查看文件或原始参数
        </div>
      ) : null}
    </div>
  );
}

function GenericDetail({ item, inputText }: { item: ToolItem; inputText: string }) {
  const hasResult = item.content !== undefined && item.content !== null;
  const isError = item.status === "error" || Boolean(item.isError);
  const tool = (item.name || "").toLowerCase();
  const isWriteContent = tool === "write" && typeof item.input.content === "string";

  const entries = React.useMemo(() => Object.entries(item.input ?? {}), [item.input]);
  const scalarEntries = entries.filter(
    ([, v]) => typeof v === "string" || typeof v === "number" || typeof v === "boolean" || v === null,
  );
  const hasComplex = entries.some(
    ([, v]) =>
      !(typeof v === "string" || typeof v === "number" || typeof v === "boolean" || v === null) ||
      (typeof v === "string" && (v.includes("\n") || v.length > 120)),
  );
  const canGrid = entries.length > 0 && entries.length <= 10 && !hasComplex;

  return (
    <div className="space-y-3">
      {entries.length > 0 ? (
        <section className="space-y-2">
          <SectionLabel action={<CopyIconButton text={inputText} label="复制输入" />}>
            {isWriteContent ? "内容" : "参数"}
          </SectionLabel>
          {isWriteContent ? (
            <pre className="scrollbar-thin max-h-64 overflow-auto rounded-md bg-code-surface p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words text-foreground/90">
              {String(item.input.content)}
            </pre>
          ) : canGrid ? (
            <dl className="grid grid-cols-[minmax(64px,auto)_1fr] gap-x-3 gap-y-2 rounded-md border border-border/50 bg-muted/20 px-3 py-2 text-xs">
              {scalarEntries.map(([k, v]) => (
                <React.Fragment key={k}>
                  <dt className="font-mono text-[11.5px] text-muted-foreground/75">{k}</dt>
                  <dd className="min-w-0 break-words font-mono text-[11.5px] text-foreground/90">
                    {v === null ? "null" : String(v)}
                  </dd>
                </React.Fragment>
              ))}
            </dl>
          ) : (
            <pre className="scrollbar-thin max-h-64 overflow-auto rounded-md bg-code-surface p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words text-foreground/90">
              {inputText}
            </pre>
          )}
        </section>
      ) : null}

      <section className="space-y-2">
        <SectionLabel action={hasResult ? <CopyIconButton text={item.content ?? ""} label="复制结果" /> : undefined}>
          {isError ? "错误" : "结果"}
        </SectionLabel>
        {hasResult ? (
          <pre
            className={cn(
              "scrollbar-thin max-h-72 overflow-auto rounded-md p-3 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap",
              isError ? "bg-soft-red/10 text-soft-red" : "bg-code-surface text-foreground/90",
            )}
          >
            {item.content || "（无输出）"}
          </pre>
        ) : (
          <div className="flex items-center gap-2 rounded-md bg-muted/20 px-3 py-2 text-xs text-muted-foreground/80">
            {item.status === "running" ? (
              <>
                <Loader2 className="size-icon animate-spin motion-reduce:animate-none" aria-hidden="true" />
                <span>工具执行中，等待返回结果…</span>
              </>
            ) : (
              <span>（无输出）</span>
            )}
          </div>
        )}
      </section>
    </div>
  );
}

export function ToolDetailBody({ item }: { item: ToolItem }) {
  const inputText = React.useMemo(
    () => (item.input && Object.keys(item.input).length > 0 ? JSON.stringify(item.input, null, 2) : "{}"),
    [item.input],
  );
  const tool = (item.name || "").toLowerCase();
  const isBash = tool === "bash" || tool === "shell";
  const isEditDiff =
    tool === "edit" &&
    typeof item.input.old_string === "string" &&
    typeof item.input.new_string === "string" &&
    item.input.old_string !== item.input.new_string;

  if (isBash) return <BashDetail item={item} inputText={inputText} />;
  if (tool === "agent" && typeof item.content === "string" && item.content) {
    // Unwrap `[Subagent report]` anti-forgery framing and strip `agentId:` / `<usage>` trailers.
    const parsed = parseAgentResult(item.content);
    return <GenericDetail item={{ ...item, content: parsed.body }} inputText={inputText} />;
  }
  if (isEditDiff) {
    return (
      <div className="space-y-3">
        <SectionLabel action={<CopyIconButton text={inputText} label="复制输入" />}>变更</SectionLabel>
        <DiffDetail item={item} />
        {item.content !== undefined && item.content !== null ? (
          <pre className="scrollbar-thin max-h-40 overflow-auto rounded-md bg-code-surface p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap text-muted-foreground">
            {item.content}
          </pre>
        ) : null}
      </div>
    );
  }
  return <GenericDetail item={item} inputText={inputText} />;
}
