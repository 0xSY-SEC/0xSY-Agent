"use client";

import { Check, Copy } from "lucide-react";
import * as React from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { cn, copyText } from "@/lib/utils";

function textFromNode(node: React.ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textFromNode).join("");
  if (React.isValidElement<{ children?: React.ReactNode }>(node)) return textFromNode(node.props.children);
  return "";
}

/** Extract raw code + language from the `<code>` child react-markdown passes to `<pre>`. */
function extractCode(children: React.ReactNode): { code: string; language: string } {
  const child = React.Children.toArray(children).find(React.isValidElement) as
    | React.ReactElement<{ className?: string; children?: React.ReactNode }>
    | undefined;
  if (!child) {
    return { code: typeof children === "string" ? children.replace(/\n$/, "") : "", language: "" };
  }
  const className = typeof child.props.className === "string" ? child.props.className : "";
  const match = /language-([\w+#.-]+)/.exec(className);
  return {
    code: textFromNode(child.props.children).replace(/\n$/, ""),
    language: match?.[1] ?? "",
  };
}

function CodeBlock({ code, language }: { code: string; language: string }) {
  const [copied, setCopied] = React.useState(false);
  const timerRef = React.useRef<number | null>(null);

  React.useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const handleCopy = async () => {
    const ok = await copyText(code);
    if (!ok) {
      toast.error("复制失败", { description: "无法访问剪贴板" });
      return;
    }
    setCopied(true);
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setCopied(false), 1600);
  };

  return (
    <div className="my-4 overflow-hidden rounded-xl border bg-muted/35 first:mt-0 last:mb-0">
      <div className="flex items-center justify-between gap-2 border-b bg-muted/60 px-3 py-1.5">
        <span className="font-mono text-[11px] text-muted-foreground select-none">{language || "text"}</span>
        <Button
          type="button"
          variant="ghost"
          size="xs"
          onClick={() => void handleCopy()}
          aria-label="复制代码"
          className="h-6 gap-1 px-1.5 text-[11px] font-normal text-muted-foreground hover:text-foreground"
        >
          {copied ? <Check className="text-emerald-600 dark:text-emerald-500" /> : <Copy />}
          {copied ? "已复制" : "复制"}
        </Button>
      </div>
      <pre className="scrollbar-thin overflow-x-auto p-3.5 font-mono text-[12.5px] leading-relaxed">
        <code>{code}</code>
      </pre>
    </div>
  );
}

const markdownComponents: Components = {
  h1: ({ children }) => <h1 className="mt-5 mb-2.5 text-xl font-semibold tracking-tight first:mt-0">{children}</h1>,
  h2: ({ children }) => <h2 className="mt-5 mb-2 text-lg font-semibold tracking-tight first:mt-0">{children}</h2>,
  h3: ({ children }) => <h3 className="mt-4 mb-1.5 text-base font-semibold tracking-tight first:mt-0">{children}</h3>,
  h4: ({ children }) => <h4 className="mt-4 mb-1.5 text-sm font-semibold tracking-tight first:mt-0">{children}</h4>,
  h5: ({ children }) => <h5 className="mt-3 mb-1 text-sm font-semibold first:mt-0">{children}</h5>,
  h6: ({ children }) => (
    <h6 className="mt-3 mb-1 text-xs font-semibold tracking-wide text-muted-foreground uppercase first:mt-0">
      {children}
    </h6>
  ),
  p: ({ children }) => (
    <p className="my-2.5 leading-relaxed break-words whitespace-pre-wrap first:mt-0 last:mb-0">{children}</p>
  ),
  a: ({ href, children, title }) => (
    <a
      href={href}
      title={title}
      target="_blank"
      rel="noopener noreferrer"
      className="font-medium underline decoration-muted-foreground/50 underline-offset-4 transition-colors hover:decoration-foreground"
    >
      {children}
    </a>
  ),
  ul: ({ children }) => (
    <ul className="my-2.5 list-disc space-y-1 pl-5 marker:text-muted-foreground first:mt-0 last:mb-0">{children}</ul>
  ),
  ol: ({ children }) => (
    <ol className="my-2.5 list-decimal space-y-1 pl-5 marker:text-muted-foreground first:mt-0 last:mb-0">{children}</ol>
  ),
  li: ({ children }) => <li className="leading-relaxed break-words [&>p]:my-1 [&>ul]:my-1 [&>ol]:my-1">{children}</li>,
  blockquote: ({ children }) => (
    <blockquote className="my-3 border-l-2 border-border pl-4 text-muted-foreground italic first:mt-0 last:mb-0">
      {children}
    </blockquote>
  ),
  hr: () => <hr className="my-5 border-border" />,
  strong: ({ children }) => <strong className="font-semibold text-foreground">{children}</strong>,
  em: ({ children }) => <em className="italic">{children}</em>,
  del: ({ children }) => <del className="text-muted-foreground line-through">{children}</del>,
  pre: ({ children }) => {
    const { code, language } = extractCode(children);
    return <CodeBlock code={code} language={language} />;
  },
  code: ({ children }) => (
    <code className="rounded-md border bg-muted/70 px-1.5 py-0.5 font-mono text-[0.85em] break-words text-foreground">
      {children}
    </code>
  ),
  table: ({ children }) => (
    <div className="scrollbar-thin my-4 overflow-x-auto rounded-lg border first:mt-0 last:mb-0">
      <table className="w-full border-collapse text-sm">{children}</table>
    </div>
  ),
  thead: ({ children }) => <thead className="border-b bg-muted/50">{children}</thead>,
  tbody: ({ children }) => <tbody className="[&>tr:last-child]:border-0">{children}</tbody>,
  tr: ({ children }) => <tr className="border-b transition-colors hover:bg-muted/30">{children}</tr>,
  th: ({ children }) => <th className="px-3 py-2 text-left align-top font-medium whitespace-nowrap">{children}</th>,
  td: ({ children }) => <td className="px-3 py-2 align-top [&>p]:my-0">{children}</td>,
  img: ({ src, alt, title }) => (
    // biome-ignore lint/performance/noImgElement: markdown images are arbitrary remote/content URLs
    <img
      src={typeof src === "string" ? src : undefined}
      alt={alt ?? ""}
      title={title}
      loading="lazy"
      className="my-3 max-w-full rounded-lg border"
    />
  ),
  input: ({ checked, disabled, type }) => (
    <input
      type={type}
      checked={checked}
      disabled={disabled}
      readOnly
      className="mr-1.5 translate-y-px accent-foreground"
    />
  ),
};

const REMARK_PLUGINS = [remarkGfm];
/** Minimum interval between Markdown re-parses while text is streaming. */
const STREAM_RENDER_INTERVAL_MS = 120;

const MarkdownBody = React.memo(function MarkdownBody({ text }: { text: string }) {
  return (
    <ReactMarkdown remarkPlugins={REMARK_PLUGINS} components={markdownComponents}>
      {text}
    </ReactMarkdown>
  );
});

export const Markdown = React.memo(function Markdown({
  text,
  streaming = false,
}: {
  text: string;
  streaming?: boolean;
}) {
  const [throttledText, setThrottledText] = React.useState(text);
  const latestTextRef = React.useRef(text);
  latestTextRef.current = text;
  const lastPaintRef = React.useRef(0);
  const timerRef = React.useRef<number | null>(null);

  // While streaming, re-parse Markdown at most every STREAM_RENDER_INTERVAL_MS; the final
  // non-streaming text always renders immediately and exactly.
  React.useEffect(() => {
    if (!streaming) {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      setThrottledText((prev) => (prev === text ? prev : text));
      return;
    }
    if (throttledText === text) return;
    const now = Date.now();
    const elapsed = now - lastPaintRef.current;
    if (elapsed >= STREAM_RENDER_INTERVAL_MS) {
      lastPaintRef.current = now;
      setThrottledText(text);
      return;
    }
    if (timerRef.current === null) {
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        lastPaintRef.current = Date.now();
        setThrottledText(latestTextRef.current);
      }, STREAM_RENDER_INTERVAL_MS - elapsed);
    }
  }, [text, streaming, throttledText]);

  React.useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const displayText = streaming ? throttledText : text;

  return (
    <div className={cn("min-w-0 text-sm text-foreground", streaming && "oxsy-streaming")}>
      <MarkdownBody text={displayText} />
    </div>
  );
});
