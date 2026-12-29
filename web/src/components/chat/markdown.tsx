"use client";

import { Check, Copy, WrapText } from "lucide-react";
import * as React from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { toast } from "sonner";
import { useSmoothReveal } from "@/hooks/use-smooth-reveal";
import { type CodeTokenKind, tokenizeCode } from "@/lib/highlight";
import { cn, copyText } from "@/lib/utils";
import { IconSwap } from "./motion";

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

const TOKEN_CLASS: Record<CodeTokenKind, string | undefined> = {
  text: undefined,
  kw: "text-code-kw",
  str: "text-code-str",
  num: "text-code-num",
  com: "text-code-com",
};

const HighlightedCode = React.memo(function HighlightedCode({ code, language }: { code: string; language: string }) {
  const entries = React.useMemo(() => {
    let offset = 0;
    return tokenizeCode(code, language).map((tok) => {
      const start = offset;
      offset += tok.text.length;
      return { key: start, ...tok };
    });
  }, [code, language]);
  return (
    <>
      {entries.map((tok) => {
        const cls = TOKEN_CLASS[tok.kind];
        return cls ? (
          <span key={tok.key} className={cls}>
            {tok.text}
          </span>
        ) : (
          <React.Fragment key={tok.key}>{tok.text}</React.Fragment>
        );
      })}
    </>
  );
});

function wrapsByDefault(language: string): boolean {
  const lang = language.trim().toLowerCase();
  return lang === "" || ["text", "txt", "plaintext", "plain", "markdown", "md", "log"].includes(lang);
}

function CodeBlock({ code, language }: { code: string; language: string }) {
  const [copied, setCopied] = React.useState(false);
  const [manualWrap, setManualWrap] = React.useState<boolean | null>(null);
  const timerRef = React.useRef<number | null>(null);
  const wrap = manualWrap ?? wrapsByDefault(language);
  const showWrapToggle = code.length > 60 || code.includes("\n");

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
    timerRef.current = window.setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="group/code relative my-[0.85em] rounded-md bg-code-surface first:mt-0 last:mb-0">
      {language ? (
        <div className="px-4 pt-3 pb-1 font-mono text-[11px] text-muted-foreground select-none">{language}</div>
      ) : null}
      <pre
        className={cn(
          "scrollbar-thin overflow-x-auto px-4 pb-4 font-mono text-[12.5px] leading-[1.6]",
          language ? "pt-2" : "pt-4",
          wrap ? "whitespace-pre-wrap [overflow-wrap:anywhere]" : "whitespace-pre",
        )}
      >
        <code className="bg-transparent p-0 font-[inherit] text-[length:inherit] text-foreground/90">
          <HighlightedCode code={code} language={language} />
        </code>
      </pre>
      <div
        className={cn(
          "absolute top-2 right-2 flex items-center gap-1 rounded-md border border-border/50 bg-background/95 p-1 opacity-0 transition-opacity duration-150 ease-out group-focus-within/code:opacity-100 group-hover/code:opacity-100",
          copied && "opacity-100",
        )}
      >
        {showWrapToggle ? (
          <button
            type="button"
            onClick={() => setManualWrap(!wrap)}
            aria-label={wrap ? "关闭自动换行" : "开启自动换行"}
            title={wrap ? "关闭自动换行" : "开启自动换行"}
            className={cn(
              "flex size-control-xs items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground",
              wrap && manualWrap === true && "text-foreground",
            )}
          >
            <WrapText className="size-icon" aria-hidden="true" />
          </button>
        ) : null}
        <button
          type="button"
          onClick={() => void handleCopy()}
          aria-label="复制代码"
          title="复制代码"
          className="flex h-control-xs items-center gap-1 rounded-sm px-2 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
        >
          <IconSwap iconKey={copied ? "check" : "copy"}>
            {copied ? (
              <Check className="size-icon text-soft-green" aria-hidden="true" />
            ) : (
              <Copy className="size-icon" aria-hidden="true" />
            )}
          </IconSwap>
          <span className={cn(copied && "text-soft-green")}>{copied ? "已复制" : "复制"}</span>
        </button>
      </div>
    </div>
  );
}

// --- Streaming word fade (Alma ByWord: per CJK char, per Latin word) ---

const WORD_SPLIT_RE = /[㐀-䶿一-鿿豈-﫿぀-ヿ]|[A-Za-z0-9_]+(?:['’.-][A-Za-z0-9_]+)*|\s+|[^\sA-Za-z0-9_一-鿿㐀-䶿]+/g;

function splitWords(text: string): Array<{ text: string; offset: number }> {
  const out: Array<{ text: string; offset: number }> = [];
  for (const m of text.matchAll(WORD_SPLIT_RE)) {
    if (m[0]) out.push({ text: m[0], offset: m.index });
  }
  return out;
}

const StreamingText = React.memo(function StreamingText({ text }: { text: string }) {
  const segments = React.useMemo(() => splitWords(text), [text]);
  return (
    <>
      {segments.map((seg) => (
        <span key={seg.offset} className="oxsy-word">
          {seg.text}
        </span>
      ))}
    </>
  );
});

const StreamingFadeContext = React.createContext(false);

/** Wrap only plain string children in offset-keyed word spans; keep element children intact. */
function renderMaybeFadingChildren(children: React.ReactNode, fade: boolean): React.ReactNode {
  if (!fade) return children;
  const nodes = React.Children.toArray(children);
  const out: React.ReactNode[] = [];
  let stringOffset = 0;
  for (const child of nodes) {
    if (typeof child === "string") {
      const base = stringOffset;
      out.push(<StreamingText key={`s-${base}`} text={child} />);
      stringOffset += child.length;
    } else {
      out.push(child);
    }
  }
  return out;
}

const pClass = "my-[0.85em] break-words first:mt-0 last:mb-0";
const liClass = "py-[0.1em] pl-1 leading-[1.7] break-words [&>p]:my-1 [&>ul]:my-1 [&>ol]:my-1";

function ProseParagraph({ children }: { children?: React.ReactNode }) {
  const fade = React.useContext(StreamingFadeContext);
  return <p className={pClass}>{renderMaybeFadingChildren(children, fade)}</p>;
}

function ProseListItem({ children }: { children?: React.ReactNode }) {
  const fade = React.useContext(StreamingFadeContext);
  return <li className={liClass}>{renderMaybeFadingChildren(children, fade)}</li>;
}

const markdownComponents: Components = {
  h1: ({ children }) => (
    <h1 className="mt-[1.7em] mb-[0.4em] text-[1.3em] leading-[1.35] font-semibold tracking-tight text-foreground first:mt-0">
      {children}
    </h1>
  ),
  h2: ({ children }) => (
    <h2 className="mt-[1.7em] mb-[0.4em] text-[1.15em] leading-[1.35] font-semibold tracking-tight text-foreground first:mt-0">
      {children}
    </h2>
  ),
  h3: ({ children }) => (
    <h3 className="mt-[1.5em] mb-[0.4em] text-[1.08em] leading-[1.35] font-semibold tracking-tight text-foreground first:mt-0">
      {children}
    </h3>
  ),
  h4: ({ children }) => (
    <h4 className="mt-[1.4em] mb-[0.4em] text-[1.05em] leading-[1.35] font-semibold text-foreground first:mt-0">
      {children}
    </h4>
  ),
  h5: ({ children }) => (
    <h5 className="mt-[1.4em] mb-[0.4em] text-[1.05em] font-semibold text-foreground first:mt-0">{children}</h5>
  ),
  h6: ({ children }) => (
    <h6 className="mt-[1.4em] mb-[0.4em] text-[1.05em] font-semibold text-muted-foreground first:mt-0">{children}</h6>
  ),
  p: ProseParagraph,
  a: ({ href, children, title }) => (
    <a
      href={href}
      title={title}
      target="_blank"
      rel="noopener noreferrer"
      className="font-medium text-foreground underline decoration-foreground/30 underline-offset-4 transition-colors hover:decoration-foreground"
    >
      {children}
    </a>
  ),
  ul: ({ children }) => <ul className="my-[0.85em] list-disc space-y-[0.1em] pl-5 first:mt-0 last:mb-0">{children}</ul>,
  ol: ({ children }) => (
    <ol className="my-[0.85em] list-decimal space-y-[0.1em] pl-5 first:mt-0 last:mb-0">{children}</ol>
  ),
  li: ProseListItem,
  blockquote: ({ children }) => (
    <blockquote className="my-[0.85em] border-l-2 border-muted-foreground/25 pl-4 text-muted-foreground first:mt-0 last:mb-0">
      {children}
    </blockquote>
  ),
  hr: () => <hr className="my-[1.6em] border-border/60" />,
  strong: ({ children }) => <strong className="font-semibold text-foreground">{children}</strong>,
  em: ({ children }) => <em className="italic">{children}</em>,
  del: ({ children }) => <del className="text-muted-foreground line-through">{children}</del>,
  pre: ({ children }) => {
    const { code, language } = extractCode(children);
    return <CodeBlock code={code} language={language} />;
  },
  code: ({ children }) => <code>{children}</code>,
  table: ({ children }) => (
    <div className="scrollbar-thin my-[0.85em] overflow-x-auto first:mt-0 last:mb-0">
      <table className="w-auto min-w-[55%] max-w-full border-collapse text-[14px] leading-[1.55]">{children}</table>
    </div>
  ),
  thead: ({ children }) => <thead className="border-b border-border">{children}</thead>,
  tbody: ({ children }) => <tbody className="[&>tr:last-child]:border-0">{children}</tbody>,
  tr: ({ children }) => <tr className="border-b border-border/50">{children}</tr>,
  th: ({ children }) => (
    <th className="px-3 py-2 text-left align-top text-[13px] font-medium text-muted-foreground">{children}</th>
  ),
  td: ({ children }) => <td className="px-3 py-2 align-top [&>p]:my-0">{children}</td>,
  img: ({ src, alt, title }) => (
    // biome-ignore lint/performance/noImgElement: markdown images are arbitrary remote/content URLs
    <img
      src={typeof src === "string" ? src : undefined}
      alt={alt ?? ""}
      title={title}
      loading="lazy"
      className="my-3 max-w-full rounded-lg border border-border/60"
    />
  ),
  input: ({ checked, disabled, type }) => (
    <input
      type={type}
      checked={checked}
      disabled={disabled}
      readOnly
      className="mr-2 translate-y-px accent-foreground"
    />
  ),
};

const REMARK_PLUGINS = [remarkGfm];

/**
 * Display-only completion for a single unclosed single-backtick code span while streaming.
 *
 * - Fences follow CommonMark: up to 3 leading spaces; a closing fence must use the same marker
 *   character, length >= opening fence length, and contain only spaces/tabs after it.
 *   When inside an open fence at the end of input, returns text untouched (never touches code).
 * - Inline backtick runs are paired by exact delimiter length (CommonMark code span rule).
 *   Only when exactly ONE unpaired backtick run remains on the last line, and it is a single
 *   unescaped backtick with at least one character after it, do we append a closing backtick.
 *   Balanced text (including double-backtick spans with inner single backticks) is unchanged.
 */
export function closeOpenInlineCodeForStream(text: string): string {
  const bt = "`";
  if (!text.includes(bt)) return text;

  let inFence = false;
  let fenceChar = "";
  let fenceLen = 0;
  const lines = text.split("\n");
  for (const line of lines) {
    const m = /^( {0,3})(`{3,}|~{3,})(.*)$/.exec(line);
    if (!m) continue;
    const run = m[2];
    const rest = m[3];
    if (!inFence) {
      // Backtick fence info strings must not contain backticks (CommonMark).
      if (run[0] === "`" && rest.includes("`")) continue;
      inFence = true;
      fenceChar = run[0];
      fenceLen = run.length;
    } else if (run[0] === fenceChar && run.length >= fenceLen && rest.trim() === "") {
      inFence = false;
      fenceChar = "";
      fenceLen = 0;
    }
  }
  if (inFence) return text;

  const lastLine = lines[lines.length - 1];
  const runs: Array<{ len: number; start: number }> = [];
  const runRe = /`+/g;
  let rm: RegExpExecArray | null = runRe.exec(lastLine);
  while (rm !== null) {
    if (runs.length > 120) return text; // bound O(k^2) pairing work on adversarial lines
    const start = rm.index;
    // Skip runs immediately preceded by an odd number of backslashes (escaped backticks).
    let slashes = 0;
    for (let k = start - 1; k >= 0 && lastLine[k] === "\\"; k -= 1) slashes += 1;
    if (slashes % 2 === 0) runs.push({ len: rm[0].length, start });
    rm = runRe.exec(lastLine);
  }

  // CommonMark code-span scan: a matched [i, j] span consumes everything between i and j
  // (runs inside are literal content, never openers). Unclosed openers become literal and we
  // continue trying later runs; only report runs still unpaired at the end of that scan.
  const unpaired: Array<{ len: number; start: number }> = [];
  let i = 0;
  while (i < runs.length) {
    let j = i + 1;
    while (j < runs.length && runs[j].len !== runs[i].len) j += 1;
    if (j < runs.length) {
      i = j + 1;
    } else {
      unpaired.push(runs[i]);
      i += 1;
    }
  }

  if (unpaired.length === 1 && unpaired[0].len === 1) {
    const u = unpaired[0];
    if (u.start + u.len < lastLine.length) return `${text}${bt}`;
  }
  return text;
}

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
  const smoothText = useSmoothReveal(text, streaming);
  const displayText = React.useMemo(
    () => (streaming ? closeOpenInlineCodeForStream(smoothText) : text),
    [streaming, smoothText, text],
  );
  // Latch reveal class once a stream starts on this instance: never remove mid-instance,
  // so already-mounted blocks never replay their entrance animation on later toggles.
  const [revealEnabled, setRevealEnabled] = React.useState(false);
  React.useEffect(() => {
    if (streaming) setRevealEnabled(true);
  }, [streaming]);

  return (
    <StreamingFadeContext.Provider value={streaming}>
      <div className={cn("chat-prose min-w-0", revealEnabled && "oxsy-streaming")}>
        <MarkdownBody text={displayText} />
      </div>
    </StreamingFadeContext.Provider>
  );
});
