"use client";

import { ExternalLink } from "lucide-react";
import * as React from "react";
import { extractToolScreenshots } from "@/lib/browser";
import { cn } from "@/lib/utils";

/**
 * Compact screenshot thumbnail strip shown right below a tool card header (even when the
 * card is collapsed). Clicking a thumbnail opens the full image in a new tab; broken/404
 * images hide themselves gracefully.
 */
export function ToolScreenshotStrip({ content, nested = false }: { content?: string | null; nested?: boolean }) {
  const urls = React.useMemo(() => extractToolScreenshots(content), [content]);
  const [failedUrls, setFailedUrls] = React.useState<string[]>([]);

  if (urls.length === 0) return null;
  const failed = new Set(failedUrls);
  const visible = urls.filter((url) => !failed.has(url));
  if (visible.length === 0) return null;

  const markFailed = (url: string) => {
    setFailedUrls((prev) => (prev.includes(url) ? prev : [...prev, url]));
  };

  return (
    <div
      className={cn(
        "flex flex-wrap items-start gap-2 border-t border-border/60 bg-muted/10",
        nested ? "px-2.5 py-2" : "px-3 py-2.5",
      )}
      data-testid="tool-screenshots"
    >
      {visible.map((url) => (
        <a
          key={url}
          href={url}
          target="_blank"
          rel="noopener noreferrer"
          title={`在新标签页查看截图：${url}`}
          data-testid="tool-screenshot-link"
          className="group/shot relative inline-block max-w-full rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {/* biome-ignore lint/performance/noImgElement: dynamic same-origin tool screenshot files */}
          <img
            src={url}
            alt="浏览器截图"
            onError={() => markFailed(url)}
            className={cn(
              "max-h-40 w-auto max-w-full rounded-lg border bg-background object-contain transition-opacity group-hover/shot:opacity-90",
              nested ? "max-w-[200px]" : "max-w-[320px]",
            )}
          />
          <span className="pointer-events-none absolute top-1.5 right-1.5 inline-flex size-5 items-center justify-center rounded-md bg-background/85 text-muted-foreground opacity-0 shadow-xs transition-opacity group-hover/shot:opacity-100">
            <ExternalLink className="size-3" />
          </span>
        </a>
      ))}
    </div>
  );
}
