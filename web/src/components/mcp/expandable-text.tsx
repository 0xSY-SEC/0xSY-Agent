"use client";

import { ChevronDown, ChevronUp } from "lucide-react";
import * as React from "react";
import { cn } from "@/lib/utils";

interface ExpandableTextProps {
  text: string;
  className?: string;
  lines?: 1 | 2;
}

/** Single/dual-line clamped text with an explicit expand/collapse toggle. */
export function ExpandableText({ text, className, lines = 1 }: ExpandableTextProps) {
  const [expanded, setExpanded] = React.useState(false);
  const clampClass = lines === 2 ? "line-clamp-2" : "line-clamp-1";

  return (
    <div className="flex min-w-0 items-start gap-1">
      <div className={cn("min-w-0 flex-1 break-all", !expanded && clampClass, className)}>{text}</div>
      <button
        type="button"
        onClick={() => setExpanded((value) => !value)}
        aria-expanded={expanded}
        aria-label={expanded ? "收起" : "展开"}
        title={expanded ? "收起" : "展开"}
        className="relative flex size-control-xs shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors after:absolute after:-inset-1 after:content-[''] hover:bg-accent hover:text-foreground"
      >
        {expanded ? <ChevronUp className="size-icon" /> : <ChevronDown className="size-icon" />}
      </button>
    </div>
  );
}
