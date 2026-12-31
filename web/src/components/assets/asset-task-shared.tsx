"use client";

import { CircleAlert } from "lucide-react";
import type * as React from "react";
import type { AssetCollectTask, AssetTaskKind, AssetTaskScope } from "@/lib/assets";
import { cn } from "@/lib/utils";

export interface StartedAssetTask {
  kind: AssetTaskKind;
  task: AssetCollectTask;
  target: string;
  note: string;
  /** Explicit ownership scope (defaults to the page's current scope). */
  scope?: AssetTaskScope;
}

export const TASK_PILL_CLASS =
  "inline-flex h-control-xs items-center rounded-full border px-2 text-[11px] transition-colors disabled:pointer-events-none disabled:opacity-60";
const TASK_PILL_ON = "border-foreground/25 bg-accent font-medium text-foreground";
const TASK_PILL_OFF = "border-border/70 text-muted-foreground hover:bg-accent/50 hover:text-foreground";

export function TaskPill({
  active,
  disabled = false,
  title,
  onClick,
  children,
  testId,
}: {
  active: boolean;
  disabled?: boolean;
  title?: string;
  onClick: () => void;
  children: React.ReactNode;
  testId?: string;
}) {
  return (
    <button
      type="button"
      aria-pressed={active}
      title={title}
      disabled={disabled}
      onClick={onClick}
      data-testid={testId}
      className={cn(TASK_PILL_CLASS, active ? TASK_PILL_ON : TASK_PILL_OFF)}
    >
      {children}
    </button>
  );
}

export function TaskFormError({ children, testId }: { children: React.ReactNode; testId?: string }) {
  return (
    <p
      className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] leading-relaxed text-destructive"
      role="alert"
      data-testid={testId}
    >
      <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
      <span className="min-w-0 break-words">{children}</span>
    </p>
  );
}

/** Split a comma / Chinese comma / whitespace separated list, dropping blanks. */
export function splitTokenList(raw: string): string[] {
  return raw
    .split(/[\s,，]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function dedupeTokens(items: string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    if (seen.has(item)) continue;
    seen.add(item);
    out.push(item);
  }
  return out;
}

/** Parse a strict decimal integer string (no signs / decimals / exponents). */
export function parseStrictInt(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) ? value : null;
}

export function rangeError(label: string, min: number, max?: number): string {
  return typeof max === "number" ? `${label}需为 ${min} 到 ${max} 的整数` : `${label}需为不小于 ${min} 的整数`;
}
