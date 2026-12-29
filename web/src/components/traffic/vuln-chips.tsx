"use client";

import { cn } from "@/lib/utils";
import { type VulnRecord, vulnChipLabel, vulnChipTitle, vulnVerdictBadgeClass } from "@/lib/vulns";

export interface VulnChipsProps {
  entryId: number;
  vulns?: VulnRecord[];
  /** Maximum chips shown before collapsing the rest into `+N`. */
  max?: number;
  testIdPrefix?: string;
  className?: string;
}

/**
 * Compact inline chips for annotations linked to a traffic entry.
 * Plain spans so clicks still bubble to the row (selecting the traffic detail).
 */
export function VulnChips({ entryId, vulns, max = 2, testIdPrefix = "traffic-vuln-chip", className }: VulnChipsProps) {
  if (!vulns || vulns.length === 0) return null;
  const shown = vulns.slice(0, Math.max(1, max));
  const rest = vulns.slice(shown.length);
  const restTitle = rest.map((v) => `${vulnChipLabel(v)}${v.note ? ` — ${v.note}` : ""}`).join("\n");

  return (
    <span className={cn("inline-flex min-w-0 shrink-0 items-center gap-1", className)}>
      {shown.map((vuln) => (
        <span
          key={vuln.id}
          data-testid={`${testIdPrefix}-${entryId}-${vuln.category}-${vuln.id}`}
          title={vulnChipTitle(vuln)}
          className={cn(
            "inline-flex max-w-[120px] shrink-0 items-center rounded-xs border px-1 py-1 text-[10px] leading-none font-medium whitespace-nowrap",
            vulnVerdictBadgeClass(vuln.verdict),
          )}
        >
          <span className="truncate">{vulnChipLabel(vuln)}</span>
        </span>
      ))}
      {rest.length > 0 ? (
        <span
          className="inline-flex shrink-0 items-center rounded-xs border border-border bg-muted/50 px-1 py-1 text-[10px] leading-none font-medium text-muted-foreground"
          title={restTitle || undefined}
          data-testid={`${testIdPrefix}-more-${entryId}`}
        >
          +{rest.length}
        </span>
      ) : null}
    </span>
  );
}
