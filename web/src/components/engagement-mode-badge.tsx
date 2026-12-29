import { Badge } from "@/components/ui/badge";
import {
  engagementModeBadgeClass,
  engagementModeDescription,
  engagementModeLabel,
  engagementModeShortLabel,
  normalizeEngagementMode,
} from "@/lib/engagement";
import type { EngagementMode } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Compact session engagement mode chip (red-team / SRC), with a descriptive tooltip. */
export function EngagementModeBadge({
  mode,
  short = false,
  className,
}: {
  mode: EngagementMode | string | null | undefined;
  short?: boolean;
  className?: string;
}) {
  const normalized = normalizeEngagementMode(mode);
  return (
    <Badge
      variant="outline"
      className={cn(
        "h-control-xs gap-1 rounded-full px-2 text-[10px] font-normal",
        engagementModeBadgeClass(normalized),
        className,
      )}
      title={`${engagementModeLabel(normalized)}：${engagementModeDescription(normalized)}`}
      data-testid="engagement-mode-badge"
      data-mode={normalized}
    >
      {short ? engagementModeShortLabel(normalized) : engagementModeLabel(normalized)}
    </Badge>
  );
}
