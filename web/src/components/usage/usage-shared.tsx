"use client";

import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { Badge } from "@/components/ui/badge";
import { formatTokens, shortModelName } from "@/lib/format";
import { findProjectById, projectColorHex } from "@/lib/projects";
import {
  formatInteger,
  formatShare,
  isFallbackModel,
  sharePercent,
  shortUsageId,
  usageChatHref,
  usageSourceBadgeClass,
  usageSourceLabel,
} from "@/lib/usage";
import { cn } from "@/lib/utils";

/** Chinese source badge with a per-source accent colour. */
export function UsageSourceBadge({ source, className }: { source: string | null | undefined; className?: string }) {
  return (
    <Badge
      variant="outline"
      className={cn("h-5 rounded-md px-1.5 text-[11px] font-normal", usageSourceBadgeClass(source), className)}
      title={source ?? undefined}
    >
      {usageSourceLabel(source)}
    </Badge>
  );
}

/** Project chip: current store/filters name first, snapshot name as fallback when deleted. */
export function UsageProjectLabel({
  projectId,
  projectName,
  projectExists,
  className,
}: {
  projectId: string | null | undefined;
  projectName?: string | null;
  /** Backend hint: false when the project was deleted (no link, show a deleted marker). */
  projectExists?: boolean;
  className?: string;
}) {
  const { projects } = useAppStore();
  if (!projectId) {
    return (
      <Badge
        variant="outline"
        className={cn(
          "gap-1 border-dashed border-border/80 bg-background/60 px-2 font-normal text-muted-foreground",
          className,
        )}
        title="未归属任何项目"
      >
        <span className="size-2 shrink-0 rounded-full bg-muted-foreground/40" aria-hidden="true" />
        未归属
      </Badge>
    );
  }
  const known = findProjectById(projects, projectId);
  // Never let a stale snapshot override the live project name from the store / filters.
  const name = known?.name || (projectName ?? "").trim() || "未知项目";
  const color = known ? projectColorHex(known.color) : "#64748b";
  // Backend `project_exists` wins; when an older backend omits it, a loaded project store that
  // no longer contains this id is a reliable fallback (deleted project → no dead link).
  const resolvedExists = projectExists ?? (projects.length > 0 ? Boolean(known) : undefined);
  if (resolvedExists === false) {
    return (
      <span
        className={cn(
          "inline-flex min-w-0 max-w-[200px] items-center gap-1.5 text-xs text-muted-foreground",
          className,
        )}
        title={`${name}（项目已删除） · ${projectId}`}
        data-testid="usage-project-deleted"
      >
        <span className="size-2 shrink-0 rounded-full" style={{ backgroundColor: color }} aria-hidden="true" />
        <span className="truncate">{name}</span>
        <Badge
          variant="outline"
          className="h-4 shrink-0 rounded-md border-dashed px-1.5 text-[10px] font-normal text-muted-foreground"
        >
          已删除
        </Badge>
      </span>
    );
  }
  return (
    <AppLink
      href={`/projects/?project=${encodeURIComponent(projectId)}`}
      className={cn(
        "group inline-flex min-w-0 max-w-[200px] items-center gap-1.5 rounded-sm text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
        className,
      )}
      title={`${name}${known ? "" : "（项目已删除）"} · ${projectId}（点击前往项目管理）`}
    >
      <span className="size-2 shrink-0 rounded-full" style={{ backgroundColor: color }} aria-hidden="true" />
      <span className="truncate group-hover:underline group-hover:decoration-dotted group-hover:underline-offset-4">
        {name}
      </span>
    </AppLink>
  );
}

/** Model id cell: short name on top, full id (+ provider) underneath, fallback marker. */
export function UsageModelCell({
  model,
  requestedModel,
  provider,
}: {
  model: string;
  requestedModel?: string | null;
  provider?: string | null;
}) {
  const short = shortModelName(model) || model;
  const requested = (requestedModel ?? "").trim();
  const isFallback = isFallbackModel({ model, requested_model: requestedModel ?? null, provider: provider ?? null });
  const sub = provider ? `${model} · ${provider}` : model;
  return (
    <div className="min-w-0 max-w-[260px] space-y-0.5">
      <div className="flex items-center gap-1.5">
        <span className="truncate text-[13px]" title={model}>
          {short}
        </span>
        {isFallback ? (
          <Badge
            variant="outline"
            className="h-4 shrink-0 rounded-md border-amber-500/30 bg-amber-500/10 px-1.5 text-[10px] font-normal text-amber-700 dark:text-amber-300"
            title={`请求模型：${requested}`}
          >
            fallback
          </Badge>
        ) : null}
      </div>
      <div className="truncate font-mono text-[10px] text-muted-foreground" title={sub}>
        {model}
        {provider ? <span className="text-muted-foreground/70"> · {provider}</span> : null}
      </div>
    </div>
  );
}

/** Comma-separated list of short model badges (top models per project/session/agent). */
export function UsageModelList({ models, max = 2 }: { models: string[]; max?: number }) {
  if (models.length === 0) return <span className="text-muted-foreground">—</span>;
  const shown = models.slice(0, max);
  const rest = models.slice(max);
  return (
    <div className="flex max-w-[220px] flex-wrap items-center gap-1" title={models.join("\n")}>
      {shown.map((model) => (
        <Badge
          key={model}
          variant="outline"
          className="max-w-[120px] truncate rounded-md px-1.5 font-mono text-[10px] font-normal text-muted-foreground"
          title={model}
        >
          {shortModelName(model) || model}
        </Badge>
      ))}
      {rest.length > 0 ? (
        <Badge variant="outline" className="rounded-md px-1.5 text-[10px] font-normal text-muted-foreground">
          +{rest.length}
        </Badge>
      ) : null}
    </div>
  );
}

/** Token number with compact display and exact value in the tooltip. */
export function UsageTokenValue({ value }: { value: number }) {
  return (
    <span title={`${formatInteger(value)} tokens`} className="tabular-nums">
      {formatTokens(value)}
    </span>
  );
}

/** Horizontal share bar with a 1-decimal percentage label. */
export function UsageShareMeter({ value, total }: { value: number; total: number }) {
  const pct = sharePercent(value, total);
  return (
    <div className="flex min-w-[104px] items-center gap-2">
      <div className="h-1.5 w-16 shrink-0 overflow-hidden rounded-full bg-muted">
        <div className="h-full rounded-full bg-primary/80 transition-[width]" style={{ width: `${pct.toFixed(2)}%` }} />
      </div>
      <span className="w-11 text-right text-[11px] tabular-nums text-muted-foreground">
        {formatShare(value, total)}
      </span>
    </div>
  );
}

/** Session title: links to `/chat/?project=<pid>&session=<sid>`, or plain text + deleted marker. */
export function UsageSessionLink({
  sessionId,
  sessionTitle,
  projectId,
  sessionExists,
  showId = false,
}: {
  sessionId: string | null | undefined;
  sessionTitle?: string | null;
  projectId?: string | null;
  /** Backend hint: false when the session was deleted (no link, show a deleted marker). */
  sessionExists?: boolean;
  showId?: boolean;
}) {
  const id = (sessionId ?? "").trim();
  if (!id) return <span className="text-muted-foreground">—</span>;
  const title = (sessionTitle ?? "").trim() || `会话 ${shortUsageId(id, 8)}`;
  if (sessionExists === false) {
    return (
      <div
        className="min-w-0 max-w-[220px]"
        title={`会话已删除：${title}（${id}）`}
        data-testid="usage-session-deleted"
      >
        <span className="flex min-w-0 items-center gap-1.5">
          <span className="block truncate text-[13px] text-muted-foreground">{title}</span>
          <Badge
            variant="outline"
            className="h-4 shrink-0 rounded-md border-dashed px-1.5 text-[10px] font-normal text-muted-foreground"
          >
            已删除
          </Badge>
        </span>
        {showId ? (
          <span className="block truncate font-mono text-[10px] text-muted-foreground">{shortUsageId(id, 12)}</span>
        ) : null}
      </div>
    );
  }
  return (
    <AppLink
      href={usageChatHref(projectId, id)}
      title={`打开会话：${title}（${id}）`}
      className="group block max-w-[220px] min-w-0 rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
    >
      <span className="block truncate text-[13px] text-foreground group-hover:underline group-hover:decoration-dotted group-hover:underline-offset-4">
        {title}
      </span>
      {showId ? (
        <span className="block truncate font-mono text-[10px] text-muted-foreground">{shortUsageId(id, 12)}</span>
      ) : null}
    </AppLink>
  );
}

/** Agent id + type cell (`main` gets a 主 Agent badge). */
export function UsageAgentCell({
  agentId,
  agentType,
}: {
  agentId: string | null | undefined;
  agentType: string | null | undefined;
}) {
  const id = (agentId ?? "").trim();
  const type = (agentType ?? "").trim();
  if (!id)
    return type ? (
      <span className="truncate text-xs text-muted-foreground">{type}</span>
    ) : (
      <span className="text-muted-foreground">—</span>
    );
  const isMain = id === "main";
  return (
    <div className="min-w-0 max-w-[160px] space-y-0.5">
      <div className="flex items-center gap-1.5">
        {isMain ? (
          <Badge
            variant="outline"
            className="h-4 shrink-0 rounded-md border-blue-500/25 bg-blue-500/10 px-1.5 text-[10px] font-normal text-blue-700 dark:text-blue-300"
          >
            主 Agent
          </Badge>
        ) : null}
        <span className="truncate font-mono text-[11px]" title={id}>
          {shortUsageId(id, 14)}
        </span>
      </div>
      {type ? (
        <span className="block truncate text-[10px] text-muted-foreground" title={type}>
          {type}
        </span>
      ) : null}
    </div>
  );
}
