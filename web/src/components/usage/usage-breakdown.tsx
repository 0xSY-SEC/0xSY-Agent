"use client";

import * as React from "react";
import { useAppStore } from "@/components/app-store";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatDateTime, formatRelativeTime } from "@/lib/format";
import { formatInteger, type UsageOverview } from "@/lib/usage";
import { cn } from "@/lib/utils";
import {
  UsageAgentCell,
  UsageModelCell,
  UsageModelList,
  UsageProjectLabel,
  UsageSessionLink,
  UsageShareMeter,
  UsageSourceBadge,
  UsageTokenValue,
} from "./usage-shared";

type BreakdownTab = "model" | "project" | "session" | "agent" | "source";

const TAB_ORDER: BreakdownTab[] = ["model", "project", "session", "agent", "source"];

const TAB_LABELS: Record<BreakdownTab, string> = {
  model: "按模型",
  project: "按项目",
  session: "按会话",
  agent: "按 Agent",
  source: "按来源",
};

const HEAD_CLASS = "h-8 px-3 text-[11px] font-medium text-muted-foreground";
const HEAD_RIGHT_CLASS = "h-8 px-3 text-right text-[11px] font-medium text-muted-foreground";
const CELL_CLASS = "px-3 py-2.5 text-xs";
const CELL_RIGHT_CLASS = "px-3 py-2.5 text-right text-xs tabular-nums";

function ProviderBadge({ provider }: { provider: string }) {
  if (!provider) return <span className="text-muted-foreground">—</span>;
  return (
    <Badge variant="outline" className="h-5 rounded-md px-1.5 font-mono text-[10px] font-normal text-muted-foreground">
      {provider}
    </Badge>
  );
}

function LastActiveCell({ ts }: { ts: number }) {
  if (!ts) return <TableCell className={cn(CELL_CLASS, "text-muted-foreground")}>—</TableCell>;
  return (
    <TableCell className={cn(CELL_CLASS, "text-muted-foreground")} title={formatDateTime(ts)}>
      {formatRelativeTime(ts)}
    </TableCell>
  );
}

function TokenCell({ value, strong = false }: { value: number; strong?: boolean }) {
  return (
    <TableCell className={cn(CELL_RIGHT_CLASS, strong && "font-medium text-foreground")}>
      <UsageTokenValue value={value} />
    </TableCell>
  );
}

const TOP_GROUP_LIMIT = 100;

export function UsageBreakdown({
  overview,
  loading,
  projectNames,
  sessionTitles,
}: {
  overview: UsageOverview | null;
  loading: boolean;
  /** Current project names (store / filters); overview row names are only a fallback. */
  projectNames?: ReadonlyMap<string, string>;
  /** Current session titles (store); overview row titles are only a fallback. */
  sessionTitles?: ReadonlyMap<string, string>;
}) {
  const { projects } = useAppStore();
  const [tab, setTab] = React.useState<BreakdownTab>("model");

  const projectNameMap = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const project of projects) {
      if (project.id && project.name) map.set(project.id, project.name);
    }
    for (const [id, name] of projectNames ?? []) {
      if (id && name && !map.has(id)) map.set(id, name);
    }
    for (const row of overview?.by_project ?? []) {
      if (row.project_id && row.project_name && !map.has(row.project_id)) {
        map.set(row.project_id, row.project_name);
      }
    }
    return map;
  }, [projects, projectNames, overview]);

  const sessionTitleMap = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const [id, title] of sessionTitles ?? []) {
      if (id && title && !map.has(id)) map.set(id, title);
    }
    for (const row of overview?.by_session ?? []) {
      if (row.session_id && row.session_title && !map.has(row.session_id)) {
        map.set(row.session_id, row.session_title);
      }
    }
    return map;
  }, [sessionTitles, overview]);

  const totalTokens = overview?.totals.total_tokens ?? 0;

  const counts: Record<BreakdownTab, number> = {
    model: overview?.by_model.length ?? 0,
    project: overview?.by_project.length ?? 0,
    session: overview?.by_session.length ?? 0,
    agent: overview?.by_agent.length ?? 0,
    source: overview?.by_source.length ?? 0,
  };

  // Tab badges show the true group total when the backend reports it (rows may be capped at Top 100).
  const tabCounts: Record<BreakdownTab, number> = {
    ...counts,
    session: Math.max(counts.session, overview?.by_session_total ?? 0),
    agent: Math.max(counts.agent, overview?.by_agent_total ?? 0),
  };

  const truncatedInfo =
    tab === "session"
      ? { shown: counts.session, total: overview?.by_session_total }
      : tab === "agent"
        ? { shown: counts.agent, total: overview?.by_agent_total }
        : null;
  const isTopTruncated = Boolean(
    truncatedInfo && (truncatedInfo.shown >= TOP_GROUP_LIMIT || (truncatedInfo.total ?? 0) > truncatedInfo.shown),
  );

  const empty = !overview || counts[tab] === 0;

  const renderModelTable = () => {
    const rows = overview?.by_model ?? [];
    return (
      <Table>
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className={HEAD_CLASS}>模型</TableHead>
            <TableHead className={HEAD_CLASS}>Provider</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>调用</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>输入</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>输出</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>缓存读</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>缓存写</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>总 Token</TableHead>
            <TableHead className={HEAD_CLASS}>占比</TableHead>
            <TableHead className={HEAD_CLASS}>最后活跃</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row) => {
            const rowKey = `${row.model}::${row.provider}`;
            return (
              <TableRow key={rowKey} data-testid={`usage-model-row-${rowKey}`}>
                <TableCell className={CELL_CLASS}>
                  <UsageModelCell model={row.model} provider={row.provider} />
                </TableCell>
                <TableCell className={CELL_CLASS}>
                  <ProviderBadge provider={row.provider} />
                </TableCell>
                <TableCell className={CELL_RIGHT_CLASS}>{formatInteger(row.calls)}</TableCell>
                <TokenCell value={row.input_tokens} />
                <TokenCell value={row.output_tokens} />
                <TokenCell value={row.cache_read_input_tokens} />
                <TokenCell value={row.cache_creation_input_tokens} />
                <TokenCell value={row.total_tokens} strong />
                <TableCell className={CELL_CLASS}>
                  <UsageShareMeter value={row.total_tokens} total={totalTokens} />
                </TableCell>
                <LastActiveCell ts={row.last_ts_ms} />
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    );
  };

  const renderProjectTable = () => {
    const rows = overview?.by_project ?? [];
    return (
      <Table>
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className={HEAD_CLASS}>项目</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>调用</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>输入</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>输出</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>缓存读</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>缓存写</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>总 Token</TableHead>
            <TableHead className={HEAD_CLASS}>占比</TableHead>
            <TableHead className={HEAD_CLASS}>最后活跃</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row) => (
            <TableRow
              key={row.project_id ?? "unassigned"}
              data-testid={`usage-project-row-${row.project_id ?? "unassigned"}`}
            >
              <TableCell className={CELL_CLASS}>
                <UsageProjectLabel
                  projectId={row.project_id}
                  projectName={row.project_id ? (projectNameMap.get(row.project_id) ?? row.project_name) : ""}
                  projectExists={row.project_exists}
                />
              </TableCell>
              <TableCell className={CELL_RIGHT_CLASS}>{formatInteger(row.calls)}</TableCell>
              <TokenCell value={row.input_tokens} />
              <TokenCell value={row.output_tokens} />
              <TokenCell value={row.cache_read_input_tokens} />
              <TokenCell value={row.cache_creation_input_tokens} />
              <TokenCell value={row.total_tokens} strong />
              <TableCell className={CELL_CLASS}>
                <UsageShareMeter value={row.total_tokens} total={totalTokens} />
              </TableCell>
              <LastActiveCell ts={row.last_ts_ms} />
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  };

  const renderSessionTable = () => {
    const rows = overview?.by_session ?? [];
    return (
      <Table>
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className={HEAD_CLASS}>会话</TableHead>
            <TableHead className={HEAD_CLASS}>项目</TableHead>
            <TableHead className={HEAD_CLASS}>模型</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>调用</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>总 Token</TableHead>
            <TableHead className={HEAD_CLASS}>占比</TableHead>
            <TableHead className={HEAD_CLASS}>最后时间</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row) => (
            <TableRow
              key={row.session_id ?? "no-session"}
              data-testid={`usage-session-row-${row.session_id ?? "none"}`}
            >
              <TableCell className={CELL_CLASS}>
                <UsageSessionLink
                  sessionId={row.session_id}
                  sessionTitle={
                    row.session_id ? (sessionTitleMap.get(row.session_id) ?? row.session_title) : row.session_title
                  }
                  projectId={row.project_id}
                  sessionExists={row.session_exists}
                  showId
                />
              </TableCell>
              <TableCell className={CELL_CLASS}>
                <UsageProjectLabel
                  projectId={row.project_id}
                  projectName={row.project_id ? (projectNameMap.get(row.project_id) ?? "") : ""}
                  projectExists={row.project_exists}
                />
              </TableCell>
              <TableCell className={CELL_CLASS}>
                <UsageModelList models={row.models} />
              </TableCell>
              <TableCell className={CELL_RIGHT_CLASS}>{formatInteger(row.calls)}</TableCell>
              <TokenCell value={row.total_tokens} strong />
              <TableCell className={CELL_CLASS}>
                <UsageShareMeter value={row.total_tokens} total={totalTokens} />
              </TableCell>
              <LastActiveCell ts={row.last_ts_ms} />
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  };

  const renderAgentTable = () => {
    const rows = overview?.by_agent ?? [];
    return (
      <Table>
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className={HEAD_CLASS}>Agent</TableHead>
            <TableHead className={HEAD_CLASS}>所属会话</TableHead>
            <TableHead className={HEAD_CLASS}>项目</TableHead>
            <TableHead className={HEAD_CLASS}>模型</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>调用</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>总 Token</TableHead>
            <TableHead className={HEAD_CLASS}>占比</TableHead>
            <TableHead className={HEAD_CLASS}>最后活跃</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row) => (
            <TableRow
              key={`${row.agent_id}|${row.agent_type}|${row.session_id ?? ""}|${row.project_id ?? ""}`}
              data-testid={`usage-agent-row-${row.agent_id}`}
            >
              <TableCell className={CELL_CLASS}>
                <UsageAgentCell agentId={row.agent_id} agentType={row.agent_type} />
              </TableCell>
              <TableCell className={CELL_CLASS}>
                <UsageSessionLink
                  sessionId={row.session_id}
                  sessionTitle={row.session_id ? (sessionTitleMap.get(row.session_id) ?? "") : ""}
                  projectId={row.project_id}
                  sessionExists={row.session_exists}
                />
              </TableCell>
              <TableCell className={CELL_CLASS}>
                <UsageProjectLabel
                  projectId={row.project_id}
                  projectName={row.project_id ? (projectNameMap.get(row.project_id) ?? "") : ""}
                  projectExists={row.project_exists}
                />
              </TableCell>
              <TableCell className={CELL_CLASS}>
                <UsageModelList models={row.models} />
              </TableCell>
              <TableCell className={CELL_RIGHT_CLASS}>{formatInteger(row.calls)}</TableCell>
              <TokenCell value={row.total_tokens} strong />
              <TableCell className={CELL_CLASS}>
                <UsageShareMeter value={row.total_tokens} total={totalTokens} />
              </TableCell>
              <LastActiveCell ts={row.last_ts_ms} />
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  };

  const renderSourceTable = () => {
    const rows = overview?.by_source ?? [];
    return (
      <Table>
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className={HEAD_CLASS}>来源</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>调用</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>输入</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>输出</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>缓存读</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>缓存写</TableHead>
            <TableHead className={HEAD_RIGHT_CLASS}>总 Token</TableHead>
            <TableHead className={HEAD_CLASS}>占比</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row) => (
            <TableRow key={row.source} data-testid={`usage-source-row-${row.source}`}>
              <TableCell className={CELL_CLASS}>
                <UsageSourceBadge source={row.source} />
              </TableCell>
              <TableCell className={CELL_RIGHT_CLASS}>{formatInteger(row.calls)}</TableCell>
              <TokenCell value={row.input_tokens} />
              <TokenCell value={row.output_tokens} />
              <TokenCell value={row.cache_read_input_tokens} />
              <TokenCell value={row.cache_creation_input_tokens} />
              <TokenCell value={row.total_tokens} strong />
              <TableCell className={CELL_CLASS}>
                <UsageShareMeter value={row.total_tokens} total={totalTokens} />
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  };

  const renderTable = () => {
    switch (tab) {
      case "model":
        return renderModelTable();
      case "project":
        return renderProjectTable();
      case "session":
        return renderSessionTable();
      case "agent":
        return renderAgentTable();
      default:
        return renderSourceTable();
    }
  };

  return (
    <Card className="gap-0 overflow-hidden py-0 shadow-xs" data-testid="usage-breakdown-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold">维度拆解</h2>
          <div
            role="tablist"
            aria-label="用量维度"
            className="inline-flex min-w-0 flex-wrap items-center rounded-lg border bg-muted/40 p-0.5"
          >
            {TAB_ORDER.map((key) => {
              const selected = tab === key;
              return (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setTab(key)}
                  data-testid={`usage-tab-${key}`}
                  className={cn(
                    "inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                    selected
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {TAB_LABELS[key]}
                  <span
                    className="text-[10px] tabular-nums text-muted-foreground"
                    title={
                      (key === "session" || key === "agent") && tabCounts[key] > counts[key]
                        ? `共 ${tabCounts[key]} 条，仅显示 Top ${TOP_GROUP_LIMIT}`
                        : undefined
                    }
                  >
                    {tabCounts[key]}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
        {isTopTruncated && truncatedInfo ? (
          <span className="text-[11px] text-muted-foreground" data-testid="usage-breakdown-top-limit">
            仅显示 Top {TOP_GROUP_LIMIT}
            {typeof truncatedInfo.total === "number" && truncatedInfo.total > truncatedInfo.shown
              ? ` · 共 ${formatInteger(truncatedInfo.total)} 条`
              : ""}
            ，完整明细见下方调用明细
          </span>
        ) : (
          <span className="text-[11px] text-muted-foreground">按 Token 消耗降序</span>
        )}
      </div>

      {loading ? (
        <div className="p-4">
          <Skeleton className="h-64 w-full" />
        </div>
      ) : empty ? (
        <div className="flex h-40 items-center justify-center text-xs text-muted-foreground">
          当前筛选条件下暂无数据
        </div>
      ) : (
        <div role="tabpanel" aria-label={TAB_LABELS[tab]}>
          {renderTable()}
        </div>
      )}
    </Card>
  );
}
