"use client";

import { CircleAlert, Loader2, RefreshCw } from "lucide-react";
import * as React from "react";
import { useAppStore } from "@/components/app-store";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api";
import {
  type AssetRecord,
  assetDisplayValue,
  formatAssetAttribute,
  getAssetDetail,
  isComplexAttribute,
  isOutOfScopeAsset,
} from "@/lib/assets";
import { formatDateTime } from "@/lib/format";
import { cn, errorMessage, isAbortError } from "@/lib/utils";
import { AssetSourceChannelBadge, AssetTypeBadge } from "./asset-badges";
import { DueDiligenceReportPanel } from "./due-diligence-report-view";

function shortId(id: string): string {
  return id.length > 12 ? `${id.slice(0, 12)}…` : id;
}

export interface AssetDetailSheetProps {
  open: boolean;
  assetId: string | null;
  /** Ownership scope sent with the detail request (backend answers 404 out of scope). */
  projectId: string | null;
  sessionId: string | null;
  unassigned?: boolean;
  /** Bump to refetch the open detail (e.g. after an SSE update for the same asset). */
  refreshNonce?: number;
  onOpenChange: (open: boolean) => void;
}

function MetaRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0 space-y-0.5">
      <dt className="text-[10px] text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-all text-xs text-foreground">{children}</dd>
    </div>
  );
}

/** Right-side drawer showing one asset's attributes and provenance (source records). */
export function AssetDetailSheet({
  open,
  assetId,
  projectId,
  sessionId,
  unassigned = false,
  refreshNonce = 0,
  onOpenChange,
}: AssetDetailSheetProps) {
  const { projects, sessions } = useAppStore();
  const [detail, setDetail] = React.useState<AssetRecord | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<{ notFound: boolean; message: string } | null>(null);
  const [retryNonce, setRetryNonce] = React.useState(0);
  const seqRef = React.useRef(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshNonce/retryNonce are deliberate refetch triggers
  React.useEffect(() => {
    if (!open || !assetId) {
      seqRef.current += 1;
      setDetail(null);
      setLoading(false);
      setError(null);
      return;
    }
    const seq = ++seqRef.current;
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    // Never show a previous asset's detail while the new request is in flight.
    setDetail((prev) => (prev && prev.id === assetId ? prev : null));
    getAssetDetail(assetId, {
      project_id: projectId,
      session_id: sessionId,
      unassigned,
      signal: controller.signal,
    })
      .then((data) => {
        if (seq !== seqRef.current || controller.signal.aborted) return;
        setDetail(data);
      })
      .catch((err: unknown) => {
        if (seq !== seqRef.current || controller.signal.aborted || isAbortError(err)) return;
        setError({
          notFound: err instanceof ApiError && err.status === 404,
          message: errorMessage(err),
        });
      })
      .finally(() => {
        if (seq === seqRef.current && !controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [open, assetId, projectId, sessionId, unassigned, refreshNonce, retryNonce]);

  const projectLabel = detail?.project_id
    ? (projects.find((project) => project.id === detail.project_id)?.name ?? shortId(detail.project_id))
    : "未归属";
  const sessionLabel = detail?.session_id
    ? sessions.find((session) => session.id === detail.session_id)?.title?.trim() || shortId(detail.session_id)
    : "—";
  const attributes = React.useMemo(() => Object.entries(detail?.attributes ?? {}), [detail]);
  const sourceItems = React.useMemo(() => {
    const counts = new Map<string, number>();
    return (detail?.sources ?? []).map((source) => {
      const base = `${source.source}|${source.detail ?? ""}|${source.queried_at ?? "unknown"}|${source.summary.slice(0, 48)}`;
      const occurrence = (counts.get(base) ?? 0) + 1;
      counts.set(base, occurrence);
      return { source, key: `${base}#${occurrence}` };
    });
  }, [detail]);

  return (
    <Sheet open={open && Boolean(assetId)} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className={cn(
          "flex w-full flex-col gap-0 p-0",
          detail?.kind === "due_diligence_report" ? "sm:max-w-3xl" : "sm:max-w-xl",
        )}
        data-testid="asset-detail-sheet"
      >
        <SheetHeader className="border-b px-4 py-4 pr-12">
          <SheetTitle className="text-sm">
            {detail?.kind === "due_diligence_report" ? "尽调报告" : "资产详情"}
          </SheetTitle>
          <SheetDescription className="text-xs">
            {detail?.kind === "due_diligence_report"
              ? "企业尽调结构化报告（风险评级、依据与各维度信息）"
              : "资产属性与来源记录（来源渠道、查询时间）"}
          </SheetDescription>
        </SheetHeader>

        <div className="scrollbar-thin min-h-0 flex-1 overflow-y-auto px-4 py-4">
          {!detail && loading ? (
            <div className="space-y-3" role="status" aria-label="正在加载资产详情" data-testid="asset-detail-loading">
              <Skeleton className="h-6 w-2/3" />
              <Skeleton className="h-20 w-full rounded-md" />
              <Skeleton className="h-4 w-1/3" />
              <Skeleton className="h-24 w-full rounded-md" />
              <Skeleton className="h-4 w-1/4" />
              <Skeleton className="h-24 w-full rounded-md" />
            </div>
          ) : !detail && error ? (
            <div
              className="flex flex-col items-center gap-3 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-8 text-center"
              role="alert"
              data-testid="asset-detail-error"
            >
              <CircleAlert className="size-icon-md text-destructive" aria-hidden="true" />
              <p className="text-xs font-medium text-destructive">
                {error.notFound ? "资产不存在或已被删除" : "加载资产详情失败"}
              </p>
              <p className="max-w-full text-[11px] break-words text-muted-foreground">{error.message}</p>
              {!error.notFound ? (
                <Button type="button" variant="outline" size="sm" onClick={() => setRetryNonce((n) => n + 1)}>
                  <RefreshCw className="size-icon" aria-hidden="true" />
                  重试
                </Button>
              ) : null}
            </div>
          ) : detail ? (
            detail.kind === "due_diligence_report" ? (
              <DueDiligenceReportPanel detail={detail} projectId={projectId} sessionId={sessionId} />
            ) : (
              <div className="space-y-4" data-testid="asset-detail-content">
                {error ? (
                  <p
                    className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-200"
                    role="status"
                  >
                    <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
                    <span className="min-w-0 break-words">详情刷新失败，显示的是上次结果：{error.message}</span>
                  </p>
                ) : null}
                {loading ? (
                  <div className="flex items-center gap-2 text-[11px] text-muted-foreground" role="status">
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                    正在刷新详情…
                  </div>
                ) : null}

                <section className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <AssetTypeBadge kind={detail.kind} />
                    {isOutOfScopeAsset(detail) ? (
                      <Badge
                        variant="outline"
                        className="border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] font-normal text-amber-800 dark:text-amber-200"
                        data-testid="asset-detail-out-of-scope"
                        title="该资产来自项目范围，但已不在项目当前授权范围内"
                      >
                        已不在范围内
                      </Badge>
                    ) : null}
                    {detail.label && detail.label !== detail.value ? (
                      <span className="truncate text-xs font-medium text-foreground">{detail.label}</span>
                    ) : null}
                  </div>
                  <p
                    className="font-mono text-sm leading-relaxed break-all text-foreground"
                    data-testid="asset-detail-value"
                  >
                    {assetDisplayValue(detail)}
                  </p>
                </section>

                <section className="rounded-md border border-border/60 bg-muted/20 p-3">
                  <dl className="grid grid-cols-2 gap-x-3 gap-y-2 sm:grid-cols-3">
                    <MetaRow label="资产 ID">
                      <span className="font-mono text-[11px]" data-testid="asset-detail-id">
                        {detail.id}
                      </span>
                    </MetaRow>
                    <MetaRow label="所属项目">{projectLabel}</MetaRow>
                    <MetaRow label="所属会话">{sessionLabel}</MetaRow>
                    <MetaRow label="首次发现">
                      <span className="font-mono text-[11px]">
                        {detail.first_seen ? formatDateTime(detail.first_seen) : "—"}
                      </span>
                    </MetaRow>
                    <MetaRow label="最后更新">
                      <span className="font-mono text-[11px]">
                        {detail.last_seen ? formatDateTime(detail.last_seen) : "—"}
                      </span>
                    </MetaRow>
                    <MetaRow label="来源记录">{detail.sources.length} 条</MetaRow>
                  </dl>
                </section>

                <section className="space-y-2" data-testid="asset-detail-attributes">
                  <h3 className="text-xs font-medium text-muted-foreground">属性（{attributes.length}）</h3>
                  {attributes.length === 0 ? (
                    <p className="text-xs text-muted-foreground">（无属性）</p>
                  ) : (
                    <dl className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      {attributes.map(([key, value]) => (
                        <div key={key} className="min-w-0 rounded-md border border-border/60 bg-muted/20 p-2">
                          <dt className="truncate font-mono text-[10px] text-muted-foreground" title={key}>
                            {key}
                          </dt>
                          <dd className="mt-1 min-w-0 break-words text-xs text-foreground">
                            {isComplexAttribute(value) ? (
                              <pre className="scrollbar-thin max-h-40 overflow-auto rounded-xs bg-code-surface p-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all">
                                {formatAssetAttribute(value)}
                              </pre>
                            ) : (
                              formatAssetAttribute(value)
                            )}
                          </dd>
                        </div>
                      ))}
                    </dl>
                  )}
                </section>

                <section className="space-y-2" data-testid="asset-detail-sources">
                  <h3 className="text-xs font-medium text-muted-foreground">来源记录（{detail.sources.length}）</h3>
                  {detail.sources.length === 0 ? (
                    <p className="text-xs text-muted-foreground">暂无来源记录</p>
                  ) : (
                    <ol className="flex flex-col gap-2">
                      {sourceItems.map(({ source, key }) => (
                        <li
                          key={key}
                          className="rounded-md border border-border/60 bg-card/60 p-3"
                          data-testid="asset-source-item"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <AssetSourceChannelBadge source={source.source} />
                            {source.detail ? (
                              <span
                                className="max-w-full truncate font-mono text-[10px] text-muted-foreground"
                                title={source.detail}
                              >
                                {source.detail}
                              </span>
                            ) : null}
                            <span className="ml-auto font-mono text-[10px] text-muted-foreground">
                              查询时间：
                              {source.queried_at ? formatDateTime(source.queried_at) : "未知"}
                            </span>
                          </div>
                          {source.summary ? (
                            <p className="mt-2 text-xs leading-relaxed break-words whitespace-pre-wrap text-muted-foreground">
                              {source.summary}
                            </p>
                          ) : (
                            <p className="mt-2 text-[11px] text-muted-foreground">（无摘要）</p>
                          )}
                        </li>
                      ))}
                    </ol>
                  )}
                </section>
              </div>
            )
          ) : null}
        </div>
      </SheetContent>
    </Sheet>
  );
}
