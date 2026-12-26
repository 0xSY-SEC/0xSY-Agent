"use client";

import { ShieldAlert } from "lucide-react";
import { CopyIconButton } from "@/components/chat/tool-call-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import {
  type VulnRecord,
  vulnCategoryBadgeClass,
  vulnCategoryLabel,
  vulnVerdictBadgeClass,
  vulnVerdictLabel,
} from "@/lib/vulns";

export interface TrafficVulnSectionProps {
  vulns?: VulnRecord[];
  currentTrafficId?: number | null;
  onOpenEntry?: (id: number) => void;
  className?: string;
}

/**
 * "AI 测试记录 / 漏洞标注" block shown in the traffic detail panel (all tabs) and the chat
 * traffic detail pane. Renders one compact card per annotation linked to the entry.
 */
export function TrafficVulnSection({ vulns, currentTrafficId, onOpenEntry, className }: TrafficVulnSectionProps) {
  const list = vulns ?? [];
  return (
    <section
      className={cn("space-y-1.5 rounded-lg border bg-muted/10 p-2.5", className)}
      data-testid="traffic-vuln-section"
      aria-label="AI 测试记录 / 漏洞标注"
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
          <ShieldAlert className="size-3.5" aria-hidden="true" />
          <span>AI 测试记录 / 漏洞标注</span>
        </div>
        {list.length > 0 ? (
          <Badge
            variant="secondary"
            className="h-4 rounded px-1.5 font-mono text-[10px] tabular-nums"
            data-testid="traffic-vuln-count"
          >
            {list.length}
          </Badge>
        ) : null}
      </div>

      {list.length === 0 ? (
        <p className="text-[11px] leading-relaxed text-muted-foreground" data-testid="traffic-vuln-empty">
          暂无 AI 测试标注（AI 测试流量后可通过 traffic_annotate 写入）
        </p>
      ) : (
        <div className="space-y-1.5">
          {list.map((vuln) => {
            const linkedIds = Array.from(new Set([vuln.traffic_id, ...vuln.related_traffic_ids])).filter(
              (id) => id !== currentTrafficId,
            );
            const payload = vuln.payload?.trim() ? vuln.payload : null;
            const poc = vuln.poc?.trim() ? vuln.poc : null;
            const note = vuln.note?.trim() ? vuln.note : null;
            const categoryText = vuln.category_label || vulnCategoryLabel(vuln.category);
            return (
              <article
                key={vuln.id}
                data-testid={`traffic-vuln-card-${vuln.id}`}
                title={note || undefined}
                className="space-y-1.5 rounded-md border bg-background/80 px-2 py-1.5 text-xs"
              >
                <div className="flex flex-wrap items-center gap-1.5">
                  <span
                    className={cn(
                      "inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] leading-none font-medium",
                      vulnCategoryBadgeClass(vuln.category),
                    )}
                    data-testid={`traffic-vuln-category-${vuln.id}`}
                  >
                    {categoryText}
                  </span>
                  <span
                    className={cn(
                      "inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] leading-none font-medium",
                      vulnVerdictBadgeClass(vuln.verdict),
                    )}
                    data-testid={`traffic-vuln-verdict-${vuln.id}`}
                  >
                    {vulnVerdictLabel(vuln.verdict)}
                  </span>
                  {vuln.confidence ? (
                    <span
                      className="rounded bg-muted/60 px-1.5 py-0.5 text-[10px] text-muted-foreground"
                      title={`置信度: ${vuln.confidence}`}
                    >
                      置信度 {vuln.confidence}
                    </span>
                  ) : null}
                  {vuln.param ? (
                    <span
                      className="max-w-[200px] truncate rounded bg-muted/60 px-1.5 py-0.5 font-mono text-[10px]"
                      title={`参数: ${vuln.param}`}
                      data-testid={`traffic-vuln-param-${vuln.id}`}
                    >
                      param: {vuln.param}
                    </span>
                  ) : null}
                  <span
                    className="ml-auto shrink-0 font-mono text-[10px] text-muted-foreground"
                    title={`更新于 ${formatDateTime(vuln.updated_at)}`}
                  >
                    {formatDateTime(vuln.updated_at)}
                  </span>
                </div>

                {payload ? (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] font-medium text-muted-foreground">Payload</span>
                      <CopyIconButton text={payload} label="复制 Payload" />
                    </div>
                    <pre
                      className="scrollbar-thin max-h-40 overflow-auto rounded border bg-muted/30 px-2 py-1.5 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap select-text"
                      data-testid={`traffic-vuln-payload-${vuln.id}`}
                    >
                      {payload}
                    </pre>
                  </div>
                ) : null}

                {poc ? (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] font-medium text-muted-foreground">
                        PoC（HTTP 报文 / curl，可直接粘贴重放）
                      </span>
                      <CopyIconButton text={poc} label="复制 PoC" />
                    </div>
                    <pre
                      className="scrollbar-thin max-h-48 overflow-auto rounded border bg-muted/30 px-2 py-1.5 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap select-text"
                      data-testid={`traffic-vuln-poc-${vuln.id}`}
                    >
                      {poc}
                    </pre>
                  </div>
                ) : null}

                {note ? (
                  <p
                    className="line-clamp-4 text-[11.5px] leading-relaxed break-words whitespace-pre-wrap text-foreground/90"
                    data-testid={`traffic-vuln-note-${vuln.id}`}
                  >
                    {note}
                  </p>
                ) : null}

                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[10px] text-muted-foreground">
                  <span data-testid={`traffic-vuln-author-${vuln.id}`}>作者: {vuln.author || "AI"}</span>
                  <span aria-hidden="true">·</span>
                  <span title={formatDateTime(vuln.updated_at)}>更新: {formatDateTime(vuln.updated_at) || "—"}</span>
                  {linkedIds.length > 0 ? (
                    <>
                      <span aria-hidden="true">·</span>
                      <span>关联流量:</span>
                      <span className="inline-flex flex-wrap items-center gap-1">
                        {linkedIds.map((id) =>
                          onOpenEntry ? (
                            <Button
                              key={id}
                              type="button"
                              variant="outline"
                              size="xs"
                              onClick={() => onOpenEntry(id)}
                              data-testid={`traffic-vuln-related-${vuln.id}-${id}`}
                              className="h-5 gap-0.5 px-1.5 font-mono text-[10px]"
                              title={`打开关联流量 #${id}`}
                            >
                              #{id}
                            </Button>
                          ) : (
                            <span
                              key={id}
                              className="rounded bg-muted/60 px-1 font-mono"
                              data-testid={`traffic-vuln-related-${vuln.id}-${id}`}
                            >
                              #{id}
                            </span>
                          ),
                        )}
                      </span>
                    </>
                  ) : null}
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
