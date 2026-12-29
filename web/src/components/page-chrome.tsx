import { CircleAlert, RefreshCw } from "lucide-react";
import type * as React from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { cn } from "@/lib/utils";

/** Standard padded, width-limited container for pages inside the app shell. */
export function PageContainer({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <div
      className={cn(
        "mx-auto flex w-full max-w-6xl flex-1 flex-col gap-5 px-4 py-5 md:gap-6 md:px-6 md:py-6",
        className,
      )}
    >
      {children}
    </div>
  );
}

export function PageHeader({
  title,
  description,
  actions,
  badge,
}: {
  title: string;
  description?: string;
  actions?: React.ReactNode;
  badge?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {badge}
        </div>
        {description ? <p className="text-sm text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

/** Inline connection-error card with a retry action. */
export function ErrorState({
  title = "无法连接后端服务",
  description = "请确认 0xSY Agent 后端（oxsy web）已启动，然后重试。",
  onRetry,
}: {
  title?: string;
  description?: string;
  onRetry?: () => void;
}) {
  return (
    <Card className="py-0">
      <Empty className="p-8 md:p-10">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <CircleAlert />
          </EmptyMedia>
          <EmptyTitle>{title}</EmptyTitle>
          <EmptyDescription>{description}</EmptyDescription>
        </EmptyHeader>
        {onRetry ? (
          <EmptyContent className="items-center">
            <Button variant="outline" size="sm" onClick={onRetry}>
              <RefreshCw />
              重试
            </Button>
          </EmptyContent>
        ) : null}
      </Empty>
    </Card>
  );
}

/** Muted inline banner used at the top of the overview when the backend is unreachable. */
export function ConnectionBanner({ onRetry }: { onRetry: () => void }) {
  return (
    <div className="flex flex-col gap-3 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3 text-sm sm:flex-row sm:items-center sm:justify-between">
      <div className="flex items-start gap-3">
        <CircleAlert className="size-icon shrink-0 icon-first-line text-destructive" />
        <div>
          <p className="font-medium text-foreground">无法连接后端服务</p>
          <p className="text-xs text-muted-foreground">
            请确认 0xSY Agent 后端（oxsy web）已启动，页面数据可能不完整。
          </p>
        </div>
      </div>
      <Button variant="outline" size="sm" onClick={onRetry} className="shrink-0 self-start sm:self-auto">
        <RefreshCw />
        重试连接
      </Button>
    </div>
  );
}
