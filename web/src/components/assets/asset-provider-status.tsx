"use client";

import { CircleAlert, Loader2, PlugZap, RefreshCw } from "lucide-react";
import { AppLink } from "@/components/app-link";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import type { AssetProviderInfo, AssetProviderStatus } from "@/lib/assets";
import { cn } from "@/lib/utils";

export interface AssetProviderStatusProps {
  status: AssetProviderStatus | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}

function ProviderRow({ provider }: { provider: AssetProviderInfo }) {
  // Only the configured boolean and label are rendered — never any credential value.
  return (
    <div
      data-testid={`asset-provider-${provider.key}`}
      data-configured={provider.configured ? "true" : "false"}
      className={cn(
        "flex min-w-0 flex-col gap-1 rounded-md border p-3",
        provider.configured ? "border-emerald-500/25 bg-emerald-500/5" : "border-border/60 bg-muted/20",
      )}
    >
      <div className="flex min-w-0 items-center gap-2">
        <span className="truncate text-xs font-medium text-foreground">{provider.label}</span>
        <Badge
          variant="outline"
          className={cn(
            "ml-auto shrink-0 font-normal",
            provider.configured
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
              : "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200",
          )}
        >
          {provider.configured ? "已配置" : "未配置"}
        </Badge>
        {!provider.configured ? (
          <AppLink
            href={`/settings#provider-${provider.key}`}
            data-testid={`asset-provider-configure-${provider.key}`}
            className="shrink-0 text-[11px] font-medium text-primary hover:underline"
            title={`前往设置页面配置 ${provider.label}`}
          >
            去配置
          </AppLink>
        ) : null}
      </div>
      <p className="text-[11px] leading-relaxed text-muted-foreground">{provider.description}</p>
    </div>
  );
}

/** Data source configuration status (booleans + labels, never credential values). */
export function AssetProviderStatusPanel({ status, loading, error, onRetry }: AssetProviderStatusProps) {
  const providers = status?.providers ?? [];
  const configErrors = status ? status.providers.filter((provider) => provider.config_error) : [];

  return (
    <Card className="gap-3 py-4" data-testid="asset-provider-status">
      <CardHeader className="px-4">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 space-y-1">
            <CardTitle className="flex items-center gap-2 text-sm font-semibold">
              <PlugZap className="size-icon text-sky-500" aria-hidden="true" />
              数据源配置
            </CardTitle>
            <CardDescription className="text-xs leading-relaxed">
              展示各数据源是否已配置，不展示任何凭证内容；未配置的平台可通过「去配置」前往设置页填写
              Key，保存后刷新即可生效。
            </CardDescription>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            onClick={onRetry}
            disabled={loading}
            aria-label="刷新数据源配置状态"
            title="刷新数据源配置状态"
            data-testid="asset-provider-refresh"
            className="shrink-0 text-muted-foreground"
          >
            <RefreshCw className={cn("size-icon", loading && "animate-spin")} aria-hidden="true" />
          </Button>
        </div>
      </CardHeader>
      <CardContent className="px-4">
        {loading && !status ? (
          <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3" role="status" aria-label="正在加载数据源配置状态">
            {[0, 1, 2, 3, 4].map((key) => (
              <Skeleton key={key} className="h-20 w-full rounded-md" />
            ))}
          </div>
        ) : error && !status ? (
          <div
            className="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
            role="status"
            data-testid="asset-provider-error"
          >
            <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
            <span className="min-w-0 flex-1 break-words">数据源配置状态加载失败：{error}</span>
            <Button type="button" variant="outline" size="xs" onClick={onRetry}>
              <RefreshCw className="size-icon" aria-hidden="true" />
              重试
            </Button>
          </div>
        ) : status ? (
          <div className="space-y-2">
            {error ? (
              <p className="flex items-center gap-1 text-[11px] text-amber-700 dark:text-amber-300" role="status">
                <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
                刷新失败，显示的是上次状态：{error}
              </p>
            ) : null}
            {configErrors.length > 0 ? (
              <div
                className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] leading-relaxed text-amber-800 dark:text-amber-200"
                role="status"
                data-testid="asset-provider-config-error"
              >
                <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
                <div className="min-w-0 space-y-1">
                  <p className="font-medium">部分数据源配置读取异常，当前显示的状态可能不是最新的：</p>
                  <ul className="list-disc space-y-0.5 pl-4">
                    {configErrors.map((provider) => (
                      <li key={provider.key} className="break-words">
                        <span className="font-medium">{provider.label}</span>：{provider.config_error}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : null}
            {providers.length > 0 ? (
              <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                {providers.map((provider) => (
                  <ProviderRow key={provider.key} provider={provider} />
                ))}
              </div>
            ) : (
              <p className="text-[11px] leading-relaxed text-muted-foreground" data-testid="asset-provider-none">
                暂无数据源配置状态。
              </p>
            )}
          </div>
        ) : (
          <div className="flex items-center gap-2 text-xs text-muted-foreground" role="status">
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            正在加载数据源配置状态…
          </div>
        )}
      </CardContent>
    </Card>
  );
}
