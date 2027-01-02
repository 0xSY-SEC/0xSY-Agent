"use client";

import { Check, CircleAlert, Copy, RefreshCw, ShieldCheck } from "lucide-react";
import * as React from "react";
import { ErrorState, PageContainer, PageHeader } from "@/components/page-chrome";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { fetchJsSecretRules } from "@/lib/api";
import type { JsSecretRule, JsSecretRulesResult } from "@/lib/types";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

export function RulesPage() {
  const [data, setData] = React.useState<JsSecretRulesResult | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [reloadTick, setReloadTick] = React.useState(0);
  const [copiedId, setCopiedId] = React.useState<string | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadTick is an explicit refresh trigger.
  React.useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    fetchJsSecretRules(controller.signal)
      .then((result) => {
        if (controller.signal.aborted) return;
        setData(result);
      })
      .catch((err) => {
        if (controller.signal.aborted || isAbortError(err)) return;
        setError(errorMessage(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [reloadTick]);

  const copyRegex = async (rule: JsSecretRule) => {
    try {
      await navigator.clipboard.writeText(rule.regex);
      setCopiedId(rule.id);
      window.setTimeout(() => setCopiedId((current) => (current === rule.id ? null : current)), 1600);
    } catch {
      setCopiedId(null);
    }
  };

  const rules = data?.rules ?? [];

  const header = (
    <PageHeader
      title="JS 规则"
      description="与 0xSY Recon 共用同一份运行时规则文件；在 Recon 的「JS 规则」页编辑后这里自动生效。"
      actions={
        <Button
          variant="outline"
          size="sm"
          onClick={() => setReloadTick((tick) => tick + 1)}
          disabled={loading}
        >
          <RefreshCw />
          刷新
        </Button>
      }
    />
  );

  if (loading && !data) {
    return (
      <PageContainer>
        {header}
        <Card className="gap-3 p-5">
          {[0, 1, 2].map((slot) => (
            <div key={slot} className="space-y-2">
              <Skeleton className="h-4 w-48" />
              <Skeleton className="h-3 w-2/3" />
              <Skeleton className="h-16 w-full" />
            </div>
          ))}
        </Card>
      </PageContainer>
    );
  }

  if (error) {
    return (
      <PageContainer>
        {header}
        <ErrorState description={error} onRetry={() => setReloadTick((tick) => tick + 1)} />
      </PageContainer>
    );
  }

  return (
    <PageContainer>
      {header}

      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <Badge variant="outline" className="gap-1 font-normal">
          <ShieldCheck className="size-3" />
          掩码存储
        </Badge>
        <span>共 {rules.length} 条规则，已启用 {rules.filter((rule) => rule.enabled).length} 条</span>
        {data?.rules_file ? (
          <span className="font-mono text-2xs break-all">规则文件：{data.rules_file}</span>
        ) : null}
      </div>

      <div className="flex items-start gap-2 rounded-sm border border-primary/25 bg-primary/5 px-3 py-2 text-xs text-muted-foreground">
        <CircleAlert className="size-icon shrink-0 icon-first-line text-primary" aria-hidden="true" />
        <span>
          本页展示共享规则源；JS 情报命中列表在「流量 → JS 情报」中按会话查看（规则类型、key_name、掩码值与行号），
          当前项目的命中汇总与 CSV/JSON 导出在 Recon 的「JS 规则」页。
        </span>
      </div>

      <div className="space-y-3">
        {loading && !data ? (
          [0, 1, 2].map((slot) => (
            <Card key={slot} className="gap-3 p-4">
              <Skeleton className="h-4 w-48" />
              <Skeleton className="h-3 w-2/3" />
              <Skeleton className="h-16 w-full" />
            </Card>
          ))
        ) : rules.length === 0 ? (
          <Card className="p-6 text-center text-xs text-muted-foreground">未读取到共享规则。</Card>
        ) : (
          rules.map((rule) => (
            <Card
              key={rule.id}
              className={cn("gap-0 overflow-hidden py-0", rule.custom && "border-primary/40")}
            >
              <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3 px-4 py-3 [.border-b]:pb-3">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <CardTitle className="text-sm font-medium">{rule.label}</CardTitle>
                    <Badge variant="outline" className="font-mono text-2xs font-normal">
                      {rule.kind}
                    </Badge>
                    {rule.group ? (
                      <Badge variant="outline" className="text-2xs font-normal text-muted-foreground">
                        {rule.group}
                      </Badge>
                    ) : null}
                    {rule.custom ? (
                      <Badge variant="secondary" className="text-2xs">
                        用户自定义
                      </Badge>
                    ) : null}
                    {!rule.enabled ? (
                      <Badge variant="outline" className="text-2xs text-muted-foreground">
                        已停用
                      </Badge>
                    ) : null}
                  </div>
                  <CardDescription>{rule.description || "—"}</CardDescription>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => void copyRegex(rule)}
                  title="复制正则"
                >
                  {copiedId === rule.id ? <Check /> : <Copy />}
                  {copiedId === rule.id ? "已复制" : "复制"}
                </Button>
              </CardHeader>
              <CardContent className="border-t bg-muted/20 p-3">
                <pre className="scrollbar-thin max-h-56 overflow-auto rounded-sm bg-background/70 p-3 font-mono text-2xs break-all whitespace-pre-wrap">
                  {rule.regex}
                </pre>
              </CardContent>
            </Card>
          ))
        )}
      </div>
    </PageContainer>
  );
}
