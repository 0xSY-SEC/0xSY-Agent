"use client";

import { Sparkles } from "lucide-react";
import { useAppStore } from "@/components/app-store";
import { ErrorState, PageContainer, PageHeader } from "@/components/page-chrome";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";

export function SkillsPage() {
  const { meta, loading, error, refreshMeta } = useAppStore();
  const skills = meta?.skills ?? [];

  return (
    <PageContainer>
      <PageHeader
        title="技能"
        description="可复用的技能包。Agent 可通过 skill 工具按需加载并执行。"
        badge={
          !loading && meta ? (
            <Badge variant="secondary" className="font-normal tabular-nums">
              共 {skills.length} 个
            </Badge>
          ) : null
        }
      />

      {loading ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {[0, 1].map((index) => (
            <Card key={index} className="gap-4 py-5">
              <CardHeader className="px-5">
                <div className="flex items-center gap-3">
                  <Skeleton className="size-9 rounded-lg" />
                  <div className="space-y-1.5">
                    <Skeleton className="h-4 w-24" />
                    <Skeleton className="h-3 w-14" />
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-2 px-5">
                <Skeleton className="h-3.5 w-full" />
                <Skeleton className="h-3.5 w-3/5" />
              </CardContent>
            </Card>
          ))}
        </div>
      ) : error && !meta ? (
        <ErrorState onRetry={() => void refreshMeta()} />
      ) : skills.length === 0 ? (
        <Card className="py-0">
          <Empty className="p-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <Sparkles />
              </EmptyMedia>
              <EmptyTitle>暂无可用技能</EmptyTitle>
              <EmptyDescription>后端当前没有返回任何技能配置。</EmptyDescription>
            </EmptyHeader>
          </Empty>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {skills.map((skill) => (
            <Card key={skill.name} className="gap-4 py-5 transition-colors hover:border-foreground/20">
              <CardHeader className="px-5">
                <div className="flex items-start gap-3">
                  <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-muted/40 text-foreground">
                    <Sparkles className="size-4" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <CardTitle className="truncate font-mono text-sm font-semibold" title={skill.name}>
                      {skill.name}
                    </CardTitle>
                    <CardDescription className="mt-1 text-xs">技能包</CardDescription>
                  </div>
                  <Badge variant="outline" className="shrink-0 text-[11px] font-normal text-muted-foreground">
                    可用
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="px-5">
                <p className="text-sm leading-relaxed text-muted-foreground">{skill.description || "暂无描述"}</p>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </PageContainer>
  );
}
