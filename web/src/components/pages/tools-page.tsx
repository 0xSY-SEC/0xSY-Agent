"use client";

import { Wrench } from "lucide-react";
import { useAppStore } from "@/components/app-store";
import { ErrorState, PageContainer, PageHeader } from "@/components/page-chrome";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { toolVisual } from "@/lib/tool-meta";

export function ToolsPage() {
  const { meta, loading, error, refreshMeta } = useAppStore();
  const tools = meta?.tools ?? [];

  return (
    <PageContainer>
      <PageHeader
        title="工具"
        description="Agent 在当前环境中可以调用的全部工具。"
        badge={
          !loading && meta ? (
            <Badge variant="secondary" className="font-normal tabular-nums">
              共 {tools.length} 个
            </Badge>
          ) : null
        }
      />

      {loading ? (
        <Card className="gap-0 overflow-hidden py-0">
          <div className="space-y-4 p-5">
            {[0, 1, 2, 3, 4, 5].map((index) => (
              <div key={index} className="flex items-center gap-4">
                <Skeleton className="size-8 shrink-0 rounded-lg" />
                <Skeleton className="h-4 w-24 shrink-0" />
                <Skeleton className="h-3.5 w-14 shrink-0" />
                <Skeleton className="h-3.5 min-w-0 flex-1" />
              </div>
            ))}
          </div>
        </Card>
      ) : error && !meta ? (
        <ErrorState onRetry={() => void refreshMeta()} />
      ) : tools.length === 0 ? (
        <Card className="py-0">
          <Empty className="p-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <Wrench />
              </EmptyMedia>
              <EmptyTitle>暂无可用工具</EmptyTitle>
              <EmptyDescription>后端当前没有返回任何工具。</EmptyDescription>
            </EmptyHeader>
          </Empty>
        </Card>
      ) : (
        <Card className="gap-0 overflow-hidden py-0">
          <CardContent className="px-0">
            <Table className="table-fixed">
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className="h-10 w-[180px] pl-5 text-xs font-medium text-muted-foreground sm:w-[240px]">
                    工具
                  </TableHead>
                  <TableHead className="hidden h-10 w-24 text-xs font-medium text-muted-foreground sm:table-cell">
                    分类
                  </TableHead>
                  <TableHead className="h-10 pr-5 text-xs font-medium text-muted-foreground">说明</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {tools.map((tool) => {
                  const { icon: Icon, category } = toolVisual(tool.name);
                  return (
                    <TableRow key={tool.name} className="align-top">
                      <TableCell className="py-3.5 pl-5 align-top">
                        <div className="flex min-w-0 items-center gap-2.5">
                          <span className="flex size-8 shrink-0 items-center justify-center rounded-lg border bg-muted/40 text-foreground">
                            <Icon className="size-3.5" />
                          </span>
                          <span className="truncate font-mono text-sm font-medium" title={tool.name}>
                            {tool.name}
                          </span>
                        </div>
                      </TableCell>
                      <TableCell className="hidden py-3.5 align-top sm:table-cell">
                        <Badge variant="outline" className="text-[11px] font-normal text-muted-foreground">
                          {category}
                        </Badge>
                      </TableCell>
                      <TableCell className="py-3.5 pr-5 align-top text-sm leading-relaxed whitespace-normal text-muted-foreground">
                        <span className="line-clamp-3 break-words" title={tool.description}>
                          {tool.description || "暂无说明"}
                        </span>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </PageContainer>
  );
}
