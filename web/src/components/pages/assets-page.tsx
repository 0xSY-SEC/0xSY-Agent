"use client";

import { FolderPlus } from "lucide-react";
import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { AssetsWorkspace } from "@/components/assets/assets-workspace";
import { PageContainer, PageHeader } from "@/components/page-chrome";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";

export function AssetsPage() {
  const { activeProject, loading, projectsLoading } = useAppStore();

  if (!activeProject && (loading || projectsLoading)) {
    return (
      <PageContainer className="max-w-7xl">
        <PageHeader
          title="资产"
          description="按项目查看域名、IP、证书、接口、企业与人员等资产，执行一键收集并管理爆破字典"
        />
        <Card className="gap-0 overflow-hidden py-0" data-testid="assets-project-loading">
          <div className="grid grid-cols-2 gap-3 border-b p-4 sm:grid-cols-3 lg:grid-cols-5">
            {["s1", "s2", "s3", "s4", "s5"].map((key) => (
              <Skeleton key={key} className="h-20 w-full rounded-lg" />
            ))}
          </div>
          <div className="space-y-2 p-4" role="status" aria-label="正在加载项目">
            <span className="sr-only">正在加载项目…</span>
            {["r1", "r2", "r3", "r4", "r5"].map((key) => (
              <div key={key} className="flex items-center gap-3">
                <Skeleton className="h-control-sm w-20 shrink-0" />
                <Skeleton className="h-control-sm flex-1" />
                <Skeleton className="h-control-sm w-24 shrink-0" />
              </div>
            ))}
          </div>
        </Card>
      </PageContainer>
    );
  }

  if (!activeProject) {
    return (
      <PageContainer className="max-w-7xl">
        <PageHeader
          title="资产"
          description="按项目查看域名、IP、证书、接口、企业与人员等资产，执行一键收集并管理爆破字典"
        />
        <Card className="py-0" data-testid="assets-no-project">
          <Empty className="p-8 md:p-12">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <FolderPlus />
              </EmptyMedia>
              <EmptyTitle>请先选择或新建项目</EmptyTitle>
              <EmptyDescription>
                资产收集会以项目的授权范围（域名、单个 IP、IP 段）作为收集目标，请先选择或新建一个项目后再开始收集。
              </EmptyDescription>
            </EmptyHeader>
            <EmptyContent className="items-center">
              <Button asChild size="sm" className="h-control gap-2">
                <AppLink href="/projects" data-testid="assets-go-projects">
                  前往项目管理
                </AppLink>
              </Button>
            </EmptyContent>
          </Empty>
        </Card>
      </PageContainer>
    );
  }

  return <AssetsWorkspace key={activeProject.id} project={activeProject} />;
}
