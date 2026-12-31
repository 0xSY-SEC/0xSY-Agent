"use client";

import { FolderPlus, Loader2 } from "lucide-react";
import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { AssetsWorkspace } from "@/components/assets/assets-workspace";
import { PageContainer, PageHeader } from "@/components/page-chrome";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";

export function AssetsPage() {
  const { activeProject, loading, projectsLoading } = useAppStore();

  if (!activeProject && (loading || projectsLoading)) {
    return (
      <PageContainer className="max-w-7xl">
        <PageHeader
          title="资产"
          description="按项目查看域名、IP、证书、接口、企业与人员等资产，执行一键收集并管理爆破字典"
        />
        <Card className="py-0" data-testid="assets-project-loading">
          <div className="flex items-center justify-center gap-2 px-4 py-16 text-sm text-muted-foreground">
            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
            正在加载项目…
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
              <Button asChild size="sm" className="h-control gap-1.5">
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
