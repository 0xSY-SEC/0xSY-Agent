"use client";

import {
  ArrowUpRight,
  Bot,
  ChevronRight,
  Cpu,
  Crosshair,
  FolderGit2,
  GitBranch,
  MessageSquare,
  Settings,
  Shield,
  Sparkles,
  SquarePen,
  Wrench,
} from "lucide-react";
import type * as React from "react";
import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { EngagementModeBadge } from "@/components/engagement-mode-badge";
import { ConnectionBanner, PageContainer, PageHeader } from "@/components/page-chrome";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { engagementModeDescription, normalizeEngagementMode } from "@/lib/engagement";
import { formatDateTime, formatRelativeTime, shortModelName } from "@/lib/format";
import { cwdBasename } from "@/lib/nav";
import { toolVisual } from "@/lib/tool-meta";
import { cn } from "@/lib/utils";

const RECENT_LIMIT = 8;

function StatCard({
  label,
  value,
  hint,
  icon: Icon,
  loading,
  href,
  linkLabel,
  testId,
}: {
  label: string;
  value: React.ReactNode;
  hint: string;
  icon: React.ComponentType<{ className?: string }>;
  loading: boolean;
  /** Target module route opened when clicking anywhere on the card. */
  href: string;
  /** Tooltip / aria description for the click-through. */
  linkLabel: string;
  testId: string;
}) {
  return (
    <Card className="group relative gap-3 py-5 transition-colors hover:border-primary/30 hover:bg-accent/15">
      <CardHeader className="px-5">
        <CardDescription className="flex items-center justify-between gap-2 text-xs font-medium">
          <span>{label}</span>
          <span className="flex size-icon-md items-center justify-center rounded-md bg-muted text-muted-foreground transition-colors group-hover:bg-primary/10 group-hover:text-primary">
            <Icon className="size-icon" />
          </span>
        </CardDescription>
        <CardTitle className="text-3xl font-semibold tracking-tight tabular-nums">
          <AppLink
            href={href}
            title={linkLabel}
            aria-label={`${label}：${linkLabel}`}
            data-testid={testId}
            className="rounded-sm outline-none after:absolute after:inset-0 after:rounded-lg focus-visible:after:ring-2 focus-visible:after:ring-ring/60"
          >
            {loading ? <Skeleton className="h-8 w-14" /> : value}
          </AppLink>
        </CardTitle>
      </CardHeader>
      <CardFooter className="px-5 text-xs text-muted-foreground">
        <span className="min-w-0 truncate" title={hint}>
          {loading ? <Skeleton className="h-4 w-32" /> : hint}
        </span>
        <ArrowUpRight
          className="ml-auto size-icon shrink-0 text-muted-foreground/45 transition-all group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-primary"
          aria-hidden="true"
        />
      </CardFooter>
    </Card>
  );
}

function EnvRow({
  label,
  icon: Icon,
  children,
  href,
  hrefTitle,
  testId,
}: {
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  children: React.ReactNode;
  href?: string;
  hrefTitle?: string;
  testId?: string;
}) {
  return (
    <div className="flex flex-col gap-1 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
      <dt className="flex shrink-0 items-center gap-2 text-xs text-muted-foreground">
        <Icon className="size-icon" />
        {label}
      </dt>
      <dd className="min-w-0 text-sm sm:text-right">
        {href ? (
          <AppLink
            href={href}
            title={hrefTitle}
            data-testid={testId}
            className="inline-block max-w-full rounded-sm outline-none transition-colors hover:text-primary hover:underline hover:underline-offset-4 focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            {children}
          </AppLink>
        ) : (
          children
        )}
      </dd>
    </div>
  );
}

export function OverviewPage() {
  const { meta, sessions, loading, sessionsLoading, error, refreshAll, activeProject } = useAppStore();

  // Cover both the initial app load and project switches (sessions are cleared while switching).
  const sessionListLoading = loading || sessionsLoading;
  const tools = meta?.tools ?? [];
  const skills = meta?.skills ?? [];
  const agents = meta?.agents ?? [];
  const recent = sessions.slice(0, RECENT_LIMIT);
  const latest = sessions[0];
  const totalMessages = sessions.reduce((sum, s) => sum + s.message_count, 0);
  const categories = Array.from(new Set(tools.map((t) => toolVisual(t.name).category))).slice(0, 4);
  const metaUnavailable = !loading && !meta;
  const defaultEngagementMode = normalizeEngagementMode(meta?.engagement_mode);
  const scopeLabel = activeProject?.name ?? (loading ? "加载中…" : "未选择");
  const serviceBadge = loading ? (
    <Badge variant="outline" className="gap-2 font-normal text-muted-foreground">
      <span className="size-2 rounded-full bg-muted-foreground/50" />
      正在连接
    </Badge>
  ) : error || !meta ? (
    <Badge variant="outline" className="gap-2 border-destructive/30 font-normal text-destructive">
      <span className="size-2 rounded-full bg-destructive" />
      服务未连接
    </Badge>
  ) : (
    <Badge variant="outline" className="gap-2 font-normal text-muted-foreground">
      <span className="size-2 rounded-full bg-emerald-500" />
      服务运行中
    </Badge>
  );

  return (
    <PageContainer className="max-w-7xl">
      <PageHeader
        title="概览"
        description="当前项目范围内的环境状态与最近会话一览"
        badge={
          <div className="flex flex-wrap items-center gap-2">
            <AppLink
              href="/projects"
              title="切换或管理项目"
              className="rounded-full outline-none transition-opacity hover:opacity-85 focus-visible:ring-2 focus-visible:ring-ring/50"
            >
              <Badge
                variant="outline"
                className="gap-2 font-normal text-muted-foreground"
                title="侧栏当前选中的项目；切换项目后概览会话会随之更新（点击管理项目）"
                data-testid="overview-project-scope"
              >
                <span className="size-2 rounded-full bg-primary/70" aria-hidden="true" />
                当前项目：{scopeLabel}
              </Badge>
            </AppLink>
            {serviceBadge}
          </div>
        }
        actions={
          <Button asChild>
            <AppLink href="/chat">
              <SquarePen />
              新建对话
            </AppLink>
          </Button>
        }
      />

      {error ? <ConnectionBanner onRetry={() => void refreshAll()} /> : null}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="会话数（当前项目）"
          icon={MessageSquare}
          loading={sessionListLoading}
          value={sessions.length}
          href="/chat"
          linkLabel="进入对话页查看当前项目会话"
          testId="overview-stat-sessions-link"
          hint={
            sessionListLoading
              ? "正在加载当前项目会话…"
              : metaUnavailable
                ? "后端未连接，暂无数据"
                : latest
                  ? `最近更新 ${formatRelativeTime(latest.updated_at)} · 共 ${totalMessages} 条消息`
                  : "当前项目暂无会话记录"
          }
        />
        <StatCard
          label="可用工具"
          icon={Wrench}
          loading={loading}
          value={metaUnavailable ? "—" : tools.length}
          href="/tools"
          linkLabel="进入工具页查看全部可用工具"
          testId="overview-stat-tools-link"
          hint={metaUnavailable ? "后端未连接，暂无数据" : categories.length ? categories.join(" · ") : "暂无可用工具"}
        />
        <StatCard
          label="技能"
          icon={Sparkles}
          loading={loading}
          value={metaUnavailable ? "—" : skills.length}
          href="/skills"
          linkLabel="进入技能页查看全部技能"
          testId="overview-stat-skills-link"
          hint={
            metaUnavailable
              ? "后端未连接，暂无数据"
              : skills.length
                ? skills
                    .slice(0, 3)
                    .map((s) => s.name)
                    .join(" · ")
                : "暂无可用技能"
          }
        />
        <StatCard
          label="Agents"
          icon={Bot}
          loading={loading}
          value={metaUnavailable ? "—" : agents.length}
          href="/agents"
          linkLabel="进入 Agents 页查看全部子 Agent"
          testId="overview-stat-agents-link"
          hint={
            metaUnavailable
              ? "后端未连接，暂无数据"
              : agents.length
                ? agents
                    .slice(0, 3)
                    .map((a) => a.name)
                    .join(" · ")
                : "暂无可用 Agents"
          }
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 lg:gap-5">
        <Card className="gap-0 overflow-hidden py-0 lg:col-span-2">
          <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
            <CardTitle className="text-base">最近会话</CardTitle>
            <CardDescription>
              当前项目{activeProject ? `「${activeProject.name}」` : "（未选择）"}· 点击任意会话继续对话
            </CardDescription>
            <CardAction>
              <Button variant="outline" size="sm" asChild>
                <AppLink href="/chat">
                  <SquarePen />
                  新建对话
                </AppLink>
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="px-0">
            {sessionListLoading ? (
              <div className="space-y-4 p-5" data-testid="overview-sessions-loading">
                {[0, 1, 2, 3].map((index) => (
                  <div key={index} className="flex items-center gap-3">
                    <Skeleton className="size-icon-lg shrink-0 rounded-md" />
                    <div className="min-w-0 flex-1 space-y-2">
                      <Skeleton className="h-4 w-1/3" />
                      <Skeleton className="h-3 w-1/2" />
                    </div>
                    <Skeleton className="h-3 w-14" />
                  </div>
                ))}
              </div>
            ) : recent.length === 0 ? (
              <Empty className="py-10 md:py-12">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <MessageSquare />
                  </EmptyMedia>
                  <EmptyTitle>当前项目还没有会话</EmptyTitle>
                  <EmptyDescription>
                    {error
                      ? "后端未连接，暂时无法读取会话列表。"
                      : activeProject
                        ? `在「${activeProject.name}」中开始第一段对话，会话会出现在这里。`
                        : "选择或创建一个项目后开始第一段对话，会话会出现在这里。"}
                  </EmptyDescription>
                </EmptyHeader>
                <EmptyContent className="items-center">
                  <Button size="sm" asChild>
                    <AppLink href="/chat">
                      <SquarePen />
                      新建对话
                    </AppLink>
                  </Button>
                </EmptyContent>
              </Empty>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead className="h-control w-full pl-5 text-xs font-medium text-muted-foreground">
                      会话
                    </TableHead>
                    <TableHead className="hidden h-control w-20 text-right text-xs font-medium text-muted-foreground sm:table-cell">
                      消息数
                    </TableHead>
                    <TableHead className="h-control w-24 text-right text-xs font-medium text-muted-foreground">
                      更新时间
                    </TableHead>
                    <TableHead className="h-control w-10 pr-5">
                      <span className="sr-only">打开</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {recent.map((session) => (
                    <TableRow key={session.id} className="group relative cursor-pointer">
                      <TableCell className="w-full max-w-0 py-3 pl-5">
                        <div className="flex min-w-0 items-center gap-3">
                          <div className="flex size-icon-lg shrink-0 items-center justify-center rounded-md border bg-muted/40 text-muted-foreground">
                            <MessageSquare className="size-icon" />
                          </div>
                          <div className="min-w-0">
                            <AppLink
                              href={`/chat?session=${encodeURIComponent(session.id)}`}
                              className="block truncate text-sm font-medium outline-none after:absolute after:inset-0 focus-visible:underline"
                            >
                              {session.title}
                            </AppLink>
                            <span className="block truncate font-mono text-[11px] text-muted-foreground">
                              {session.id}
                            </span>
                          </div>
                        </div>
                      </TableCell>
                      <TableCell className="hidden py-3 text-right text-sm tabular-nums text-muted-foreground sm:table-cell">
                        {session.message_count}
                      </TableCell>
                      <TableCell
                        className="whitespace-nowrap py-3 text-right text-xs text-muted-foreground"
                        title={formatDateTime(session.updated_at)}
                      >
                        {formatRelativeTime(session.updated_at) || "—"}
                      </TableCell>
                      <TableCell className="py-3 pr-5 text-right text-muted-foreground">
                        <span className="sr-only" data-testid="overview-open-label">
                          打开会话：{session.title || session.id}
                        </span>
                        <ChevronRight
                          className="ml-auto size-icon transition-transform group-hover:translate-x-0.5"
                          aria-hidden="true"
                          data-testid="overview-open-chevron"
                        />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
          {sessions.length > RECENT_LIMIT ? (
            <CardFooter className="justify-between gap-2 border-t px-5 py-3 text-xs text-muted-foreground [.border-t]:pt-3">
              <span>
                仅显示最近 {RECENT_LIMIT} 条会话，共 {sessions.length} 条
              </span>
              <AppLink
                href="/chat"
                data-testid="overview-more-sessions-link"
                className="shrink-0 font-medium text-foreground hover:underline"
              >
                查看全部会话 →
              </AppLink>
            </CardFooter>
          ) : null}
        </Card>

        <Card className="gap-0 overflow-hidden py-0">
          <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
            <CardTitle className="text-base">当前环境</CardTitle>
            <CardDescription>来自后端的实时配置</CardDescription>
            <CardAction>
              <Button variant="ghost" size="icon-sm" asChild>
                <AppLink href="/settings" aria-label="打开设置" title="设置">
                  <Settings />
                </AppLink>
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="px-5 py-4">
            {loading && !meta ? (
              <div className="space-y-4 py-1">
                {[0, 1, 2, 3, 4].map((index) => (
                  <div key={index} className="flex items-center justify-between gap-4">
                    <Skeleton className="h-4 w-16" />
                    <Skeleton className="h-4 w-28" />
                  </div>
                ))}
              </div>
            ) : meta ? (
              <dl className="divide-y">
                <EnvRow
                  label="模型"
                  icon={Cpu}
                  href="/settings"
                  hrefTitle="前往设置查看 / 修改模型"
                  testId="overview-model-link"
                >
                  <span className="font-mono text-xs break-all" title={meta.model}>
                    {shortModelName(meta.model) || "—"}
                  </span>
                </EnvRow>
                <EnvRow
                  label="工作目录"
                  icon={FolderGit2}
                  href="/files"
                  hrefTitle="打开文件页浏览此工作目录"
                  testId="overview-cwd-link"
                >
                  <span className="font-mono text-xs break-all" title={meta.cwd}>
                    {meta.cwd || "—"}
                  </span>
                </EnvRow>
                <EnvRow
                  label="权限模式"
                  icon={Shield}
                  href="/settings"
                  hrefTitle="前往设置查看权限配置"
                  testId="overview-permission-link"
                >
                  {meta.permission_mode ? (
                    <Badge variant="outline" className="font-mono text-[11px] font-normal">
                      {meta.permission_mode}
                    </Badge>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </EnvRow>
                <EnvRow label="版本" icon={GitBranch}>
                  <span className="font-mono text-xs">{meta.version || "—"}</span>
                </EnvRow>
                <EnvRow label="协调器" icon={Bot}>
                  <Badge variant={meta.coordinator_mode ? "default" : "secondary"} className="text-[11px] font-normal">
                    {meta.coordinator_mode ? "已启用" : "未启用"}
                  </Badge>
                </EnvRow>
                <EnvRow label="默认模式" icon={Crosshair}>
                  <div className="flex flex-col gap-1 sm:items-end">
                    <AppLink
                      href="/chat"
                      title="前往新建对话选择运行模式"
                      className="rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                    >
                      <EngagementModeBadge mode={defaultEngagementMode} />
                    </AppLink>
                    <span className="max-w-56 text-[11px] leading-relaxed text-muted-foreground">
                      {engagementModeDescription(defaultEngagementMode)}
                      （后端默认模式；新建会话时可选择，未手动选择时使用）
                    </span>
                  </div>
                </EnvRow>
              </dl>
            ) : (
              <div className="py-8 text-center text-sm text-muted-foreground">暂未获取到环境信息</div>
            )}
          </CardContent>
          <CardFooter className="border-t px-5 py-3 text-xs text-muted-foreground [.border-t]:pt-3">
            <div className="flex w-full items-center justify-between gap-2">
              <span className="inline-flex min-w-0 items-center gap-2">
                <span
                  className={cn(
                    "size-2 shrink-0 rounded-full",
                    loading ? "bg-muted-foreground/50" : error || !meta ? "bg-destructive" : "bg-emerald-500",
                  )}
                />
                <span className="truncate">
                  {loading
                    ? "正在检查服务…"
                    : error || !meta
                      ? "服务未连接"
                      : `已连接 · ${cwdBasename(meta.cwd) || meta.name}`}
                </span>
              </span>
              <AppLink href="/settings" className="shrink-0 font-medium text-foreground hover:underline">
                全部设置
              </AppLink>
            </div>
          </CardFooter>
        </Card>
      </div>
    </PageContainer>
  );
}
