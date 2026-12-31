"use client";

import { Check, CircleAlert, RefreshCw } from "lucide-react";
import { useTheme } from "next-themes";
import * as React from "react";
import { useAppStore } from "@/components/app-store";
import { BrandMark } from "@/components/brand-mark";
import { EngagementModeBadge } from "@/components/engagement-mode-badge";
import { PageContainer, PageHeader } from "@/components/page-chrome";
import { ConfigForm } from "@/components/settings/config-form";
import { ProjectEnvSettingsPanel } from "@/components/settings/project-env-panel";
import { ProviderSettingsPanel } from "@/components/settings/provider-settings-panel";
import { THEME_OPTIONS } from "@/components/theme-toggle";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Kbd } from "@/components/ui/kbd";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api";
import { type ConfigProviderKey, parseProviderHash } from "@/lib/config";
import { type AppConfig, getConfig } from "@/lib/config-api";
import { engagementModeDescription, normalizeEngagementMode } from "@/lib/engagement";
import { cn, errorMessage } from "@/lib/utils";

function InfoRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-1 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-start sm:justify-between sm:gap-6">
      <dt className="shrink-0 text-xs text-muted-foreground sm:w-28 sm:pt-1">{label}</dt>
      <dd className="min-w-0 flex-1 text-sm sm:text-right">{children}</dd>
    </div>
  );
}

function StatusBadge({ loading, error, hasMeta }: { loading: boolean; error: string | null; hasMeta: boolean }) {
  if (loading && !hasMeta) {
    return (
      <Badge variant="outline" className="gap-2 font-normal text-muted-foreground">
        <span className="size-2 rounded-full bg-muted-foreground/50" />
        正在检查
      </Badge>
    );
  }
  if (error || !hasMeta) {
    return (
      <Badge variant="outline" className="gap-2 border-destructive/30 font-normal text-destructive">
        <span className="size-2 rounded-full bg-destructive" />
        {error ? "连接异常" : "未连接"}
      </Badge>
    );
  }
  return (
    <Badge variant="outline" className="gap-2 font-normal text-muted-foreground">
      <span className="size-2 rounded-full bg-emerald-500" />
      运行中
    </Badge>
  );
}

function ConfigFormSkeleton() {
  return (
    <div role="status" className="space-y-5" aria-label="正在加载配置">
      {[0, 1, 2].map((card) => (
        <Card key={card} className="py-0">
          <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
            <Skeleton className="h-4 w-32" />
            <Skeleton className="h-3 w-56" />
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-5 px-5 py-5 md:grid-cols-2">
            {[0, 1, 2, 3].map((field) => (
              <div key={field} className="space-y-2">
                <Skeleton className="h-4 w-20" />
                <Skeleton className="h-control w-full" />
              </div>
            ))}
          </CardContent>
        </Card>
      ))}
    </div>
  );
}

export function SettingsPage() {
  const store = useAppStore();
  const { theme, setTheme } = useTheme();
  const [mounted, setMounted] = React.useState(false);

  const [config, setConfig] = React.useState<AppConfig | null>(null);
  const [configVersion, setConfigVersion] = React.useState(0);
  const [loadingConfig, setLoadingConfig] = React.useState(true);
  const [configError, setConfigError] = React.useState<{ status: number; message: string } | null>(null);
  const [formDirty, setFormDirty] = React.useState(false);
  const [activeTab, setActiveTab] = React.useState<"general" | "providers" | "env">("general");
  const [providerHighlight, setProviderHighlight] = React.useState<ConfigProviderKey | null>(null);
  const [providerHashNonce, setProviderHashNonce] = React.useState(0);

  React.useEffect(() => {
    setMounted(true);
  }, []);

  // Deep links like `/settings#provider-fofa` open 「测绘平台」; `#project-env` opens 「项目环境」.
  React.useEffect(() => {
    const syncHash = () => {
      const hash = window.location.hash.trim().toLowerCase();
      if (hash === "#project-env" || hash === "#env") {
        setActiveTab("env");
        setProviderHighlight(null);
        return;
      }
      const parsed = parseProviderHash(window.location.hash);
      if (!parsed) return;
      setActiveTab("providers");
      setProviderHighlight(parsed.provider);
      setProviderHashNonce((value) => value + 1);
    };
    syncHash();
    window.addEventListener("hashchange", syncHash);
    return () => window.removeEventListener("hashchange", syncHash);
  }, []);

  const selectSettingsTab = React.useCallback((next: "general" | "providers" | "env") => {
    setActiveTab(next);
    if (next !== "providers") setProviderHighlight(null);
    if (typeof window !== "undefined") {
      const hash = window.location.hash.toLowerCase();
      if (hash.startsWith("#provider") || hash === "#project-env" || hash === "#env") {
        try {
          window.history.replaceState(window.history.state, "", `${window.location.pathname}${window.location.search}`);
        } catch {
          // History API unavailable — ignore.
        }
      }
    }
  }, []);

  const loadConfig = React.useCallback(async () => {
    setLoadingConfig(true);
    setConfigError(null);
    setFormDirty(false);
    // Refresh the shared store meta alongside the editable config so sidebar/overview/chat pick
    // up the current model + reasoning effort after a reload (or save).
    const [configResult] = await Promise.allSettled([getConfig(), store.refreshMeta()]);
    if (configResult.status === "fulfilled") {
      setConfig(configResult.value);
      setConfigVersion((value) => value + 1);
      setConfigError(null);
    } else {
      setConfig(null);
      const reason: unknown = configResult.reason;
      setConfigError({
        status: reason instanceof ApiError ? reason.status : 0,
        message: errorMessage(reason),
      });
    }
    setLoadingConfig(false);
  }, [store.refreshMeta]);

  React.useEffect(() => {
    void loadConfig();
  }, [loadConfig]);

  const handleReload = React.useCallback(() => {
    if (formDirty && !window.confirm("当前有未保存的配置更改，重新加载将丢弃这些更改。确定继续吗？")) {
      return;
    }
    void loadConfig();
  }, [formDirty, loadConfig]);

  const meta = store.meta;
  const defaultEngagementMode = normalizeEngagementMode(meta?.engagement_mode);
  const modelOptions = React.useMemo(() => {
    const list = store.meta?.models.map((item) => item.id) ?? [];
    return Array.from(new Set(list));
  }, [store.meta]);
  const modelInfos = React.useMemo(() => store.meta?.models ?? [], [store.meta]);

  return (
    <PageContainer>
      <PageHeader
        title="设置"
        description="调整模型、权限、上下文压缩、Shell 与浏览器等运行参数，以及测绘平台 Key 与控制台外观。"
        actions={
          activeTab === "general" ? (
            <Button type="button" variant="outline" size="sm" onClick={handleReload} disabled={loadingConfig}>
              <RefreshCw className={loadingConfig ? "animate-spin" : undefined} />
              重新加载配置
            </Button>
          ) : undefined
        }
      />

      <div
        role="tablist"
        aria-label="设置分类"
        className="flex flex-wrap gap-1 self-start rounded-md border border-border/60 bg-muted/30 p-1"
        data-testid="settings-tabs"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "general"}
          onClick={() => selectSettingsTab("general")}
          data-testid="settings-tab-general"
          className={cn(
            "inline-flex h-control-sm items-center rounded-sm px-3 text-xs transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
            activeTab === "general"
              ? "bg-background font-medium text-foreground shadow-xs"
              : "text-muted-foreground hover:bg-background/60 hover:text-foreground",
          )}
        >
          通用设置
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "providers"}
          onClick={() => selectSettingsTab("providers")}
          data-testid="settings-tab-providers"
          className={cn(
            "inline-flex h-control-sm items-center rounded-sm px-3 text-xs transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
            activeTab === "providers"
              ? "bg-background font-medium text-foreground shadow-xs"
              : "text-muted-foreground hover:bg-background/60 hover:text-foreground",
          )}
        >
          测绘平台
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "env"}
          onClick={() => selectSettingsTab("env")}
          data-testid="settings-tab-env"
          className={cn(
            "inline-flex h-control-sm items-center rounded-sm px-3 text-xs transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
            activeTab === "env"
              ? "bg-background font-medium text-foreground shadow-xs"
              : "text-muted-foreground hover:bg-background/60 hover:text-foreground",
          )}
        >
          项目环境
        </button>
      </div>

      {activeTab === "general" ? (
        <>
          {loadingConfig && !config ? <ConfigFormSkeleton /> : null}

          {configError && !config ? (
            <Card className="border-destructive/30 bg-destructive/5 py-0 shadow-none">
              <CardContent className="flex flex-col gap-4 px-5 py-5 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-3">
                  <CircleAlert className="size-icon shrink-0 icon-first-line text-destructive" />
                  <div className="space-y-1">
                    <p className="text-sm font-medium text-foreground">无法加载可编辑配置</p>
                    <p className="text-xs text-muted-foreground">
                      {configError.status === 401
                        ? "后端要求 Web 访问令牌：请在弹出的令牌对话框中输入令牌（见 ~/.0xsy/web-token 或 OXSY_HOME/web-token），或刷新后用 /?token=<令牌> 打开。"
                        : configError.status === 404
                          ? "当前后端可能未升级到支持配置接口的版本，暂不支持在线修改配置。"
                          : configError.message}
                    </p>
                    <p className="text-xs text-muted-foreground">下方仍可查看只读环境信息。</p>
                  </div>
                </div>
                <Button type="button" variant="outline" size="sm" onClick={handleReload}>
                  <RefreshCw />
                  重试
                </Button>
              </CardContent>
            </Card>
          ) : null}

          {config ? (
            <ConfigForm
              key={configVersion}
              initialConfig={config}
              modelOptions={modelOptions}
              models={modelInfos}
              onDirtyChange={setFormDirty}
              onSaved={async () => {
                await store.refreshMeta();
              }}
            />
          ) : null}

          {/* 只读环境与原有偏好信息 */}
          <div className="grid grid-cols-1 gap-4 pt-2 lg:grid-cols-3 lg:gap-5">
            <Card className="gap-0 overflow-hidden py-0 lg:col-span-2">
              <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
                <CardTitle className="text-base">环境信息（只读）</CardTitle>
                <CardDescription>来自后端 /api/meta 的只读运行时信息</CardDescription>
              </CardHeader>
              <CardContent className="px-5 py-4">
                {store.error && !meta ? (
                  <div className="mb-4 flex flex-col gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-3 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
                    <span className="flex items-start gap-2">
                      <CircleAlert className="size-icon shrink-0 icon-first-line text-destructive" />
                      无法连接后端服务，环境信息暂不可用。
                    </span>
                    <button
                      type="button"
                      onClick={() => void store.refreshMeta()}
                      className="shrink-0 self-start font-medium text-foreground hover:underline sm:self-auto"
                    >
                      重试
                    </button>
                  </div>
                ) : null}
                {!meta && store.loading ? (
                  <div className="space-y-4 py-1">
                    {[0, 1, 2, 3, 4].map((index) => (
                      <div key={index} className="flex items-center justify-between gap-6">
                        <Skeleton className="h-4 w-20" />
                        <Skeleton className="h-4 w-48" />
                      </div>
                    ))}
                  </div>
                ) : (
                  <dl className="divide-y">
                    <InfoRow label="服务名称">
                      <span className="font-medium">{meta?.name || "—"}</span>
                    </InfoRow>
                    <InfoRow label="服务状态">
                      <StatusBadge loading={store.loading} error={store.error} hasMeta={Boolean(meta)} />
                    </InfoRow>
                    <InfoRow label="版本">
                      <span className="font-mono text-xs">{meta?.version || "—"}</span>
                    </InfoRow>
                    <InfoRow label="当前模型">
                      <span className="font-mono text-xs break-all">{meta?.model || "—"}</span>
                    </InfoRow>
                    <InfoRow label="模型目录">
                      <span className="text-xs text-muted-foreground tabular-nums">
                        {meta ? `${meta.models?.length ?? 0} 个可用模型` : "—"}
                      </span>
                    </InfoRow>
                    <InfoRow label="工作目录">
                      <span className="font-mono text-xs break-all">{meta?.cwd || "—"}</span>
                    </InfoRow>
                    <InfoRow label="协调器模式">
                      {meta ? (
                        <Badge
                          variant={meta.coordinator_mode ? "default" : "secondary"}
                          className="text-[11px] font-normal"
                        >
                          {meta.coordinator_mode ? "已启用" : "未启用"}
                        </Badge>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </InfoRow>
                    <InfoRow label="默认模式">
                      {meta ? (
                        <div className="flex flex-col gap-1 sm:items-end">
                          <EngagementModeBadge mode={defaultEngagementMode} />
                          <p className="max-w-md text-[11px] leading-relaxed text-muted-foreground">
                            {engagementModeDescription(defaultEngagementMode)}
                            （后端默认模式；新建会话时可选择，未手动选择时使用）
                          </p>
                        </div>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </InfoRow>
                    <InfoRow label="可用能力">
                      <span className="text-xs text-muted-foreground tabular-nums">
                        {meta
                          ? `${meta.tools?.length ?? 0} 个工具 · ${meta.skills?.length ?? 0} 个技能 · ${meta.agents?.length ?? 0} 个 Agents`
                          : "—"}
                      </span>
                    </InfoRow>
                  </dl>
                )}
              </CardContent>
            </Card>

            <div className="flex flex-col gap-4 lg:gap-5">
              <Card className="gap-0 overflow-hidden py-0">
                <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
                  <CardTitle className="text-base">外观</CardTitle>
                  <CardDescription>选择控制台配色</CardDescription>
                </CardHeader>
                <CardContent className="px-5 py-4">
                  <fieldset className="grid grid-cols-3 gap-2">
                    <legend className="sr-only">界面主题</legend>
                    {THEME_OPTIONS.map(({ value, label, icon: Icon }) => {
                      const selected = mounted && theme === value;
                      return (
                        <button
                          key={value}
                          type="button"
                          aria-pressed={selected}
                          onClick={() => setTheme(value)}
                          className={cn(
                            "relative flex flex-col items-center gap-2 rounded-md border px-2 py-3 text-xs font-medium transition-colors outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50",
                            selected
                              ? "border-foreground bg-accent text-accent-foreground"
                              : "border-border text-muted-foreground hover:bg-accent/50 hover:text-foreground",
                          )}
                        >
                          <Icon className="size-icon" />
                          {label}
                          {selected ? (
                            <span className="absolute top-2 right-2 flex size-icon-md items-center justify-center rounded-full bg-foreground text-background">
                              <Check className="size-icon" />
                            </span>
                          ) : null}
                        </button>
                      );
                    })}
                  </fieldset>
                  <p className="mt-3 text-xs leading-relaxed text-muted-foreground">
                    默认跟随操作系统自动切换浅色 / 深色主题，也可以手动固定为浅色或深色。
                  </p>
                </CardContent>
              </Card>

              <Card className="gap-0 overflow-hidden py-0">
                <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
                  <CardTitle className="text-base">关于</CardTitle>
                  <CardDescription>0xSY Agent 平台控制台</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4 px-5 py-4">
                  <div className="flex items-center gap-3">
                    <div className="flex size-icon-xl shrink-0 items-center justify-center rounded-md bg-primary text-primary-foreground">
                      <BrandMark className="size-icon-xl" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-sm font-semibold tracking-tight">0xSY Agent</p>
                      <p className="text-xs text-muted-foreground">版本 {meta?.version || "—"} · Agent 平台控制台</p>
                    </div>
                  </div>
                  <div className="space-y-2 border-t pt-3 text-xs text-muted-foreground">
                    <div className="flex items-center justify-between gap-3">
                      <span>命令面板</span>
                      <span className="flex items-center gap-1">
                        <Kbd>⌘K</Kbd>
                        <span>/</span>
                        <Kbd>Ctrl K</Kbd>
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-3">
                      <span>折叠侧边栏</span>
                      <span className="flex items-center gap-1">
                        <Kbd>⌘B</Kbd>
                        <span>/</span>
                        <Kbd>Ctrl B</Kbd>
                      </span>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>
          </div>
        </>
      ) : activeTab === "env" ? (
        <ProjectEnvSettingsPanel />
      ) : (
        <ProviderSettingsPanel
          key={`${providerHighlight ?? "none"}-${providerHashNonce}`}
          highlightKey={providerHighlight}
        />
      )}
    </PageContainer>
  );
}
