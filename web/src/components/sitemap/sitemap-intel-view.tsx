"use client";

import {
  Check,
  CircleAlert,
  Copy,
  Cpu,
  ExternalLink,
  FileSearch,
  Globe,
  KeyRound,
  Loader2,
  Radar,
  RefreshCw,
  Search,
  Settings2,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { isStaleScopeError } from "@/lib/api-scope";
import { formatDateTime } from "@/lib/format";
import {
  buildSearchSuggestions,
  confidenceLabel,
  domainSourceLabel,
  fetchSessionJsIntel,
  formatConfigContent,
  type JsIntelBundle,
  type JsIntelEntryMeta,
  type JsSecretCandidate,
  scriptFileName,
  secretKindLabel,
  TECH_GROUPS,
  trafficEntryHref,
} from "@/lib/js-intel";
import { cn, copyText, errorMessage, isAbortError } from "@/lib/utils";

export interface SitemapIntelViewProps {
  sessionId: string | null;
  /** Resolved project filter from the panel (`null` = all projects); used for source annotation. */
  projectId?: string | null;
}

interface IntelHookState {
  sessionId: string | null;
  bundle: JsIntelBundle | null;
  loading: boolean;
  error: string | null;
}

function useSessionJsIntel(sessionId: string | null, refreshKey: number | string, projectId: string | null) {
  const [state, setState] = React.useState<IntelHookState>({
    sessionId,
    bundle: null,
    loading: Boolean(sessionId),
    error: null,
  });
  const [retryNonce, setRetryNonce] = React.useState(0);
  const projectIdRef = React.useRef<string | null>(projectId);
  projectIdRef.current = projectId;

  React.useEffect(() => {
    void refreshKey;
    void retryNonce;
    if (!sessionId) {
      setState({ sessionId: null, bundle: null, loading: false, error: null });
      return;
    }
    const controller = new AbortController();
    setState((prev) =>
      prev.sessionId === sessionId
        ? { ...prev, loading: true, error: null }
        : { sessionId, bundle: null, loading: true, error: null },
    );
    fetchSessionJsIntel(sessionId, controller.signal, projectId)
      .then((bundle) => {
        if (controller.signal.aborted) return;
        setState({ sessionId, bundle, loading: false, error: null });
      })
      .catch((error) => {
        if (controller.signal.aborted || isAbortError(error)) return;
        // 403 from a superseded project/session scope: discard silently.
        if (isStaleScopeError(error, { projectId, sessionId }, { projectId: projectIdRef.current, sessionId })) {
          return;
        }
        setState((prev) => ({
          sessionId,
          bundle: prev.sessionId === sessionId ? prev.bundle : null,
          loading: false,
          error: errorMessage(error),
        }));
      });
    return () => controller.abort();
  }, [sessionId, refreshKey, retryNonce, projectId]);

  const refresh = React.useCallback(() => setRetryNonce((n) => n + 1), []);
  return { ...state, refresh };
}

function SourceMeta({ meta }: { meta: JsIntelEntryMeta | null }) {
  if (!meta) return null;
  const when = meta.updated_at_ms > 0 ? formatDateTime(meta.updated_at_ms) : "";
  return (
    <span
      className="text-[10px] text-muted-foreground"
      title={`黑板 key: ${meta.key}\n作者: ${meta.author}${when ? `\n更新: ${when}` : ""}`}
    >
      {when ? `更新于 ${when}` : "已写入黑板"}
    </span>
  );
}

function SectionHeader({
  icon,
  title,
  description,
  meta,
  right,
}: {
  icon: React.ReactNode;
  title: string;
  description?: string;
  meta?: JsIntelEntryMeta | null;
  right?: React.ReactNode;
}) {
  return (
    <div className="mb-2 flex flex-wrap items-start justify-between gap-2">
      <div className="flex min-w-0 items-start gap-2">
        <span className="shrink-0 text-muted-foreground">{icon}</span>
        <div className="min-w-0">
          <h3 className="text-xs font-semibold tracking-tight">{title}</h3>
          {description ? <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">{description}</p> : null}
          <SourceMeta meta={meta ?? null} />
        </div>
      </div>
      {right ? <div className="flex shrink-0 items-center gap-2">{right}</div> : null}
    </div>
  );
}

function EmptyInline({ text }: { text: string }) {
  return (
    <div className="rounded-lg border border-dashed px-3 py-4 text-center text-[11px] text-muted-foreground">
      {text}
    </div>
  );
}

function ParseErrorNote({ meta }: { meta: JsIntelEntryMeta | null }) {
  return (
    <div className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] text-destructive">
      <CircleAlert className="size-icon shrink-0 icon-first-line" />
      <span className="min-w-0 break-all">黑板条目 {meta?.key ?? "intel"} 不是有效的 JSON 契约，已跳过解析。</span>
    </div>
  );
}

function TruncatedNote({ text }: { text: string }) {
  return (
    <p className="mb-2 rounded-md border border-dashed border-border bg-muted/30 px-2 py-1 text-[10px] text-muted-foreground">
      {text}
    </p>
  );
}

// ---------------------------------------------------------------------------
// Tech stack
// ---------------------------------------------------------------------------

function TechStackSection({ bundle }: { bundle: JsIntelBundle }) {
  const { data, meta, parseError } = bundle.tech;
  const total = data ? data.frontend.length + data.backend.length + data.waf.length + data.components.length : 0;
  return (
    <section data-testid="sitemap-intel-tech">
      <SectionHeader
        icon={<Cpu className="size-icon shrink-0 icon-first-line" />}
        title="技术栈与指纹"
        description="来自 JS 源码与抓包响应头的框架 / 后端 / WAF / 组件识别（悬停徽章可看证据）。"
        meta={meta}
      />
      {parseError ? (
        <ParseErrorNote meta={meta} />
      ) : !data ? (
        <EmptyInline text="尚未识别到技术栈指纹。" />
      ) : (
        <>
          {data.truncated ? <TruncatedNote text="技术栈命中过多，黑板已截断部分条目。" /> : null}
          <div className="grid min-w-0 gap-2 sm:grid-cols-2">
            {TECH_GROUPS.map((group) => {
              const hits = data[group.key];
              return (
                <Card
                  key={group.key}
                  data-testid={`sitemap-intel-tech-${group.key}`}
                  className="min-w-0 gap-2 rounded-lg py-3"
                >
                  <CardHeader className="px-3">
                    <CardTitle className="flex items-center justify-between gap-2 text-[11px] font-semibold">
                      <span>{group.label}</span>
                      <span className="font-mono text-[10px] font-normal text-muted-foreground">{hits.length}</span>
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="px-3">
                    {hits.length === 0 ? (
                      <p className="text-[11px] text-muted-foreground">暂无命中</p>
                    ) : (
                      <ul className="flex flex-wrap gap-1">
                        {hits.map((hit) => {
                          const label = hit.version ? `${hit.name} ${hit.version}` : hit.name;
                          const title = [
                            hit.evidence ? `证据：${hit.evidence}` : "",
                            hit.confidence ? `置信度：${confidenceLabel(hit.confidence)}` : "",
                            hit.version_source ? `版本来源：${hit.version_source}` : "",
                          ]
                            .filter(Boolean)
                            .join("\n");
                          return (
                            <li key={`${hit.name}|${hit.version ?? ""}|${hit.evidence}`} className="min-w-0 max-w-full">
                              <Badge
                                variant="secondary"
                                title={title || label}
                                className="max-w-full rounded-full bg-muted/70 text-[11px] font-normal"
                              >
                                <span className="truncate">{label}</span>
                              </Badge>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </CardContent>
                </Card>
              );
            })}
          </div>
          {total === 0 ? <p className="mt-2 text-[10px] text-muted-foreground">四类指纹均无命中。</p> : null}
        </>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

function SecretsSection({ bundle }: { bundle: JsIntelBundle }) {
  const { data, meta, parseError } = bundle.secrets;
  const [kindFilter, setKindFilter] = React.useState("all");
  const [query, setQuery] = React.useState("");
  const items = React.useMemo(() => data?.items ?? [], [data]);

  const kinds = React.useMemo(() => {
    const set = new Set<string>();
    for (const item of items) set.add(item.kind);
    return Array.from(set).sort();
  }, [items]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (kindFilter !== "all" && item.kind !== kindFilter) return false;
      if (!q) return true;
      const haystack = [
        item.kind,
        secretKindLabel(item.kind),
        item.key_name ?? "",
        item.masked_value,
        item.snippet,
        item.script_url,
      ]
        .join("\n")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [items, kindFilter, query]);

  const hasTrafficLink = (item: JsSecretCandidate): item is JsSecretCandidate & { traffic_id: number } =>
    item.traffic_id !== null;

  return (
    <section data-testid="sitemap-intel-secrets">
      <SectionHeader
        icon={<KeyRound className="size-icon shrink-0 icon-first-line" />}
        title="凭据与配置线索 · 凭据候选"
        description="硬编码密钥 / 密码字段候选。黑板与界面只保留掩码值，原始密钥不会落盘或展示。"
        meta={meta}
        right={
          <span className="font-mono text-[10px] text-muted-foreground" data-testid="sitemap-intel-secrets-count">
            {filtered.length}/{items.length}
          </span>
        }
      />
      {parseError ? (
        <ParseErrorNote meta={meta} />
      ) : !data ? (
        <EmptyInline text="尚未提取到凭据候选。" />
      ) : items.length === 0 ? (
        <EmptyInline text="未发现硬编码凭据候选（已过滤占位值与空值）。" />
      ) : (
        <>
          {data.truncated ? <TruncatedNote text="凭据候选过多，黑板已截断（最多 50 条）。" /> : null}
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <Select value={kindFilter} onValueChange={setKindFilter}>
              <SelectTrigger
                size="sm"
                className="h-control-sm w-[152px] text-[11px]"
                data-testid="sitemap-intel-secret-kind-filter"
                aria-label="按凭据类型筛选"
              >
                <SelectValue placeholder="全部类型" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all" className="text-[11px]">
                  全部类型
                </SelectItem>
                {kinds.map((kind) => (
                  <SelectItem key={kind} value={kind} className="text-[11px]">
                    {secretKindLabel(kind)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <div className="relative min-w-[120px] flex-1 sm:max-w-[220px]">
              <Search className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索掩码 / 类型 / 文件…"
                data-testid="sitemap-intel-secret-search"
                aria-label="搜索凭据候选"
                className="h-control-sm rounded-sm pr-2 pl-6 text-[11px]"
              />
            </div>
          </div>
          {filtered.length === 0 ? (
            <EmptyInline text="当前筛选条件下没有凭据候选。" />
          ) : (
            <div className="min-w-0 overflow-hidden rounded-lg border">
              <Table className="w-full table-fixed text-[11px]">
                <TableHeader>
                  <TableRow className="bg-muted/30 hover:bg-muted/30">
                    <TableHead scope="col" className="h-control-sm w-[68px] px-2 text-[10px] sm:w-[96px]">
                      类型
                    </TableHead>
                    <TableHead scope="col" className="h-control-sm w-[44px] px-2 text-[10px]">
                      级别
                    </TableHead>
                    <TableHead scope="col" className="h-control-sm px-2 text-[10px]">
                      掩码值 / 片段
                    </TableHead>
                    <TableHead scope="col" className="hidden h-control-sm w-[132px] px-2 text-[10px] sm:table-cell">
                      来源
                    </TableHead>
                    <TableHead scope="col" className="h-control-sm w-[64px] px-2 text-[10px] sm:w-[76px]">
                      操作
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filtered.map((item) => {
                    const fileName = scriptFileName(item.script_url);
                    const kindLabel = secretKindLabel(item.kind);
                    const tier = item.tier.toUpperCase();
                    const keyId = `${item.kind}|${item.masked_value}|${item.script_url}|${item.line}`;
                    return (
                      <TableRow key={keyId} data-testid="sitemap-intel-secret-row" className="align-top">
                        <TableCell className="whitespace-normal px-2 py-2 align-top text-[11px]">
                          <span className="break-words">{kindLabel}</span>
                          {item.key_name ? (
                            <span
                              className="mt-1 block truncate font-mono text-[9px] text-muted-foreground"
                              title={item.key_name}
                            >
                              {item.key_name}
                            </span>
                          ) : null}
                        </TableCell>
                        <TableCell className="whitespace-normal px-2 py-2 align-top">
                          <Badge
                            variant={tier === "A" ? "default" : "outline"}
                            data-testid="sitemap-intel-secret-tier"
                            title={tier === "A" ? "A 级：高置信密钥格式" : "B 级：键值赋值线索"}
                            className="rounded-full px-2 py-0 font-mono text-[10px]"
                          >
                            {tier}
                          </Badge>
                        </TableCell>
                        <TableCell className="whitespace-normal px-2 py-2 align-top">
                          <code
                            className="block break-all font-mono text-[11px] leading-snug"
                            title={item.masked_value}
                            data-testid="sitemap-intel-secret-masked"
                          >
                            {item.masked_value}
                          </code>
                          {item.snippet ? (
                            <p
                              className="mt-1 line-clamp-2 break-all font-mono text-[9px] leading-snug text-muted-foreground"
                              title={item.snippet}
                            >
                              {item.snippet}
                            </p>
                          ) : null}
                          <p
                            className="mt-1 truncate font-mono text-[9px] text-muted-foreground sm:hidden"
                            title={item.script_url || fileName}
                          >
                            {fileName}
                            {item.line > 0 ? `:${item.line}` : ""}
                          </p>
                        </TableCell>
                        <TableCell className="hidden whitespace-normal px-2 py-2 align-top sm:table-cell">
                          <span
                            className="block truncate font-mono text-[10px] text-foreground"
                            title={item.script_url || fileName}
                          >
                            {fileName}
                          </span>
                          {item.line > 0 ? (
                            <span className="font-mono text-[9px] text-muted-foreground">第 {item.line} 行</span>
                          ) : null}
                        </TableCell>
                        <TableCell className="whitespace-normal px-2 py-2 align-top">
                          {hasTrafficLink(item) ? (
                            <AppLink
                              href={trafficEntryHref(item.traffic_id)}
                              data-testid={`sitemap-intel-secret-traffic-${item.traffic_id}`}
                              title={`在流量页定位并查看流量 #${item.traffic_id}`}
                              className="inline-flex items-center gap-1 rounded-full border bg-background px-2 py-1 font-mono text-[10px] text-foreground transition-colors hover:bg-accent"
                            >
                              流量 #{item.traffic_id}
                              <ExternalLink className="size-icon shrink-0" aria-hidden="true" />
                            </AppLink>
                          ) : (
                            <span className="font-mono text-[10px] text-muted-foreground">
                              {item.line > 0 ? `L${item.line}` : "—"}
                            </span>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Config blocks
// ---------------------------------------------------------------------------

function configBlockKey(block: { key: string; script_url: string }, index: number): string {
  // Backend dedupes config blocks by (key, content, script_url), so two blocks can share the
  // same key + script_url with different content; include the index to keep keys unique.
  return `${block.key}|${block.script_url}|${index}`;
}

function ConfigSection({ bundle }: { bundle: JsIntelBundle }) {
  const { data, meta, parseError } = bundle.configs;
  const items = React.useMemo(() => data?.items ?? [], [data]);
  const [openKey, setOpenKey] = React.useState<string | null>(null);
  const firstKey = items.length > 0 ? configBlockKey(items[0], 0) : null;
  const expandedKey = openKey ?? firstKey;

  return (
    <section data-testid="sitemap-intel-config">
      <SectionHeader
        icon={<Settings2 className="size-icon shrink-0 icon-first-line" />}
        title="配置对象与多环境"
        description="从 JS 提取的配置对象（已脱敏），含 baseURL / ApiUrl 等前后端拼接线索。"
        meta={meta}
        right={<span className="font-mono text-[10px] text-muted-foreground">{items.length}</span>}
      />
      {parseError ? (
        <ParseErrorNote meta={meta} />
      ) : !data ? (
        <EmptyInline text="尚未提取到配置对象。" />
      ) : items.length === 0 ? (
        <EmptyInline text="未发现 window.config / baseURL 等配置对象。" />
      ) : (
        <>
          {data.truncated ? <TruncatedNote text="配置对象过多，黑板已截断（最多 50 条）。" /> : null}
          <div className="space-y-2">
            {items.map((block, index) => {
              const keyId = configBlockKey(block, index);
              const open = expandedKey === keyId;
              const formatted = formatConfigContent(block.content);
              return (
                <div key={keyId} className="min-w-0 overflow-hidden rounded-lg border bg-muted/15">
                  <button
                    type="button"
                    aria-expanded={open}
                    data-testid="sitemap-intel-config-toggle"
                    onClick={() => setOpenKey(open ? "" : keyId)}
                    className="flex w-full items-center gap-2 px-2 py-2 text-left text-[11px] transition-colors hover:bg-muted/40"
                  >
                    <span className="min-w-0 flex-1 truncate font-mono font-medium text-foreground" title={block.key}>
                      {block.key}
                    </span>
                    <span
                      className="hidden max-w-[40%] truncate font-mono text-[10px] text-muted-foreground sm:block"
                      title={block.script_url}
                    >
                      {scriptFileName(block.script_url)}
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                      {open ? "收起" : "展开"}
                    </span>
                  </button>
                  {open ? (
                    <div className="min-w-0 border-t px-2 py-2">
                      <p className="mb-1 truncate font-mono text-[9px] text-muted-foreground" title={block.script_url}>
                        来源：{block.script_url || "内联脚本"}
                      </p>
                      <pre className="max-h-72 overflow-x-auto overflow-y-auto whitespace-pre rounded-sm border bg-background/80 p-2 font-mono text-xs leading-relaxed">
                        {formatted || "（空配置）"}
                      </pre>
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        </>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Subdomains
// ---------------------------------------------------------------------------

function SubdomainsSection({ bundle }: { bundle: JsIntelBundle }) {
  const { data, meta, parseError } = bundle.domains;
  const [onlyInScope, setOnlyInScope] = React.useState(true);
  const domains = React.useMemo(() => data?.domains ?? [], [data]);
  const inScopeCount = React.useMemo(() => domains.filter((d) => d.in_scope).length, [domains]);
  const visible = React.useMemo(
    () => (onlyInScope ? domains.filter((d) => d.in_scope) : domains),
    [domains, onlyInScope],
  );
  const hiddenOutOfScope = domains.length - visible.length;

  return (
    <section data-testid="sitemap-intel-subdomains">
      <SectionHeader
        icon={<Globe className="size-icon shrink-0 icon-first-line" />}
        title="子域与 Scope 线索"
        description="JS 中出现的域名 / 多环境 URL；授权内标记来自会话或项目 Scope。"
        meta={meta}
        right={
          <label
            htmlFor="sitemap-intel-in-scope-switch"
            className="flex cursor-pointer items-center gap-2 text-[10px] text-muted-foreground"
          >
            <Switch
              id="sitemap-intel-in-scope-switch"
              size="sm"
              checked={onlyInScope}
              onCheckedChange={setOnlyInScope}
              data-testid="sitemap-intel-in-scope-only"
              aria-label="只看授权内域名"
            />
            只看授权内
          </label>
        }
      />
      {parseError ? (
        <ParseErrorNote meta={meta} />
      ) : !data ? (
        <EmptyInline text="尚未提取到域名 / 子域线索。" />
      ) : domains.length === 0 ? (
        <EmptyInline text="JS 中未发现外部域名或子域引用。" />
      ) : (
        <>
          {data.truncated ? <TruncatedNote text="域名过多，黑板已截断部分条目。" /> : null}
          <p className="mb-2 text-[10px] text-muted-foreground">
            共 <span className="font-mono text-foreground">{domains.length}</span> 个域名，其中授权内{" "}
            <span className="font-mono text-foreground">{inScopeCount}</span> 个
            {onlyInScope && hiddenOutOfScope > 0 ? `（已隐藏 ${hiddenOutOfScope} 个 Scope 外域名）` : ""}
          </p>
          {visible.length === 0 ? (
            <EmptyInline text="没有 Scope 内的域名；关闭「只看授权内」可查看全部线索。" />
          ) : (
            <div className="min-w-0 overflow-hidden rounded-lg border">
              <Table className="w-full table-fixed text-[11px]">
                <TableHeader>
                  <TableRow className="bg-muted/30 hover:bg-muted/30">
                    <TableHead scope="col" className="h-control-sm px-2 text-[10px]">
                      域名
                    </TableHead>
                    <TableHead scope="col" className="h-control-sm w-[76px] px-2 text-[10px]">
                      授权范围
                    </TableHead>
                    <TableHead scope="col" className="hidden h-control-sm w-[128px] px-2 text-[10px] sm:table-cell">
                      来源
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {visible.map((domain) => (
                    <TableRow key={domain.host} data-testid="sitemap-intel-domain-row">
                      <TableCell className="whitespace-normal px-2 py-2 align-top">
                        <span className="block break-all font-mono text-[11px]" title={domain.host}>
                          {domain.host}
                        </span>
                        {domain.url ? (
                          <span
                            className="mt-1 block truncate font-mono text-[9px] text-muted-foreground"
                            title={domain.url}
                          >
                            {domain.url}
                          </span>
                        ) : null}
                        <span className="mt-1 block truncate text-[9px] text-muted-foreground sm:hidden">
                          {domainSourceLabel(domain.source)} · {scriptFileName(domain.script_url)}
                        </span>
                      </TableCell>
                      <TableCell className="whitespace-normal px-2 py-2 align-top">
                        <span className="inline-flex items-center gap-1 text-[10px]">
                          <span
                            aria-hidden="true"
                            className={cn(
                              "size-2 shrink-0 rounded-full",
                              domain.in_scope ? "bg-emerald-500" : "bg-muted-foreground/40",
                            )}
                          />
                          <span className={domain.in_scope ? "text-foreground" : "text-muted-foreground"}>
                            {domain.in_scope ? "授权内" : "Scope 外"}
                          </span>
                        </span>
                      </TableCell>
                      <TableCell className="hidden whitespace-normal px-2 py-2 align-top sm:table-cell">
                        <span className="block truncate text-[10px] text-foreground">
                          {domainSourceLabel(domain.source)}
                        </span>
                        <span
                          className="block truncate font-mono text-[9px] text-muted-foreground"
                          title={domain.script_url}
                        >
                          {scriptFileName(domain.script_url)}
                        </span>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// FOFA / Hunter suggestions
// ---------------------------------------------------------------------------

function SearchSuggestionsSection({ bundle }: { bundle: JsIntelBundle }) {
  const tech = bundle.tech.data;
  const domains = React.useMemo(() => bundle.domains.data?.domains ?? [], [bundle.domains.data]);
  const suggestions = React.useMemo(
    () => buildSearchSuggestions(tech, domains, bundle.extras),
    [tech, domains, bundle.extras],
  );
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(
    () => () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    },
    [],
  );

  const handleCopy = async (key: string, text: string, label: string) => {
    const ok = await copyText(text);
    if (!ok) {
      toast.error("复制失败", { description: "剪贴板不可用" });
      return;
    }
    setCopiedKey(key);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => {
      copyTimerRef.current = null;
      setCopiedKey((cur) => (cur === key ? null : cur));
    }, 1500);
    toast.success(`已复制 ${label}`);
  };

  const blocks: Array<{ key: "fofa" | "hunter"; label: string; list: string[] }> = [
    { key: "fofa", label: "FOFA", list: suggestions.fofa },
    { key: "hunter", label: "Hunter", list: suggestions.hunter },
  ];
  const hasAny = suggestions.fofa.length > 0 || suggestions.hunter.length > 0;

  return (
    <section data-testid="sitemap-intel-search">
      <SectionHeader
        icon={<Radar className="size-icon shrink-0 icon-first-line" />}
        title="FOFA / Hunter 搜索建议"
        description="仅输出搜索语法建议，不调用任何外部搜索 API，避免指纹外泄与配额消耗。"
        right={
          <Badge variant="outline" className="rounded-full px-2 py-0 text-[10px] font-normal">
            {suggestions.provided ? "来自黑板" : "基于技术栈生成"}
          </Badge>
        }
      />
      {suggestions.stackSummary.length > 0 ? (
        <p className="mb-2 break-words text-[11px] text-muted-foreground">
          指纹摘要：
          <span className="text-foreground">{suggestions.stackSummary.join(" · ")}</span>
        </p>
      ) : null}
      {!hasAny ? (
        <EmptyInline text="暂无可生成的搜索建议（需先识别技术栈或提取到域名）。" />
      ) : (
        <div className="grid min-w-0 gap-2 sm:grid-cols-2">
          {blocks.map((block) => (
            <div key={block.key} className="min-w-0 rounded-lg border bg-muted/15 p-2">
              <div className="mb-1 flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium">{block.label}</span>
                {block.list.length > 0 ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    className="h-control-xs gap-1 px-2 text-[10px] font-normal text-muted-foreground"
                    data-testid={`sitemap-intel-copy-${block.key}`}
                    onClick={() => void handleCopy(block.key, block.list.join("\n"), `${block.label} 建议`)}
                  >
                    {copiedKey === block.key ? <Check className="size-icon" /> : <Copy className="size-icon" />}
                    {copiedKey === block.key ? "已复制" : "复制全部"}
                  </Button>
                ) : null}
              </div>
              {block.list.length === 0 ? (
                <p className="text-[10px] text-muted-foreground">暂无可用的 {block.label} 语法。</p>
              ) : (
                <ul className="space-y-1">
                  {block.list.map((query) => (
                    <li key={query} className="min-w-0">
                      <button
                        type="button"
                        title="点击复制该查询"
                        onClick={() => void handleCopy(`${block.key}:${query}`, query, `${block.label} 查询`)}
                        className="block w-full break-all rounded-sm border bg-background/70 px-2 py-1 text-left font-mono text-[10px] leading-relaxed transition-colors hover:bg-muted/60"
                      >
                        {query}
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Root view
// ---------------------------------------------------------------------------

export function SitemapIntelView(props: SitemapIntelViewProps) {
  const { sessionId, projectId = null } = props;
  const { sessions, projects } = useAppStore();
  const [refreshKey, setRefreshKey] = React.useState(0);
  const session = React.useMemo(
    () => (sessionId ? sessions.find((s) => s.id === sessionId) : undefined),
    [sessionId, sessions],
  );
  const sessionProjectId = session?.project_id ?? null;
  // Session-scoped blackboard request uses the session's own project (falling back to the
  // panel's project filter while the session is not in the loaded list yet).
  const requestProjectId = sessionProjectId ?? projectId;
  const {
    sessionId: stateSessionId,
    bundle,
    loading,
    error,
    refresh,
  } = useSessionJsIntel(sessionId, refreshKey, requestProjectId);
  // Never flash a previous session's intel while the new session's blackboard is loading.
  const stateCurrent = stateSessionId === sessionId;
  const visibleBundle = stateCurrent ? bundle : null;
  const visibleError = stateCurrent ? error : null;
  const visibleLoading = !stateCurrent || loading;
  const sessionProjectName =
    session?.project_name ??
    (sessionProjectId ? projects.find((p) => p.id === sessionProjectId)?.name : undefined) ??
    null;
  const filterProjectName = projectId ? (projects.find((p) => p.id === projectId)?.name ?? null) : null;
  const projectMismatch = Boolean(projectId && sessionProjectId && projectId !== sessionProjectId);

  const handleRefresh = React.useCallback(() => {
    setRefreshKey((k) => k + 1);
    refresh();
  }, [refresh]);

  const sourceLabel = sessionId
    ? `会话 ${session?.title?.trim() || sessionId.slice(0, 8)}${sessionProjectName ? ` · ${sessionProjectName}` : ""}`
    : "未选择会话";

  return (
    <div className="flex h-full min-h-0 flex-col" data-testid="sitemap-intel-view">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b bg-muted/20 px-3 py-2 text-[11px]">
        <FileSearch className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
        <span className="shrink-0 font-medium">JS 情报</span>
        <span
          className="min-w-0 max-w-[46%] truncate text-[10px] text-muted-foreground"
          title={sessionId ? `会话 ID: ${sessionId}` : undefined}
          data-testid="sitemap-intel-source"
        >
          来源：{sourceLabel}
          {visibleBundle?.boardUpdatedAt && visibleBundle.boardUpdatedAt > 0
            ? ` · ${formatDateTime(visibleBundle.boardUpdatedAt)}`
            : ""}
        </span>
        <span className="hidden shrink-0 text-[10px] text-muted-foreground sm:inline">黑板按会话存储</span>
        <Button
          type="button"
          variant="ghost"
          size="xs"
          className="ml-auto h-control-sm shrink-0 gap-1 px-2 text-[11px] font-normal text-muted-foreground"
          data-testid="sitemap-intel-refresh"
          title="重新读取会话黑板 intel:* 情报"
          aria-label="刷新 JS 情报"
          disabled={!sessionId || visibleLoading}
          onClick={handleRefresh}
        >
          <RefreshCw className={cn("size-icon", visibleLoading && "animate-spin")} />
          刷新
        </Button>
      </div>

      <div className="min-h-0 flex-1 overflow-x-hidden overflow-y-auto px-3 py-3">
        {!sessionId ? (
          <div
            className="flex flex-col items-center justify-center gap-2 rounded-xl border bg-background/50 px-4 py-10 text-center"
            data-testid="sitemap-intel-no-session"
          >
            <FileSearch className="size-icon-md shrink-0 text-muted-foreground" />
            <p className="text-xs font-medium">先选择一个会话，JS 情报按会话黑板存储</p>
            <p className="max-w-sm text-[11px] leading-relaxed text-muted-foreground">
              打开 /chat 中的会话后，Agent 调用 js_analyze 写入的 intel:* 情报会在这里展示；不同会话的黑板相互独立。
            </p>
          </div>
        ) : (
          <div className="mx-auto flex max-w-4xl flex-col gap-5">
            {projectMismatch ? (
              <div
                className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-200"
                data-testid="sitemap-intel-project-notice"
              >
                <CircleAlert className="size-icon shrink-0 icon-first-line" />
                <span className="min-w-0 break-words">
                  当前会话属于项目「{sessionProjectName ?? sessionProjectId}」，与路径图项目筛选
                  {filterProjectName ? `「${filterProjectName}」` : ""}
                  不一致。黑板只能按会话读取，以下情报仅来自当前会话。
                </span>
              </div>
            ) : null}

            {visibleError ? (
              <div
                className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] text-destructive"
                data-testid="sitemap-intel-error"
                role="alert"
              >
                <CircleAlert className="size-icon shrink-0" />
                <span className="min-w-0 flex-1 break-all">加载会话黑板失败：{visibleError}</span>
                <Button type="button" size="xs" variant="outline" onClick={handleRefresh}>
                  重试
                </Button>
              </div>
            ) : null}

            {visibleLoading && !visibleBundle ? (
              <div
                className="flex flex-col items-center justify-center gap-2 rounded-xl border bg-background/50 px-4 py-10 text-xs text-muted-foreground"
                data-testid="sitemap-intel-loading"
              >
                <Loader2 className="size-icon shrink-0 animate-spin" />
                正在读取会话黑板…
              </div>
            ) : null}

            {!visibleLoading && !visibleBundle && !visibleError ? <EmptyInline text="未读取到会话黑板数据。" /> : null}

            {visibleBundle && !visibleBundle.hasAnyIntel ? (
              <div
                className="flex flex-col items-center gap-2 rounded-xl border bg-background/50 px-4 py-8 text-center"
                data-testid="sitemap-intel-empty"
              >
                <FileSearch className="size-icon-md shrink-0 text-muted-foreground" />
                <p className="text-xs font-medium">尚未运行 js_analyze</p>
                <p className="max-w-md text-[11px] leading-relaxed text-muted-foreground">
                  在对话中让 Agent 调用 <code className="rounded-xs bg-muted px-2 py-0 font-mono">js_analyze</code>（如
                  <code className="rounded-xs bg-muted px-2 py-0 font-mono">action="analyze"</code>、
                  <code className="rounded-xs bg-muted px-2 py-0 font-mono">use_captured_js=true</code>
                  ，或指定目标 <code className="rounded-xs bg-muted px-2 py-0 font-mono">url</code>
                  ），分析结果会写入会话黑板 <code className="rounded-xs bg-muted px-2 py-0 font-mono">intel:*</code>
                  并自动出现在此页。
                </p>
                <p className="max-w-md text-[10px] leading-relaxed text-muted-foreground/80">
                  提示：端点写入路径图后可用语义标签（导出 / 上传 /
                  认证等）筛选隐藏接口；本页只读取会话黑板，不发起任何网络请求。
                </p>
              </div>
            ) : null}

            {visibleBundle?.hasAnyIntel ? (
              <>
                <TechStackSection bundle={visibleBundle} />
                <SecretsSection bundle={visibleBundle} />
                <ConfigSection bundle={visibleBundle} />
                <SubdomainsSection bundle={visibleBundle} />
                <SearchSuggestionsSection bundle={visibleBundle} />
              </>
            ) : null}
          </div>
        )}
      </div>
    </div>
  );
}

export default SitemapIntelView;
