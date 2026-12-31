"use client";

import {
  BookOpen,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  CircleAlert,
  Download,
  History,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import {
  addDictionaryWords,
  clearDictionary,
  type DictionaryEntry,
  type DictionaryExtraction,
  type DictionaryScope,
  type DictionaryTargetScope,
  deleteDictionaryWord,
  exportDictionary,
  listDictionary,
  listDictionaryExtractions,
  triggerBlobDownload,
} from "@/lib/assets";
import { formatDateTime } from "@/lib/format";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

const SEARCH_DEBOUNCE_MS = 300;
const DICTIONARY_PAGE_SIZE = 50;
const EXTRACTION_PAGE_SIZE = 20;

const SCOPE_OPTIONS: ReadonlyArray<{ value: DictionaryScope; label: string; hint: string }> = [
  { value: "project", label: "项目字典", hint: "仅当前项目使用的词条" },
  { value: "global", label: "全局字典", hint: "所有项目共享的词条" },
  { value: "all", label: "全部", hint: "同时查看全局与项目字典" },
];

function parseWordInput(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const token of raw.split(/[\n\r,，;；\t ]+/)) {
    const word = token.trim();
    if (!word || seen.has(word)) continue;
    seen.add(word);
    out.push(word);
  }
  return out;
}

function dictionaryScopeLabel(scope: DictionaryEntry["scope"]): string {
  if (scope === "global") return "全局";
  if (scope === "project") return "项目";
  return "未知";
}

function extractionChannelLabel(extraction: DictionaryExtraction): string {
  return extraction.source_label || extraction.channel || "未知渠道";
}

function sourceSummary(entry: DictionaryEntry): string {
  if (entry.sources.length === 0) return "暂无来源详情";
  return entry.sources
    .map((source) => {
      const parts = [source.channel, source.domain].filter(Boolean);
      return parts.join(" · ");
    })
    .join("\n");
}

export interface AssetDictionaryTabProps {
  projectId: string;
  /** Incremented by the workspace while full collection runs to refresh lists live. */
  refreshNonce?: number;
}

export function AssetDictionaryTab({ projectId, refreshNonce = 0 }: AssetDictionaryTabProps) {
  const [scope, setScope] = React.useState<DictionaryScope>("project");
  const [searchInput, setSearchInput] = React.useState("");
  const [q, setQ] = React.useState("");
  const [offset, setOffset] = React.useState(0);
  const [listNonce, setListNonce] = React.useState(0);

  const [entries, setEntries] = React.useState<DictionaryEntry[]>([]);
  const [total, setTotal] = React.useState(0);
  const [listLoading, setListLoading] = React.useState(false);
  const [initialLoading, setInitialLoading] = React.useState(true);
  const [listError, setListError] = React.useState<string | null>(null);

  const [extractions, setExtractions] = React.useState<DictionaryExtraction[]>([]);
  const [extractionTotal, setExtractionTotal] = React.useState(0);
  const [extractionsLoading, setExtractionsLoading] = React.useState(false);
  const [extractionsInitialLoading, setExtractionsInitialLoading] = React.useState(true);
  const [extractionsError, setExtractionsError] = React.useState<string | null>(null);
  const [loadingMoreExtractions, setLoadingMoreExtractions] = React.useState(false);
  const [expandedExtractions, setExpandedExtractions] = React.useState<Set<string>>(new Set());

  const [addText, setAddText] = React.useState("");
  const [addTarget, setAddTarget] = React.useState<DictionaryTargetScope>("project");
  const [adding, setAdding] = React.useState(false);
  const [addError, setAddError] = React.useState<string | null>(null);

  const [deletingWord, setDeletingWord] = React.useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<DictionaryEntry | null>(null);
  const [deleteError, setDeleteError] = React.useState<string | null>(null);
  const [clearDialogOpen, setClearDialogOpen] = React.useState(false);
  const [clearing, setClearing] = React.useState(false);
  const [exporting, setExporting] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);

  const listSeqRef = React.useRef(0);
  const listAbortRef = React.useRef<AbortController | null>(null);
  const extractionSeqRef = React.useRef(0);
  const extractionAbortRef = React.useRef<AbortController | null>(null);
  const mountedRef = React.useRef(true);
  const extractionsRef = React.useRef(extractions);
  extractionsRef.current = extractions;
  const projectIdRef = React.useRef(projectId);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      listAbortRef.current?.abort();
      extractionAbortRef.current?.abort();
    };
  }, []);

  // Reset everything when switching project.
  React.useEffect(() => {
    if (projectIdRef.current === projectId) return;
    projectIdRef.current = projectId;
    setEntries([]);
    setTotal(0);
    setOffset(0);
    setScope("project");
    setSearchInput("");
    setQ("");
    setAddText("");
    setAddError(null);
    setExpandedExtractions(new Set());
    setExtractions([]);
    setExtractionTotal(0);
    setListNonce((value) => value + 1);
  }, [projectId]);

  // Debounce search input.
  React.useEffect(() => {
    const trimmed = searchInput.trim();
    if (trimmed === q) return;
    const timer = window.setTimeout(() => {
      setQ(trimmed);
      setOffset(0);
    }, SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [searchInput, q]);

  const fetchList = React.useCallback(async (): Promise<void> => {
    const seq = ++listSeqRef.current;
    listAbortRef.current?.abort();
    const controller = new AbortController();
    listAbortRef.current = controller;
    setListLoading(true);
    try {
      const res = await listDictionary({
        scope,
        project_id: scope === "global" ? undefined : projectId,
        q: q || undefined,
        offset,
        limit: DICTIONARY_PAGE_SIZE,
        signal: controller.signal,
      });
      if (!mountedRef.current || seq !== listSeqRef.current || controller.signal.aborted) return;
      setEntries(res.items);
      setTotal(res.total);
      setListError(null);
      if (res.items.length === 0 && res.total > 0 && offset > 0) {
        setOffset(Math.floor((res.total - 1) / DICTIONARY_PAGE_SIZE) * DICTIONARY_PAGE_SIZE);
      } else if (res.total === 0 && offset > 0) {
        setOffset(0);
      }
    } catch (error) {
      if (!mountedRef.current || seq !== listSeqRef.current || controller.signal.aborted || isAbortError(error)) {
        return;
      }
      setListError(errorMessage(error));
    } finally {
      if (mountedRef.current && seq === listSeqRef.current && !controller.signal.aborted) {
        setListLoading(false);
        setInitialLoading(false);
      }
    }
  }, [scope, projectId, q, offset]);

  const fetchExtractions = React.useCallback(
    async (mode: "reset" | "more" | "refresh"): Promise<void> => {
      const seq = ++extractionSeqRef.current;
      extractionAbortRef.current?.abort();
      const controller = new AbortController();
      extractionAbortRef.current = controller;
      if (mode === "more") setLoadingMoreExtractions(true);
      else setExtractionsLoading(true);
      try {
        const currentCount = extractionsRef.current.length;
        const requestOffset = mode === "more" ? currentCount : 0;
        const requestLimit = mode === "refresh" ? Math.max(EXTRACTION_PAGE_SIZE, currentCount) : EXTRACTION_PAGE_SIZE;
        const res = await listDictionaryExtractions({
          project_id: projectId,
          offset: requestOffset,
          limit: requestLimit,
          signal: controller.signal,
        });
        if (!mountedRef.current || seq !== extractionSeqRef.current || controller.signal.aborted) return;
        if (mode === "more") {
          setExtractions((prev) => {
            const seen = new Set(prev.map((item) => item.id));
            const appended = res.items.filter((item) => !seen.has(item.id));
            const next = [...prev, ...appended];
            extractionsRef.current = next;
            return next;
          });
        } else {
          extractionsRef.current = res.items;
          setExtractions(res.items);
        }
        setExtractionTotal(res.total);
        setExtractionsError(null);
      } catch (error) {
        if (
          !mountedRef.current ||
          seq !== extractionSeqRef.current ||
          controller.signal.aborted ||
          isAbortError(error)
        ) {
          return;
        }
        setExtractionsError(errorMessage(error));
      } finally {
        if (mountedRef.current && seq === extractionSeqRef.current && !controller.signal.aborted) {
          setExtractionsLoading(false);
          setExtractionsInitialLoading(false);
          setLoadingMoreExtractions(false);
        }
      }
    },
    [projectId],
  );

  const fetchListRef = React.useRef(fetchList);
  fetchListRef.current = fetchList;
  const fetchExtractionsRef = React.useRef(fetchExtractions);
  fetchExtractionsRef.current = fetchExtractions;

  // biome-ignore lint/correctness/useExhaustiveDependencies: listNonce is a deliberate manual-refresh trigger
  React.useEffect(() => {
    void fetchList();
    return () => {
      listAbortRef.current?.abort();
    };
  }, [fetchList, listNonce]);

  React.useEffect(() => {
    void fetchExtractions("reset");
    return () => {
      extractionAbortRef.current?.abort();
    };
  }, [fetchExtractions]);

  // Full-collection progress ticks refresh both lists (new words + new extraction records).
  const prevRefreshNonceRef = React.useRef(refreshNonce);
  React.useEffect(() => {
    if (prevRefreshNonceRef.current === refreshNonce) return;
    prevRefreshNonceRef.current = refreshNonce;
    void fetchListRef.current();
    void fetchExtractionsRef.current("refresh");
  }, [refreshNonce]);

  const handleScopeChange = (next: DictionaryScope) => {
    if (next === scope) return;
    setScope(next);
    setOffset(0);
    setEntries([]);
    setTotal(0);
    setListError(null);
    setInitialLoading(true);
    setListNonce((value) => value + 1);
  };

  const handleRefresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      setListNonce((value) => value + 1);
      await fetchExtractionsRef.current("refresh");
    } finally {
      if (mountedRef.current) setRefreshing(false);
    }
  };

  const handleAddWords = async () => {
    if (adding) return;
    const words = parseWordInput(addText);
    if (words.length === 0) {
      setAddError("请输入要添加的词条（每行一个或用逗号分隔）");
      return;
    }
    setAdding(true);
    setAddError(null);
    try {
      const res = await addDictionaryWords({
        project_id: addTarget === "project" ? projectId : undefined,
        words,
      });
      const targetLabel = addTarget === "project" ? "项目字典" : "全局字典";
      toast.success(`已写入${targetLabel}`, {
        description: `新增 ${res.added} 个词条，更新 ${res.updated} 个词条；当前共 ${res.total} 个`,
      });
      setAddText("");
      if (scope !== addTarget) {
        setScope(addTarget);
        setOffset(0);
        setEntries([]);
        setInitialLoading(true);
      }
      setListNonce((value) => value + 1);
    } catch (error) {
      setAddError(errorMessage(error));
    } finally {
      if (mountedRef.current) setAdding(false);
    }
  };

  const openDeleteDialog = (entry: DictionaryEntry) => {
    if (deletingWord) return;
    setDeleteTarget(entry);
    setDeleteError(null);
  };

  const handleConfirmDeleteWord = async () => {
    const entry = deleteTarget;
    if (!entry || deletingWord) return;
    setDeletingWord(entry.word);
    setDeleteError(null);
    try {
      const res =
        entry.scope === "global"
          ? await deleteDictionaryWord("global", undefined, entry.word)
          : await deleteDictionaryWord("project", projectId, entry.word);
      if (!mountedRef.current) return;
      setDeleteTarget(null);
      toast.success(`已删除词条「${entry.word}」`, {
        description:
          res.deleted > 0
            ? entry.scope === "global"
              ? `已从全局字典删除，项目字典中的同名词保持不变（共删除 ${res.deleted} 条记录）`
              : `已从当前项目字典删除，全局字典和其它项目不受影响（共删除 ${res.deleted} 条记录）`
            : "没有可删除的记录",
      });
      setListNonce((value) => value + 1);
    } catch (error) {
      if (!mountedRef.current) return;
      setDeleteError(errorMessage(error));
      toast.error("删除词条失败", { description: errorMessage(error) });
    } finally {
      if (mountedRef.current) setDeletingWord(null);
    }
  };

  const handleConfirmClear = async () => {
    if (clearing || scope === "all") return;
    setClearing(true);
    try {
      const res = await clearDictionary(
        scope === "global" ? "global" : "project",
        scope === "global" ? undefined : projectId,
      );
      setClearDialogOpen(false);
      setOffset(0);
      setEntries([]);
      setTotal(0);
      toast.success(scope === "global" ? "已清空全局字典" : "已清空项目字典", {
        description: res.deleted > 0 ? `共删除 ${res.deleted} 个词条` : "字典中暂无词条",
      });
      setListNonce((value) => value + 1);
    } catch (error) {
      toast.error("清空字典失败", { description: errorMessage(error) });
    } finally {
      if (mountedRef.current) setClearing(false);
    }
  };

  const handleExport = async () => {
    if (exporting) return;
    setExporting(true);
    try {
      const file = await exportDictionary({
        project_id: scope === "global" ? undefined : projectId,
        scope,
      });
      triggerBlobDownload(file.blob, file.filename);
      toast.success("字典已导出", { description: file.filename });
    } catch (error) {
      toast.error("导出字典失败", { description: errorMessage(error) });
    } finally {
      if (mountedRef.current) setExporting(false);
    }
  };

  const toggleExtraction = (id: string) => {
    setExpandedExtractions((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = Math.min(offset + entries.length, total);
  const canPrev = offset > 0;
  const canNext = offset + DICTIONARY_PAGE_SIZE < total;
  const canLoadMoreExtractions = extractions.length < extractionTotal;
  const clearScopeLabel = scope === "global" ? "全局字典" : "项目字典";
  const currentScopeHint = SCOPE_OPTIONS.find((option) => option.value === scope)?.hint ?? "";

  return (
    <div className="space-y-4" data-testid="asset-dictionary-tab">
      <Card className="gap-0 py-0" data-testid="dictionary-list-card">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 space-y-1">
              <CardTitle className="flex items-center gap-2 text-base">
                <BookOpen className="size-icon text-sky-500" aria-hidden="true" />
                字典
              </CardTitle>
              <CardDescription className="text-xs leading-relaxed">
                管理用于域名爆破与字典提取的词条。{currentScopeHint}；支持搜索、手动添加、删除、清空与导出。
              </CardDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void handleRefresh()}
              disabled={refreshing}
              data-testid="dictionary-refresh-btn"
              className="h-control-sm gap-1 text-xs"
            >
              <RefreshCw className={cn("size-icon", refreshing && "animate-spin")} aria-hidden="true" />
              刷新
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4 px-5 py-4">
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-md border border-border/70 p-0.5" role="tablist" aria-label="字典范围">
              {SCOPE_OPTIONS.map((option) => (
                <button
                  key={option.value}
                  type="button"
                  role="tab"
                  aria-selected={scope === option.value}
                  onClick={() => handleScopeChange(option.value)}
                  title={option.hint}
                  data-testid={`dictionary-scope-${option.value}`}
                  className={cn(
                    "h-control-sm rounded px-2.5 text-xs transition-colors",
                    scope === option.value
                      ? "bg-primary text-primary-foreground"
                      : "text-muted-foreground hover:bg-muted hover:text-foreground",
                  )}
                >
                  {option.label}
                </button>
              ))}
            </div>
            <div className="relative">
              <Search
                className="pointer-events-none absolute top-1/2 left-2 size-icon -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                value={searchInput}
                onChange={(event) => setSearchInput(event.target.value)}
                placeholder="搜索词条"
                aria-label="搜索字典词条"
                data-testid="dictionary-search-input"
                className="h-control-sm w-52 pl-7 text-xs"
              />
            </div>
            <span className="text-[11px] text-muted-foreground" data-testid="dictionary-total">
              共 {total} 个词条
            </span>
            <div className="ml-auto flex flex-wrap items-center gap-1.5">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void handleExport()}
                disabled={exporting}
                data-testid="dictionary-export-btn"
                className="h-control-sm gap-1 text-xs"
              >
                {exporting ? (
                  <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                ) : (
                  <Download className="size-icon" aria-hidden="true" />
                )}
                {exporting ? "导出中…" : "导出字典"}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setClearDialogOpen(true)}
                disabled={scope === "all" || clearing}
                title={scope === "all" ? "请先选择「全局字典」或「项目字典」后再清空" : `清空${clearScopeLabel}`}
                data-testid="dictionary-clear-btn"
                className="h-control-sm gap-1 text-xs text-destructive hover:bg-destructive/10 hover:text-destructive disabled:text-muted-foreground"
              >
                <Trash2 className="size-icon" aria-hidden="true" />
                清空{scope === "all" ? "字典" : clearScopeLabel}
              </Button>
            </div>
          </div>

          <div className="rounded-md border border-border/60 bg-muted/15 p-3" data-testid="dictionary-add-form">
            <div className="flex flex-wrap items-start gap-2">
              <Textarea
                value={addText}
                onChange={(event) => {
                  setAddText(event.target.value);
                  if (addError) setAddError(null);
                }}
                rows={2}
                placeholder="手动添加词条：每行一个或用逗号分隔，例如 dev、staging、api-test"
                aria-label="手动添加字典词条"
                data-testid="dictionary-add-input"
                className="min-h-16 min-w-56 flex-1 text-xs"
              />
              <div className="flex flex-col gap-1.5">
                <Select value={addTarget} onValueChange={(value) => setAddTarget(value as DictionaryTargetScope)}>
                  <SelectTrigger
                    size="sm"
                    aria-label="添加到哪个字典"
                    data-testid="dictionary-add-target"
                    className="h-control-sm w-32 text-xs"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="project">写入项目字典</SelectItem>
                    <SelectItem value="global">写入全局字典</SelectItem>
                  </SelectContent>
                </Select>
                <Button
                  type="button"
                  size="sm"
                  onClick={() => void handleAddWords()}
                  disabled={adding || !addText.trim()}
                  data-testid="dictionary-add-btn"
                  className="h-control-sm gap-1 text-xs"
                >
                  {adding ? (
                    <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  ) : (
                    <Plus className="size-icon" aria-hidden="true" />
                  )}
                  {adding ? "添加中…" : "添加词条"}
                </Button>
              </div>
            </div>
            {addError ? (
              <p className="mt-2 text-[11px] text-destructive" role="alert" data-testid="dictionary-add-error">
                {addError}
              </p>
            ) : null}
          </div>

          {listError ? (
            <div
              className="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
              role="status"
              data-testid="dictionary-error"
            >
              <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
              <span className="min-w-0 flex-1 break-words">加载字典失败：{listError}</span>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => setListNonce((value) => value + 1)}
                className="h-control-sm text-xs"
              >
                重试
              </Button>
            </div>
          ) : null}

          {initialLoading ? (
            <div className="space-y-2" role="status" aria-label="正在加载字典">
              {[0, 1, 2, 3].map((index) => (
                <Skeleton key={index} className="h-10 w-full rounded-md" />
              ))}
            </div>
          ) : entries.length === 0 ? (
            <p
              className="rounded-md border border-dashed border-border/70 px-4 py-8 text-center text-xs text-muted-foreground"
              data-testid="dictionary-empty"
            >
              {q ? `未找到包含「${q}」的词条` : scope === "global" ? "全局字典暂无词条" : "项目字典暂无词条"}
            </p>
          ) : (
            <div className="overflow-hidden rounded-md border border-border/60">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="text-xs">词条</TableHead>
                    <TableHead className="w-24 text-right text-xs">出现次数</TableHead>
                    <TableHead className="w-24 text-right text-xs">来源数</TableHead>
                    {scope === "all" ? <TableHead className="w-20 text-xs">范围</TableHead> : null}
                    <TableHead className="w-44 text-xs">最后更新</TableHead>
                    <TableHead className="w-20 text-right text-xs">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {entries.map((entry) => (
                    <TableRow key={`${entry.scope}:${entry.word}`} data-testid={`dictionary-row-${entry.word}`}>
                      <TableCell className="max-w-72 truncate font-mono text-xs" title={entry.word}>
                        {entry.word}
                      </TableCell>
                      <TableCell className="text-right text-xs tabular-nums">{entry.count}</TableCell>
                      <TableCell className="text-right text-xs tabular-nums" title={sourceSummary(entry)}>
                        {entry.source_count}
                      </TableCell>
                      {scope === "all" ? (
                        <TableCell>
                          <Badge variant="outline" className="px-1.5 py-0 text-[10px] font-normal">
                            {dictionaryScopeLabel(entry.scope)}
                          </Badge>
                        </TableCell>
                      ) : null}
                      <TableCell className="text-[11px] text-muted-foreground">
                        {entry.last_seen !== null ? formatDateTime(entry.last_seen) : "—"}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => openDeleteDialog(entry)}
                          disabled={deletingWord !== null}
                          aria-label={`删除词条 ${entry.word}`}
                          title={
                            entry.scope === "global"
                              ? "仅删除全局字典中的该词（项目字典不受影响）"
                              : "删除当前项目字典中的该词"
                          }
                          data-testid={`dictionary-delete-${entry.word}`}
                          className="text-muted-foreground hover:text-destructive"
                        >
                          {deletingWord === entry.word ? (
                            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                          ) : (
                            <Trash2 className="size-icon" aria-hidden="true" />
                          )}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
            <span>
              {total > 0 ? `第 ${rangeStart}-${rangeEnd} 条，共 ${total} 条` : "暂无数据"}
              {listLoading ? " · 刷新中…" : ""}
            </span>
            <div className="flex items-center gap-1">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setOffset((value) => Math.max(0, value - DICTIONARY_PAGE_SIZE))}
                disabled={!canPrev || listLoading}
                data-testid="dictionary-prev-btn"
                className="h-control-sm gap-1 text-xs"
              >
                <ChevronLeft className="size-icon" aria-hidden="true" />
                上一页
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setOffset((value) => value + DICTIONARY_PAGE_SIZE)}
                disabled={!canNext || listLoading}
                data-testid="dictionary-next-btn"
                className="h-control-sm gap-1 text-xs"
              >
                下一页
                <ChevronRight className="size-icon" aria-hidden="true" />
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      <Card className="gap-0 py-0" data-testid="dictionary-extractions-card">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 space-y-1">
              <CardTitle className="flex items-center gap-2 text-base">
                <History className="size-icon text-sky-500" aria-hidden="true" />
                字典提取记录
              </CardTitle>
              <CardDescription className="text-xs leading-relaxed">
                展示各渠道从域名字典中提取词条的处理情况。关闭「自动加入字典」时提取结果仅做记录、不会写入字典，并标记为「未自动加入」。
              </CardDescription>
            </div>
            <span className="text-[11px] text-muted-foreground" data-testid="dictionary-extractions-total">
              共 {extractionTotal} 条记录
            </span>
          </div>
        </CardHeader>
        <CardContent className="space-y-3 px-5 py-4">
          {extractionsError ? (
            <div
              className="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
              role="status"
              data-testid="dictionary-extractions-error"
            >
              <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
              <span className="min-w-0 flex-1 break-words">加载提取记录失败：{extractionsError}</span>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => void fetchExtractionsRef.current("refresh")}
                className="h-control-sm text-xs"
              >
                重试
              </Button>
            </div>
          ) : null}

          {extractionsInitialLoading ? (
            <div className="space-y-2" role="status" aria-label="正在加载提取记录">
              {[0, 1, 2].map((index) => (
                <Skeleton key={index} className="h-16 w-full rounded-md" />
              ))}
            </div>
          ) : extractions.length === 0 ? (
            <p
              className="rounded-md border border-dashed border-border/70 px-4 py-6 text-center text-xs text-muted-foreground"
              data-testid="dictionary-extractions-empty"
            >
              暂无字典提取记录
            </p>
          ) : (
            <ul className="space-y-2" data-testid="dictionary-extractions-list">
              {extractions.map((extraction) => {
                const expanded = expandedExtractions.has(extraction.id);
                return (
                  <li
                    key={extraction.id}
                    className="rounded-md border border-border/60 px-3 py-2.5"
                    data-testid={`dictionary-extraction-${extraction.id}`}
                  >
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                      <span className="text-xs font-medium text-foreground">
                        {extraction.time !== null ? formatDateTime(extraction.time) : "时间未知"}
                      </span>
                      <Badge variant="outline" className="px-1.5 py-0 text-[10px] font-normal">
                        {extractionChannelLabel(extraction)}
                      </Badge>
                      {extraction.root_domain ? (
                        <span className="font-mono text-[11px] text-muted-foreground" title="根域名">
                          {extraction.root_domain}
                        </span>
                      ) : null}
                      {!extraction.auto_added ? (
                        <Badge
                          variant="outline"
                          className="border-amber-500/30 bg-amber-500/10 px-1.5 py-0 text-[10px] font-normal text-amber-800 dark:text-amber-200"
                          data-testid={`dictionary-extraction-not-auto-${extraction.id}`}
                        >
                          未自动加入
                        </Badge>
                      ) : null}
                      <div className="ml-auto flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                        <span>
                          处理域名数 <span className="font-medium text-foreground">{extraction.domains_processed}</span>
                        </span>
                        <span>
                          新增词数{" "}
                          <span className="font-medium text-emerald-700 dark:text-emerald-300">
                            {extraction.new_words}
                          </span>
                        </span>
                        <span>
                          已有词数 <span className="font-medium text-foreground">{extraction.existing_words}</span>
                        </span>
                      </div>
                    </div>
                    <div className="mt-2">
                      <button
                        type="button"
                        onClick={() => toggleExtraction(extraction.id)}
                        disabled={extraction.words.length === 0}
                        aria-expanded={expanded}
                        data-testid={`dictionary-extraction-toggle-${extraction.id}`}
                        className={cn(
                          "inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline disabled:cursor-default disabled:text-muted-foreground disabled:no-underline",
                        )}
                      >
                        {expanded ? (
                          <ChevronUp className="size-icon" aria-hidden="true" />
                        ) : (
                          <ChevronDown className="size-icon" aria-hidden="true" />
                        )}
                        {extraction.words.length === 0
                          ? "暂无词条明细"
                          : expanded
                            ? "收起词条来源"
                            : `展开 ${extraction.words.length} 个词条来源`}
                      </button>
                      {expanded && extraction.words.length > 0 ? (
                        <ul
                          className="mt-2 space-y-1.5 rounded-md border border-border/50 bg-muted/15 p-2.5"
                          data-testid={`dictionary-extraction-words-${extraction.id}`}
                        >
                          {extraction.words.map((item) => (
                            <li key={item.word} className="flex flex-wrap items-start gap-x-2 gap-y-1 text-[11px]">
                              <span className="min-w-0 shrink-0 font-mono font-medium text-foreground">
                                {item.word}
                              </span>
                              <span className="text-muted-foreground">来源域名：</span>
                              {item.domains.length > 0 ? (
                                <span className="flex min-w-0 flex-wrap gap-1">
                                  {item.domains.map((domain) => (
                                    <Badge
                                      key={domain}
                                      variant="outline"
                                      className="px-1.5 py-0 font-mono text-[10px] font-normal"
                                    >
                                      {domain}
                                    </Badge>
                                  ))}
                                </span>
                              ) : (
                                <span className="text-muted-foreground">—</span>
                              )}
                            </li>
                          ))}
                        </ul>
                      ) : null}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}

          {canLoadMoreExtractions ? (
            <div className="flex justify-center">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void fetchExtractionsRef.current("more")}
                disabled={loadingMoreExtractions || extractionsLoading}
                data-testid="dictionary-extractions-more-btn"
                className="h-control-sm gap-1 text-xs"
              >
                {loadingMoreExtractions ? (
                  <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                ) : (
                  <ChevronDown className="size-icon" aria-hidden="true" />
                )}
                {loadingMoreExtractions ? "加载中…" : "加载更多提取记录"}
              </Button>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Dialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open && deletingWord) return;
          if (!open) {
            setDeleteTarget(null);
            setDeleteError(null);
          }
        }}
      >
        <DialogContent data-testid="dictionary-delete-dialog" showCloseButton={false} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <Trash2 className="size-icon text-destructive" aria-hidden="true" />
              {deleteTarget?.scope === "global"
                ? `删除全局词条「${deleteTarget.word}」？`
                : `删除项目词条「${deleteTarget?.word ?? ""}」？`}
            </DialogTitle>
            <DialogDescription className="text-xs leading-relaxed">
              {deleteTarget?.scope === "global"
                ? "删除全局词条将只删除全局字典中的该词，项目字典里的同一个词会保留，且不可撤销。"
                : "仅从当前项目字典中移除该词，不影响全局字典和其它项目，且不可撤销。"}
            </DialogDescription>
          </DialogHeader>
          {deleteError ? (
            <p
              role="alert"
              className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] leading-relaxed break-words text-destructive"
              data-testid="dictionary-delete-error"
            >
              删除失败：{deleteError}
            </p>
          ) : null}
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                setDeleteTarget(null);
                setDeleteError(null);
              }}
              disabled={deletingWord !== null}
              data-testid="dictionary-delete-cancel"
              className="h-control-sm text-xs"
            >
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => void handleConfirmDeleteWord()}
              disabled={deletingWord !== null}
              data-testid="dictionary-delete-confirm"
              className="h-control-sm gap-1 text-xs"
            >
              {deletingWord ? (
                <Loader2 className="size-icon animate-spin" aria-hidden="true" />
              ) : (
                <Trash2 className="size-icon" aria-hidden="true" />
              )}
              {deletingWord ? "删除中…" : "确认删除"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={clearDialogOpen}
        onOpenChange={(open) => {
          if (!clearing) setClearDialogOpen(open);
        }}
      >
        <DialogContent data-testid="dictionary-clear-dialog" showCloseButton={false} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <Trash2 className="size-icon text-destructive" aria-hidden="true" />
              清空{clearScopeLabel}？
            </DialogTitle>
            <DialogDescription className="text-xs leading-relaxed">
              {scope === "global"
                ? "此操作只清空全局字典，项目字典不受影响，且不可撤销。"
                : "此操作会永久清空当前项目字典中的全部词条，不影响全局字典和其它项目，且不可撤销。"}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setClearDialogOpen(false)}
              disabled={clearing}
              data-testid="dictionary-clear-cancel"
              className="h-control-sm text-xs"
            >
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => void handleConfirmClear()}
              disabled={clearing}
              data-testid="dictionary-clear-confirm"
              className="h-control-sm gap-1 text-xs"
            >
              {clearing ? (
                <Loader2 className="size-icon animate-spin" aria-hidden="true" />
              ) : (
                <Trash2 className="size-icon" aria-hidden="true" />
              )}
              {clearing ? "清空中…" : "确认清空"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
