"use client";

import { Check, CircleAlert, Key, Loader2, RefreshCw, Trash2, X, Zap } from "lucide-react";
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
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import {
  CONFIG_PROVIDER_ORDER,
  type ConfigProviderKey,
  getProviderKeyStatuses,
  PROVIDER_CONFIG_DEFS,
  type ProviderKeyStatusMap,
  type ProviderTestResult,
  saveProviderKey,
  testProviderConnection,
} from "@/lib/config";
import { cn, errorMessage, isAbortError } from "@/lib/utils";

export interface ProviderSettingsPanelProps {
  /** Platform to scroll to / briefly highlight (from `/settings#provider-<key>`). */
  highlightKey?: ConfigProviderKey | null;
}

export function ProviderSettingsPanel({ highlightKey = null }: ProviderSettingsPanelProps) {
  const [statuses, setStatuses] = React.useState<ProviderKeyStatusMap | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = React.useState(0);

  const [configKey, setConfigKey] = React.useState<ConfigProviderKey | null>(null);
  const [keyInput, setKeyInput] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [saveError, setSaveError] = React.useState<string | null>(null);

  const [clearKey, setClearKey] = React.useState<ConfigProviderKey | null>(null);
  const [clearing, setClearing] = React.useState(false);
  const [clearError, setClearError] = React.useState<string | null>(null);

  const [testingKey, setTestingKey] = React.useState<ConfigProviderKey | null>(null);
  const [testResults, setTestResults] = React.useState<Partial<Record<ConfigProviderKey, ProviderTestResult>>>({});
  const [highlighted, setHighlighted] = React.useState<ConfigProviderKey | null>(null);
  const highlightTimerRef = React.useRef<number | null>(null);

  const loadStatuses = React.useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setLoadError(null);
    try {
      const next = await getProviderKeyStatuses(signal);
      if (signal?.aborted) return;
      setStatuses(next);
    } catch (error) {
      if (signal?.aborted || isAbortError(error)) return;
      setLoadError(errorMessage(error));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadNonce is a deliberate manual-refresh trigger
  React.useEffect(() => {
    const controller = new AbortController();
    void loadStatuses(controller.signal);
    return () => controller.abort();
  }, [loadStatuses, reloadNonce]);

  // Scroll to and highlight the platform requested by the hash (`#provider-<key>`).
  // biome-ignore lint/correctness/useExhaustiveDependencies: statuses/reloadNonce retrigger scrolling once rows exist
  React.useEffect(() => {
    if (!highlightKey || !statuses) return;
    const row = document.getElementById(`provider-row-${highlightKey}`);
    if (row && typeof row.scrollIntoView === "function") {
      row.scrollIntoView({ block: "center", behavior: "smooth" });
    }
    setHighlighted(highlightKey);
    if (highlightTimerRef.current !== null) window.clearTimeout(highlightTimerRef.current);
    highlightTimerRef.current = window.setTimeout(() => {
      highlightTimerRef.current = null;
      setHighlighted(null);
    }, 3000);
    return () => {
      if (highlightTimerRef.current !== null) {
        window.clearTimeout(highlightTimerRef.current);
        highlightTimerRef.current = null;
      }
    };
  }, [highlightKey, statuses, reloadNonce]);

  const openConfig = (key: ConfigProviderKey) => {
    setConfigKey(key);
    setKeyInput("");
    setSaveError(null);
  };

  const closeConfig = (open: boolean) => {
    if (!open && saving) return;
    if (!open) {
      setConfigKey(null);
      setKeyInput("");
      setSaveError(null);
    }
  };

  const handleSaveKey = async () => {
    if (!configKey || saving) return;
    if (!keyInput.trim()) {
      setSaveError("请输入要保存的 Key");
      return;
    }
    setSaving(true);
    setSaveError(null);
    const target = configKey;
    try {
      const next = await saveProviderKey(target, keyInput);
      setStatuses(next);
      setConfigKey(null);
      setKeyInput("");
      toast.success(`${PROVIDER_CONFIG_DEFS[target].label} 配置已保存`, {
        description: "已立即生效，无需重启服务",
      });
    } catch (error) {
      setSaveError(errorMessage(error));
    } finally {
      setSaving(false);
    }
  };

  const handleClear = async () => {
    if (!clearKey || clearing) return;
    setClearing(true);
    setClearError(null);
    const target = clearKey;
    try {
      const next = await saveProviderKey(target, "");
      setStatuses(next);
      setClearKey(null);
      setTestResults((prev) => {
        const nextResults = { ...prev };
        delete nextResults[target];
        return nextResults;
      });
      toast.success(`${PROVIDER_CONFIG_DEFS[target].label} 的 Key 已清除`);
    } catch (error) {
      setClearError(errorMessage(error));
    } finally {
      setClearing(false);
    }
  };

  const handleTest = async (key: ConfigProviderKey) => {
    if (testingKey) return;
    setTestingKey(key);
    setTestResults((prev) => {
      const next = { ...prev };
      delete next[key];
      return next;
    });
    try {
      const result = await testProviderConnection(key);
      setTestResults((prev) => ({ ...prev, [key]: result }));
    } catch (error) {
      setTestResults((prev) => ({
        ...prev,
        [key]: { ok: false, latency_ms: null, error: errorMessage(error) },
      }));
    } finally {
      setTestingKey(null);
    }
  };

  const configDef = configKey ? PROVIDER_CONFIG_DEFS[configKey] : null;
  const clearDef = clearKey ? PROVIDER_CONFIG_DEFS[clearKey] : null;

  return (
    <div className="space-y-4" data-testid="provider-settings-panel">
      <Card className="gap-0 py-0">
        <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 space-y-1">
              <CardTitle className="flex items-center gap-2 text-base">
                <Key className="size-icon text-muted-foreground" aria-hidden="true" />
                测绘平台 Key 配置
              </CardTitle>
              <CardDescription className="text-xs leading-relaxed">
                配置 FOFA、360 Quake、鹰图（Hunter）、Shodan 与风鸟 API Key。保存后立即生效，无需重启服务；页面仅显示
                Key 末 4 位，输入框关闭后立即清空，Key 不会保存到浏览器存储。
              </CardDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setReloadNonce((value) => value + 1)}
              disabled={loading}
              data-testid="provider-settings-refresh"
              className="h-control-sm gap-1 text-xs"
            >
              <RefreshCw className={cn("size-icon", loading && "animate-spin")} aria-hidden="true" />
              刷新状态
            </Button>
          </div>
        </CardHeader>
        <CardContent className="px-5 py-4">
          {loading && !statuses ? (
            <div className="space-y-2" role="status" aria-label="正在加载测绘平台配置">
              {[0, 1, 2, 3, 4].map((index) => (
                <Skeleton key={index} className="h-16 w-full rounded-md" />
              ))}
            </div>
          ) : loadError && !statuses ? (
            <div
              className="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
              role="status"
              data-testid="provider-settings-error"
            >
              <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
              <span className="min-w-0 flex-1 break-words">加载测绘平台配置失败：{loadError}</span>
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => setReloadNonce((value) => value + 1)}
                className="h-control-sm gap-1 text-xs"
              >
                <RefreshCw className="size-icon" aria-hidden="true" />
                重试
              </Button>
            </div>
          ) : statuses ? (
            <div className="space-y-3">
              {loadError ? (
                <p className="text-[11px] text-amber-700 dark:text-amber-300" role="status">
                  刷新失败，显示的是上次状态：{loadError}
                </p>
              ) : null}
              <ul className="space-y-2">
                {CONFIG_PROVIDER_ORDER.map((key) => {
                  const def = PROVIDER_CONFIG_DEFS[key];
                  const status = statuses[key];
                  const testing = testingKey === key;
                  const result = testResults[key];
                  const isHighlighted = highlighted === key;
                  return (
                    <li
                      key={key}
                      id={`provider-row-${key}`}
                      data-testid={`provider-row-${key}`}
                      data-configured={status.configured ? "true" : "false"}
                      className={cn(
                        "flex flex-col gap-3 rounded-md border p-3 transition-colors sm:flex-row sm:items-center",
                        status.configured
                          ? "border-emerald-500/25 bg-emerald-500/[0.04]"
                          : "border-border/60 bg-muted/20",
                        isHighlighted && "border-primary/60 bg-primary/[0.07] ring-2 ring-primary/40",
                      )}
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-medium text-foreground">{def.label}</span>
                          {status.configured ? (
                            <Badge
                              variant="outline"
                              className="border-emerald-500/30 bg-emerald-500/10 font-normal text-emerald-700 dark:text-emerald-300"
                              data-testid={`provider-status-${key}`}
                            >
                              <Check className="size-icon" aria-hidden="true" />
                              已配置
                            </Badge>
                          ) : (
                            <Badge
                              variant="outline"
                              className="border-amber-500/30 bg-amber-500/10 font-normal text-amber-800 dark:text-amber-200"
                              data-testid={`provider-status-${key}`}
                            >
                              未配置
                            </Badge>
                          )}
                          {status.configured ? (
                            <span
                              className="font-mono text-[11px] text-muted-foreground"
                              title="Key 末 4 位"
                              data-testid={`provider-hint-${key}`}
                            >
                              末 4 位：{status.hint || "—"}
                            </span>
                          ) : null}
                        </div>
                        <p className="text-[11px] leading-relaxed text-muted-foreground">{def.description}</p>
                        {result ? (
                          <p
                            role={result.ok ? "status" : "alert"}
                            data-testid={`provider-test-result-${key}`}
                            className={cn(
                              "flex items-start gap-1 text-[11px] leading-relaxed",
                              result.ok ? "text-emerald-700 dark:text-emerald-300" : "text-destructive",
                            )}
                          >
                            {result.ok ? (
                              <>
                                <Check className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
                                <span>
                                  连接成功
                                  {result.latency_ms !== null ? `（耗时 ${result.latency_ms} ms）` : ""}
                                </span>
                              </>
                            ) : (
                              <>
                                <X className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
                                <span className="min-w-0 break-words">连接失败：{result.error || "未知错误"}</span>
                              </>
                            )}
                          </p>
                        ) : null}
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => openConfig(key)}
                          data-testid={`provider-config-btn-${key}`}
                          className="h-control-sm gap-1 text-xs"
                        >
                          <Key className="size-icon" aria-hidden="true" />
                          配置
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={!status.configured || testingKey !== null}
                          onClick={() => void handleTest(key)}
                          data-testid={`provider-test-btn-${key}`}
                          className="h-control-sm gap-1 text-xs"
                        >
                          {testing ? (
                            <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                          ) : (
                            <Zap className="size-icon" aria-hidden="true" />
                          )}
                          {testing ? "测试中…" : "测试连接"}
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          disabled={!status.configured || clearing}
                          onClick={() => {
                            setClearKey(key);
                            setClearError(null);
                          }}
                          data-testid={`provider-clear-btn-${key}`}
                          className="h-control-sm gap-1 text-xs text-destructive hover:bg-destructive/10 hover:text-destructive disabled:text-muted-foreground"
                        >
                          <Trash2 className="size-icon" aria-hidden="true" />
                          清除
                        </Button>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Dialog open={configKey !== null} onOpenChange={closeConfig}>
        <DialogContent data-testid="provider-key-dialog" showCloseButton={false} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <Key className="size-icon text-muted-foreground" aria-hidden="true" />
              配置 {configDef?.label ?? ""} Key
            </DialogTitle>
            <DialogDescription className="text-xs leading-relaxed">
              输入新的 API
              Key，保存后立即生效，无需重启服务。输入内容不会回显，关闭弹窗后立即清空，也不会保存到浏览器存储。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label htmlFor="provider-key-input" className="text-xs">
              API Key
            </Label>
            <Input
              id="provider-key-input"
              type="password"
              autoComplete="new-password"
              spellCheck={false}
              autoFocus
              value={keyInput}
              onChange={(event) => setKeyInput(event.target.value)}
              disabled={saving}
              placeholder="输入新的 Key"
              aria-invalid={Boolean(saveError)}
              data-testid="provider-key-input"
              className="font-mono text-xs"
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  void handleSaveKey();
                }
              }}
            />
            {saveError ? (
              <p
                role="alert"
                className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] leading-relaxed break-words text-destructive"
                data-testid="provider-key-error"
              >
                保存失败：{saveError}
              </p>
            ) : (
              <p className="text-[11px] leading-relaxed text-muted-foreground">
                Key 仅用于后端调用对应平台，页面不会显示完整 Key。
              </p>
            )}
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => closeConfig(false)}
              disabled={saving}
              data-testid="provider-key-cancel"
              className="h-control-sm text-xs"
            >
              取消
            </Button>
            <Button
              type="button"
              size="sm"
              onClick={() => void handleSaveKey()}
              disabled={saving || !keyInput.trim()}
              data-testid="provider-key-save"
              className="h-control-sm gap-1 text-xs"
            >
              {saving ? <Loader2 className="size-icon animate-spin" aria-hidden="true" /> : null}
              {saving ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={clearKey !== null}
        onOpenChange={(open) => {
          if (!open && clearing) return;
          if (!open) {
            setClearKey(null);
            setClearError(null);
          }
        }}
      >
        <DialogContent data-testid="provider-clear-dialog" showCloseButton={false} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <Trash2 className="size-icon text-destructive" aria-hidden="true" />
              清除 {clearDef?.label ?? ""} 的 Key？
            </DialogTitle>
            <DialogDescription className="text-xs leading-relaxed">
              清除后该平台将无法继续查询，需要重新配置 Key 才能使用；此操作不可撤销。
            </DialogDescription>
          </DialogHeader>
          {clearError ? (
            <p
              role="alert"
              className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] leading-relaxed break-words text-destructive"
              data-testid="provider-clear-error"
            >
              清除失败：{clearError}
            </p>
          ) : null}
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                setClearKey(null);
                setClearError(null);
              }}
              disabled={clearing}
              data-testid="provider-clear-cancel"
              className="h-control-sm text-xs"
            >
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => void handleClear()}
              disabled={clearing}
              data-testid="provider-clear-confirm"
              className="h-control-sm gap-1 text-xs"
            >
              {clearing ? <Loader2 className="size-icon animate-spin" aria-hidden="true" /> : null}
              {clearing ? "清除中…" : "确认清除"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
