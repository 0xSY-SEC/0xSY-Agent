"use client";

import { CheckCircle2, CircleAlert, Loader2 } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { mapBackendConfigErrorToFields } from "@/components/settings/draft";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { ApiError } from "@/lib/api";
import { DEFAULT_PROJECT_ENV_IMAGE, validateProjectEnvImage } from "@/lib/config";
import { type AppConfig, getConfig, updateConfig } from "@/lib/config-api";
import { errorMessage, isAbortError } from "@/lib/utils";

const MAX_IDLE_MINUTES = 4_294_967_295;

interface EnvConfigDraft {
  enabled: boolean;
  image: string;
  idleMinutes: string;
}

function draftFromConfig(config: AppConfig): EnvConfigDraft {
  return {
    enabled: config.project_env_enabled,
    image: config.project_env_image,
    idleMinutes: String(config.project_env_idle_minutes),
  };
}

function parseIdleMinutes(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_IDLE_MINUTES) return null;
  return value;
}

/** Editable project environment settings (config whitelist fields). */
export function ProjectEnvConfigCard() {
  const [config, setConfig] = React.useState<AppConfig | null>(null);
  const [configLoading, setConfigLoading] = React.useState(true);
  const [configError, setConfigError] = React.useState<string | null>(null);
  const [configNonce, setConfigNonce] = React.useState(0);
  const [draft, setDraft] = React.useState<EnvConfigDraft>({
    enabled: true,
    image: DEFAULT_PROJECT_ENV_IMAGE,
    idleMinutes: "30",
  });
  const [savingConfig, setSavingConfig] = React.useState(false);
  const [saveError, setSaveError] = React.useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = React.useState<{ image: string | null; idleMinutes: string | null }>({
    image: null,
    idleMinutes: null,
  });
  const mountedRef = React.useRef(true);
  const saveAbortRef = React.useRef<AbortController | null>(null);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      saveAbortRef.current?.abort();
      saveAbortRef.current = null;
    };
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: configNonce is a deliberate reload trigger
  React.useEffect(() => {
    const controller = new AbortController();
    let disposed = false;
    setConfigLoading(true);
    setConfigError(null);
    setSaveError(null);
    getConfig(controller.signal)
      .then((next) => {
        if (disposed || controller.signal.aborted) return;
        setConfig(next);
        setDraft(draftFromConfig(next));
        setFieldErrors({ image: null, idleMinutes: null });
        setConfigLoading(false);
      })
      .catch((err: unknown) => {
        if (disposed || controller.signal.aborted || isAbortError(err)) return;
        setConfigError(errorMessage(err));
        setConfigLoading(false);
      });
    return () => {
      disposed = true;
      controller.abort();
    };
  }, [configNonce]);

  const savedDraft = config ? draftFromConfig(config) : null;
  const configDirty = Boolean(
    savedDraft &&
      (draft.enabled !== savedDraft.enabled ||
        draft.image.trim() !== savedDraft.image ||
        draft.idleMinutes.trim() !== savedDraft.idleMinutes),
  );

  const updateDraft = (patch: Partial<EnvConfigDraft>) => {
    setDraft((prev) => ({ ...prev, ...patch }));
    setSaveError(null);
    if (patch.image !== undefined) setFieldErrors((prev) => ({ ...prev, image: null }));
    if (patch.idleMinutes !== undefined) setFieldErrors((prev) => ({ ...prev, idleMinutes: null }));
  };

  const handleSaveConfig = async () => {
    if (savingConfig || !config) return;
    const image = draft.image.trim();
    const imageError = validateProjectEnvImage(draft.image);
    const idleMinutes = parseIdleMinutes(draft.idleMinutes);
    const nextErrors = {
      image: imageError,
      idleMinutes: idleMinutes === null ? "空闲自动暂停分钟数需为不小于 0 的整数" : null,
    };
    setFieldErrors(nextErrors);
    if (nextErrors.image || nextErrors.idleMinutes || idleMinutes === null) return;
    setSavingConfig(true);
    setSaveError(null);
    saveAbortRef.current?.abort();
    const controller = new AbortController();
    saveAbortRef.current = controller;
    try {
      const next = await updateConfig(
        {
          project_env_enabled: draft.enabled,
          project_env_image: image,
          project_env_idle_minutes: idleMinutes,
        },
        controller.signal,
      );
      if (!mountedRef.current || controller.signal.aborted) return;
      setConfig(next);
      setDraft(draftFromConfig(next));
      toast.success("项目环境配置已保存", { description: "修改已立即生效" });
    } catch (err) {
      if (!mountedRef.current || controller.signal.aborted || isAbortError(err)) return;
      const message = errorMessage(err);
      setSaveError(message);
      if (err instanceof ApiError && err.status === 400) {
        const mapped = mapBackendConfigErrorToFields(message);
        if (mapped.project_env_image) {
          setFieldErrors((prev) => ({ ...prev, image: mapped.project_env_image ?? null }));
        }
      }
    } finally {
      if (saveAbortRef.current === controller) saveAbortRef.current = null;
      if (mountedRef.current && !controller.signal.aborted) setSavingConfig(false);
    }
  };

  const handleResetDraft = () => {
    if (!config) return;
    setDraft(draftFromConfig(config));
    setFieldErrors({ image: null, idleMinutes: null });
    setSaveError(null);
  };

  return (
    <Card className="gap-0 py-0" data-testid="project-env-config-card">
      <CardHeader className="border-b px-5 py-4 [.border-b]:pb-4">
        <CardTitle className="text-base">项目环境配置</CardTitle>
        <CardDescription className="text-xs leading-relaxed">
          控制新建项目是否默认启用独立容器、使用的镜像名称与空闲自动暂停时间。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 px-5 py-4">
        {configLoading && !config ? (
          <div className="space-y-3" role="status" aria-label="正在加载项目环境配置">
            <Skeleton className="h-control w-full" />
            <Skeleton className="h-control w-full" />
            <Skeleton className="h-control w-40" />
          </div>
        ) : configError && !config ? (
          <div
            className="flex flex-wrap items-center gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive"
            role="alert"
            data-testid="project-env-config-error"
          >
            <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
            <span className="min-w-0 flex-1 break-words">加载项目环境配置失败：{configError}</span>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => setConfigNonce((value) => value + 1)}
              className="h-control-xs px-2 text-2xs"
            >
              重试
            </Button>
          </div>
        ) : config ? (
          <>
            <div className="flex items-start justify-between gap-4 rounded-md border border-border/70 bg-muted/20 px-4 py-3">
              <div className="min-w-0 space-y-1">
                <Label htmlFor="cfg-project-env-enabled" className="cursor-pointer text-xs font-medium">
                  启用项目环境
                </Label>
                <p className="text-2xs leading-relaxed text-muted-foreground">
                  开启后，新建项目默认启用独立容器环境；关闭后新建项目仍在宿主机工作目录执行命令。
                </p>
              </div>
              <Switch
                id="cfg-project-env-enabled"
                checked={draft.enabled}
                onCheckedChange={(checked) => updateDraft({ enabled: checked })}
                aria-label="启用项目环境"
                data-testid="cfg-project-env-enabled"
                className="shrink-0"
              />
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="min-w-0 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <Label htmlFor="cfg-project-env-image" className="text-xs font-medium">
                    镜像名称
                  </Label>
                  <span className="font-mono text-2xs text-muted-foreground/80">project_env_image</span>
                </div>
                <Input
                  id="cfg-project-env-image"
                  value={draft.image}
                  onChange={(event) => updateDraft({ image: event.target.value })}
                  placeholder={DEFAULT_PROJECT_ENV_IMAGE}
                  aria-label="项目环境镜像名称"
                  aria-invalid={Boolean(fieldErrors.image)}
                  aria-describedby={fieldErrors.image ? "cfg-project-env-image-error" : "cfg-project-env-image-hint"}
                  data-testid="cfg-project-env-image"
                  className="font-mono text-xs"
                  spellCheck={false}
                />
                {fieldErrors.image ? (
                  <p id="cfg-project-env-image-error" role="alert" className="text-xs text-destructive">
                    {fieldErrors.image}
                  </p>
                ) : (
                  <p id="cfg-project-env-image-hint" className="text-2xs leading-relaxed text-muted-foreground">
                    默认 {DEFAULT_PROJECT_ENV_IMAGE}；需与 Docker 中已构建的基础镜像名称一致。
                  </p>
                )}
              </div>

              <div className="min-w-0 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <Label htmlFor="cfg-project-env-idle-minutes" className="text-xs font-medium">
                    空闲自动暂停（分钟）
                  </Label>
                  <span className="font-mono text-2xs text-muted-foreground/80">project_env_idle_minutes</span>
                </div>
                <Input
                  id="cfg-project-env-idle-minutes"
                  type="number"
                  min={0}
                  step={1}
                  value={draft.idleMinutes}
                  onChange={(event) => updateDraft({ idleMinutes: event.target.value })}
                  aria-label="空闲自动暂停分钟数"
                  aria-invalid={Boolean(fieldErrors.idleMinutes)}
                  aria-describedby={
                    fieldErrors.idleMinutes ? "cfg-project-env-idle-error" : "cfg-project-env-idle-hint"
                  }
                  data-testid="cfg-project-env-idle-minutes"
                  className="font-mono text-xs"
                />
                {fieldErrors.idleMinutes ? (
                  <p id="cfg-project-env-idle-error" role="alert" className="text-xs text-destructive">
                    {fieldErrors.idleMinutes}
                  </p>
                ) : (
                  <p id="cfg-project-env-idle-hint" className="text-2xs leading-relaxed text-muted-foreground">
                    空闲多少分钟后自动暂停容器；设为 0 表示不自动暂停，默认 30。
                  </p>
                )}
              </div>
            </div>

            {saveError ? (
              <p
                role="alert"
                className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-2xs leading-relaxed break-words text-destructive"
                data-testid="project-env-config-save-error"
              >
                保存失败：{saveError}
              </p>
            ) : null}

            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                onClick={() => void handleSaveConfig()}
                disabled={savingConfig || !configDirty}
                data-testid="project-env-config-save"
                className="h-control-sm gap-1 text-xs"
              >
                {savingConfig ? (
                  <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                ) : (
                  <CheckCircle2 className="size-icon" aria-hidden="true" />
                )}
                {savingConfig ? "保存中…" : "保存配置"}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleResetDraft}
                disabled={savingConfig || !configDirty}
                data-testid="project-env-config-reset"
                className="h-control-sm text-xs"
              >
                放弃更改
              </Button>
              {configDirty ? <span className="text-2xs text-amber-700 dark:text-amber-300">有未保存更改</span> : null}
            </div>
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}
