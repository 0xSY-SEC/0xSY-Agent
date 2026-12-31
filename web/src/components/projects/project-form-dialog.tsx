"use client";

import { CheckCircle2, ChevronDown, CircleAlert, Globe, Loader2, Server, ShieldCheck, X } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { AppLink } from "@/components/app-link";
import { useAppStore } from "@/components/app-store";
import { ReconSyncDialog } from "@/components/projects/recon-sync-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { getProjectEnvRuntimeStatus, type ProjectEnvRuntimeStatus } from "@/lib/config";
import { normalizeScopePolicy, PROJECT_COLOR_TOKENS, projectColorHex, SCOPE_IPS_FIELD } from "@/lib/projects";
import { type ReconSyncResult, reconSyncSummaryText } from "@/lib/recon";
import type { ProjectInput, ProjectSummary, ScopePolicy, UpdateProjectInput } from "@/lib/types";
import { cn, errorMessage } from "@/lib/utils";

const DEFAULT_COLOR_VALUE = "__default__";
const NAME_MAX_CHARS = 80;
const DESCRIPTION_MAX_CHARS = 500;
const MAX_SCOPE_DOMAINS = 200;
const MAX_PORT = 65535;

/** Length in Unicode code points (matches backend Rust `str::chars().count()`). */
function codePointLength(value: string): number {
  return Array.from(value).length;
}

// ---------------------------------------------------------------------------
// Scope validation helpers
// ---------------------------------------------------------------------------

function isValidIpv4(raw: string): boolean {
  const parts = raw.split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

function isValidIpv6(raw: string): boolean {
  if (!raw.includes(":") || !/^[0-9a-fA-F:]+$/.test(raw)) return false;
  const doubleColon = raw.indexOf("::");
  if (doubleColon !== -1 && raw.indexOf("::", doubleColon + 1) !== -1) return false;
  const headRaw = doubleColon === -1 ? raw : raw.slice(0, doubleColon);
  const tailRaw = doubleColon === -1 ? "" : raw.slice(doubleColon + 2);
  const head = headRaw ? headRaw.split(":") : [];
  const tail = tailRaw ? tailRaw.split(":") : [];
  if (![...head, ...tail].every((group) => /^[0-9a-fA-F]{1,4}$/.test(group))) return false;
  const count = head.length + tail.length;
  return doubleColon === -1 ? count === 8 : count < 8;
}

/** Validate one CIDR / IP entry (`10.0.0.5`, `192.168.1.0/24`, `::1/128`). Returns an error or null. */
function validateCidrEntry(entry: string): string | null {
  const trimmed = entry.trim();
  if (!trimmed) return null;
  const slash = trimmed.indexOf("/");
  let host = trimmed;
  let prefix: string | null = null;
  if (slash !== -1) {
    if (trimmed.indexOf("/", slash + 1) !== -1) return `无效的 CIDR：${trimmed}`;
    host = trimmed.slice(0, slash);
    prefix = trimmed.slice(slash + 1);
  }
  const ipv4 = isValidIpv4(host);
  const ipv6 = !ipv4 && isValidIpv6(host);
  if (!ipv4 && !ipv6) {
    return `无效的 IP / CIDR：${trimmed}（示例：192.168.1.0/24 或 10.0.0.5）`;
  }
  if (prefix !== null) {
    if (!/^\d{1,3}$/.test(prefix)) return `无效的 CIDR 前缀：${trimmed}`;
    const prefixLength = Number(prefix);
    const maxPrefix = ipv4 ? 32 : 128;
    if (prefixLength > maxPrefix) return `CIDR 前缀超出范围（0–${maxPrefix}）：${trimmed}`;
  }
  return null;
}

function validateSingleIpEntry(entry: string): string | null {
  const trimmed = entry.trim();
  if (!trimmed) return null;
  if (trimmed.includes("/")) return `单个 IP 不支持 CIDR 前缀：${trimmed}（请填到「IP 段」或仅填写 IP）`;
  if (isValidIpv4(trimmed) || isValidIpv6(trimmed)) return null;
  return `无效的 IP：${trimmed}（示例：10.0.0.5 或 2001:db8::1）`;
}

/** Parse comma/whitespace separated port list; empty means unrestricted. */
function parseScopePorts(raw: string): { ports: number[]; error: string | null } {
  const trimmed = raw.trim();
  if (!trimmed) return { ports: [], error: null };
  const tokens = trimmed.split(/[,，\s]+/).filter(Boolean);
  const ports: number[] = [];
  const seen = new Set<number>();
  for (const token of tokens) {
    if (!/^\d+$/.test(token)) return { ports: [], error: `端口需为 1–65535 的整数（逗号分隔）：${token}` };
    const port = Number(token);
    if (!Number.isInteger(port) || port < 1 || port > MAX_PORT) {
      return { ports: [], error: `端口超出范围（1–65535）：${token}` };
    }
    if (!seen.has(port)) {
      seen.add(port);
      ports.push(port);
    }
  }
  return { ports, error: null };
}

const ACCEPT_ANY_ENTRY = () => null;

// ---------------------------------------------------------------------------
// Form state
// ---------------------------------------------------------------------------

interface ScopeFormState {
  domains: string[];
  excludeDomains: string[];
  ips: string[];
  cidrs: string[];
  portsText: string;
  allowIpDirect: boolean;
}

interface FormState {
  name: string;
  description: string;
  color: string;
  cwd: string;
  scope: ScopeFormState;
  envEnabled: boolean;
}

function initialScopeFormState(scope?: ScopePolicy | null): ScopeFormState {
  const normalized = normalizeScopePolicy(scope);
  if (!normalized) {
    return { domains: [], excludeDomains: [], ips: [], cidrs: [], portsText: "", allowIpDirect: false };
  }
  return {
    domains: normalized.domains,
    excludeDomains: normalized.exclude_domains,
    ips: normalized[SCOPE_IPS_FIELD] ?? [],
    cidrs: normalized.cidrs,
    portsText: normalized.ports.join(", "),
    allowIpDirect: normalized.allow_ip_direct,
  };
}

function hasScopeFormContent(scope: ScopeFormState): boolean {
  return (
    scope.domains.length > 0 ||
    scope.excludeDomains.length > 0 ||
    scope.ips.length > 0 ||
    scope.cidrs.length > 0 ||
    scope.portsText.trim() !== "" ||
    scope.allowIpDirect
  );
}

/** Assemble the request payload; returns null when the user left the scope completely empty. */
function buildScopePolicy(scope: ScopeFormState, ports: number[]): ScopePolicy | null {
  const domains = scope.domains.map((entry) => entry.trim()).filter(Boolean);
  const excludeDomains = scope.excludeDomains.map((entry) => entry.trim()).filter(Boolean);
  const ips = scope.ips.map((entry) => entry.trim()).filter(Boolean);
  const cidrs = scope.cidrs.map((entry) => entry.trim()).filter(Boolean);
  if (
    domains.length === 0 &&
    excludeDomains.length === 0 &&
    ips.length === 0 &&
    cidrs.length === 0 &&
    ports.length === 0 &&
    !scope.allowIpDirect
  ) {
    return null;
  }
  return {
    domains,
    exclude_domains: excludeDomains,
    [SCOPE_IPS_FIELD]: ips,
    cidrs,
    ports,
    allow_ip_direct: scope.allowIpDirect,
  };
}

function initialFormState(mode: "create" | "edit", project?: ProjectSummary | null): FormState {
  if (mode === "edit" && project) {
    return {
      name: project.name,
      description: project.description,
      color: project.color?.trim() || DEFAULT_COLOR_VALUE,
      cwd: project.cwd,
      scope: initialScopeFormState(project.scope),
      envEnabled: false,
    };
  }
  return {
    name: "",
    description: "",
    color: DEFAULT_COLOR_VALUE,
    cwd: "",
    scope: initialScopeFormState(null),
    envEnabled: true,
  };
}

// ---------------------------------------------------------------------------
// Chip input (Enter / comma adds a removable badge chip)
// ---------------------------------------------------------------------------

interface ScopeChipFieldProps {
  id: string;
  label: string;
  values: string[];
  onChange: (next: string[]) => void;
  placeholder: string;
  validateEntry: (entry: string) => string | null;
  onErrorChange?: (error: string | null) => void;
  maxEntries?: number;
  maxMessage?: string;
  hint?: string;
  testId: string;
}

function ScopeChipField({
  id,
  label,
  values,
  onChange,
  placeholder,
  validateEntry,
  onErrorChange,
  maxEntries,
  maxMessage,
  hint,
  testId,
}: ScopeChipFieldProps) {
  const [draft, setDraft] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);

  const updateError = React.useCallback(
    (next: string | null) => {
      setError(next);
      onErrorChange?.(next);
    },
    [onErrorChange],
  );

  const commit = React.useCallback(
    (raw: string) => {
      const trimmed = raw.trim();
      if (!trimmed) {
        setDraft("");
        updateError(null);
        return;
      }
      const tokens = trimmed
        .split(/[,，\n]/)
        .map((token) => token.trim())
        .filter(Boolean);
      if (tokens.length === 0) {
        setDraft("");
        updateError(null);
        return;
      }
      const seen = new Set(values.map((value) => value.toLowerCase()));
      const next = [...values];
      for (const token of tokens) {
        const key = token.toLowerCase();
        if (seen.has(key)) continue;
        const message = validateEntry(token);
        if (message) {
          updateError(message);
          setDraft(trimmed.replace(/[,，\s]+$/g, ""));
          return;
        }
        if (maxEntries !== undefined && next.length >= maxEntries) {
          updateError(maxMessage ?? `最多添加 ${maxEntries} 条`);
          setDraft(trimmed.replace(/[,，\s]+$/g, ""));
          return;
        }
        seen.add(key);
        next.push(token);
      }
      setDraft("");
      updateError(null);
      if (next.length !== values.length) onChange(next);
    },
    [maxEntries, maxMessage, onChange, updateError, validateEntry, values],
  );

  const handleChange = (event: React.ChangeEvent<HTMLInputElement>) => {
    const next = event.target.value;
    if (error) updateError(null);
    if (/[,，\n]/.test(next)) {
      commit(next);
      return;
    }
    setDraft(next);
  };

  const handleKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    if (event.key === "Enter" || event.key === "," || event.key === "，") {
      event.preventDefault();
      commit(draft);
    }
  };

  const handleBlur = () => {
    if (draft.trim()) commit(draft);
  };

  return (
    <div className="min-w-0 space-y-2">
      <Label htmlFor={id} className="text-xs font-medium">
        {label}
      </Label>
      <div
        className={cn(
          "flex min-h-control w-full min-w-0 flex-wrap items-center gap-2 rounded-sm border border-input bg-transparent px-2 py-2 text-sm shadow-xs transition-[color,box-shadow] focus-within:border-ring focus-within:ring-[3px] focus-within:ring-ring/50 dark:bg-input/30",
          error && "border-destructive focus-within:border-destructive focus-within:ring-destructive/20",
        )}
      >
        {values.map((value, index) => (
          <Badge
            key={value}
            variant="secondary"
            className="h-control-xs max-w-full min-w-0 gap-1 rounded-sm px-2 py-0 text-2xs font-normal"
          >
            <span className="min-w-0 truncate" title={value}>
              {value}
            </span>
            <button
              type="button"
              onClick={() => {
                if (error) updateError(null);
                onChange(values.filter((_, entryIndex) => entryIndex !== index));
              }}
              className="shrink-0 rounded-sm opacity-70 transition-opacity hover:opacity-100 focus-visible:ring-1 focus-visible:ring-ring focus-visible:outline-none"
              aria-label={`移除 ${value}`}
              data-testid={`${testId}-remove-${index}`}
            >
              <X className="size-icon" aria-hidden="true" />
            </button>
          </Badge>
        ))}
        <input
          id={id}
          value={draft}
          onChange={handleChange}
          onKeyDown={handleKeyDown}
          onBlur={handleBlur}
          placeholder={values.length === 0 ? placeholder : undefined}
          aria-label={label}
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined}
          autoComplete="off"
          spellCheck={false}
          data-testid={testId}
          className="min-w-24 flex-1 bg-transparent px-1 py-1 text-sm outline-none placeholder:text-muted-foreground"
        />
      </div>
      {error ? (
        <p
          id={`${id}-error`}
          role="alert"
          className="text-xs leading-relaxed text-destructive"
          data-testid={`${testId}-error`}
        >
          {error}
        </p>
      ) : hint ? (
        <p id={`${id}-hint`} className="text-2xs leading-relaxed text-muted-foreground">
          {hint}
        </p>
      ) : null}
    </div>
  );
}

export interface ProjectFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  mode: "create" | "edit";
  project?: ProjectSummary | null;
  onSaved?: (project: ProjectSummary) => void;
}

/** Create / edit project dialog (name, description, color, working directory, authorization scope). */
export function ProjectFormDialog({ open, onOpenChange, mode, project, onSaved }: ProjectFormDialogProps) {
  const { createProject, updateProject } = useAppStore();
  const [state, setState] = React.useState<FormState>(() => initialFormState(mode, project));
  const [scopeOpen, setScopeOpen] = React.useState(() => hasScopeFormContent(initialFormState(mode, project).scope));
  const [scopeErrors, setScopeErrors] = React.useState<{
    domains: string | null;
    ips: string | null;
    cidrs: string | null;
  }>({
    domains: null,
    ips: null,
    cidrs: null,
  });
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [envStatus, setEnvStatus] = React.useState<ProjectEnvRuntimeStatus | null>(null);
  const [envStatusLoading, setEnvStatusLoading] = React.useState(false);
  const [envStatusError, setEnvStatusError] = React.useState<string | null>(null);
  const [envStatusNonce, setEnvStatusNonce] = React.useState(0);
  const [reconOpen, setReconOpen] = React.useState(false);
  const [reconNotice, setReconNotice] = React.useState<string | null>(null);
  // Incremented when the scope is replaced externally (Recon sync) or the dialog reopens, so
  // each ScopeChipField remounts and drops any stale local draft text / validation error.
  const [scopeResetNonce, setScopeResetNonce] = React.useState(0);
  const projectId = project?.id ?? null;

  // biome-ignore lint/correctness/useExhaustiveDependencies: only reset the form when the dialog opens or the target project changes
  React.useEffect(() => {
    if (!open) return;
    const next = initialFormState(mode, project);
    setState(next);
    setScopeOpen(hasScopeFormContent(next.scope));
    setScopeErrors({ domains: null, ips: null, cidrs: null });
    setError(null);
    setEnvStatus(null);
    setEnvStatusError(null);
    setReconOpen(false);
    setReconNotice(null);
    setScopeResetNonce((value) => value + 1);
  }, [open, mode, projectId]);

  const isEdit = mode === "edit" && Boolean(project);

  // New-project form: check Docker/image readiness so the env switch reflects availability.
  // biome-ignore lint/correctness/useExhaustiveDependencies: envStatusNonce is a deliberate retry trigger
  React.useEffect(() => {
    if (!open || isEdit) {
      setEnvStatusLoading(false);
      return;
    }
    const controller = new AbortController();
    let disposed = false;
    setEnvStatusLoading(true);
    setEnvStatusError(null);
    getProjectEnvRuntimeStatus(controller.signal)
      .then((status) => {
        if (disposed || controller.signal.aborted) return;
        setEnvStatus(status);
        setEnvStatusLoading(false);
      })
      .catch((err: unknown) => {
        if (disposed || controller.signal.aborted) return;
        if (err instanceof Error && err.name === "AbortError") return;
        setEnvStatusError(errorMessage(err));
        setEnvStatusLoading(false);
      });
    return () => {
      disposed = true;
      controller.abort();
    };
  }, [open, isEdit, envStatusNonce]);

  const colorTrimmed = state.color.trim();
  const isCustomColor =
    colorTrimmed !== "" &&
    colorTrimmed !== DEFAULT_COLOR_VALUE &&
    !PROJECT_COLOR_TOKENS.some((token) => token.value === colorTrimmed);
  const editTarget = mode === "edit" ? project : null;
  const trimmedName = state.name.trim();
  const envAvailable = Boolean(envStatus?.docker_available && envStatus?.image_built);
  const envEffective = envAvailable && state.envEnabled;

  const portsParsed = React.useMemo(() => parseScopePorts(state.scope.portsText), [state.scope.portsText]);
  const scopeInvalid =
    Boolean(scopeErrors.domains) ||
    Boolean(scopeErrors.ips) ||
    Boolean(scopeErrors.cidrs) ||
    Boolean(portsParsed.error) ||
    state.scope.domains.length > MAX_SCOPE_DOMAINS;

  const handleDomainsError = React.useCallback((message: string | null) => {
    setScopeErrors((prev) => (prev.domains === message ? prev : { ...prev, domains: message }));
  }, []);

  const handleIpsError = React.useCallback((message: string | null) => {
    setScopeErrors((prev) => (prev.ips === message ? prev : { ...prev, ips: message }));
  }, []);

  const handleCidrsError = React.useCallback((message: string | null) => {
    setScopeErrors((prev) => (prev.cidrs === message ? prev : { ...prev, cidrs: message }));
  }, []);

  const updateScope = React.useCallback((patch: Partial<ScopeFormState>) => {
    setState((prev) => ({ ...prev, scope: { ...prev.scope, ...patch } }));
  }, []);

  const handleReconSynced = React.useCallback((result: ReconSyncResult) => {
    if (result.scope) {
      setState((prev) => ({ ...prev, scope: initialScopeFormState(result.scope) }));
      setScopeOpen(true);
      setScopeErrors({ domains: null, ips: null, cidrs: null });
      setScopeResetNonce((value) => value + 1);
    }
    setReconNotice(
      `${reconSyncSummaryText(result)}。表单中的授权范围已刷新，同步结果已由后端保存；如还修改了项目名称、描述等其他字段，请点击「保存修改」。`,
    );
  }, []);

  const scopeSummaryParts: string[] = [];
  if (state.scope.domains.length > 0) scopeSummaryParts.push(`${state.scope.domains.length} 域`);
  if (state.scope.ips.length > 0) scopeSummaryParts.push(`${state.scope.ips.length} IP`);
  if (state.scope.cidrs.length > 0) scopeSummaryParts.push(`${state.scope.cidrs.length} CIDR`);
  if (state.scope.excludeDomains.length > 0) scopeSummaryParts.push(`${state.scope.excludeDomains.length} 排除`);
  if (state.scope.portsText.trim()) scopeSummaryParts.push("端口限制");
  if (state.scope.allowIpDirect) scopeSummaryParts.push("裸 IP 直连");
  const scopeSummaryText = scopeSummaryParts.length > 0 ? scopeSummaryParts.join(" · ") : "未配置";

  const handleSubmit = React.useCallback(
    async (event: React.FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (submitting) return;
      if (!trimmedName) {
        setError("请输入项目名称");
        return;
      }
      if (codePointLength(trimmedName) > NAME_MAX_CHARS) {
        setError(`项目名称不能超过 ${NAME_MAX_CHARS} 个字符`);
        return;
      }
      if (codePointLength(state.description) > DESCRIPTION_MAX_CHARS) {
        setError(`项目描述不能超过 ${DESCRIPTION_MAX_CHARS} 个字符`);
        return;
      }
      if (scopeErrors.domains) {
        setError(scopeErrors.domains);
        return;
      }
      if (state.scope.domains.length > MAX_SCOPE_DOMAINS) {
        setError(`授权域名最多 ${MAX_SCOPE_DOMAINS} 条`);
        return;
      }
      if (scopeErrors.ips) {
        setError(scopeErrors.ips);
        return;
      }
      const invalidIp = state.scope.ips.find((entry) => validateSingleIpEntry(entry) !== null);
      if (invalidIp) {
        setError(validateSingleIpEntry(invalidIp) ?? "IP 格式无效");
        return;
      }
      if (scopeErrors.cidrs) {
        setError(scopeErrors.cidrs);
        return;
      }
      const invalidCidr = state.scope.cidrs.find((entry) => validateCidrEntry(entry) !== null);
      if (invalidCidr) {
        setError(validateCidrEntry(invalidCidr) ?? "CIDR / IP 格式无效");
        return;
      }
      if (portsParsed.error) {
        setError(portsParsed.error);
        return;
      }
      const scope = buildScopePolicy(state.scope, portsParsed.ports);
      const hasColor = Boolean(colorTrimmed && colorTrimmed !== DEFAULT_COLOR_VALUE);
      const color = hasColor ? colorTrimmed : null;
      const cwd = state.cwd.trim();
      setSubmitting(true);
      setError(null);
      try {
        const saved = editTarget
          ? await updateProject(editTarget.id, {
              name: trimmedName,
              description: state.description.trim(),
              // Explicit null clears the custom color; the backend treats an omitted key as "unchanged".
              color,
              ...(cwd ? { cwd } : {}),
              // Explicit null clears the scope; api.ts sends the backend's all-empty clear payload.
              scope,
            } satisfies UpdateProjectInput)
          : await createProject({
              name: trimmedName,
              description: state.description.trim(),
              ...(color ? { color } : {}),
              ...(cwd ? { cwd } : {}),
              scope,
              ...(envStatus ? { env_enabled: envAvailable && state.envEnabled } : {}),
            } satisfies ProjectInput);
        toast.success(isEdit ? "项目已更新" : "项目已创建", { description: saved.name });
        onOpenChange(false);
        onSaved?.(saved);
      } catch (err) {
        setError(errorMessage(err));
      } finally {
        setSubmitting(false);
      }
    },
    [
      colorTrimmed,
      createProject,
      editTarget,
      isEdit,
      onOpenChange,
      onSaved,
      portsParsed,
      scopeErrors,
      envAvailable,
      envStatus,
      state.cwd,
      state.description,
      state.envEnabled,
      state.scope,
      submitting,
      trimmedName,
      updateProject,
    ],
  );

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && submitting) return;
        if (!next) {
          setError(null);
          setReconOpen(false);
        }
        onOpenChange(next);
      }}
    >
      <DialogContent
        className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg"
        data-testid="project-form-dialog"
      >
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑项目" : "新建项目"}</DialogTitle>
          <DialogDescription>
            {isEdit
              ? "修改项目名称、描述、颜色、工作目录或授权范围。修改工作目录仅影响之后新建的会话。"
              : "项目是会话与数据的容器，创建后即可在项目下开始新对话。"}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={(event) => void handleSubmit(event)} className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="project-name">项目名称</Label>
            <Input
              id="project-name"
              value={state.name}
              onChange={(event) => setState((prev) => ({ ...prev, name: event.target.value }))}
              autoFocus
              placeholder="例如：订单系统渗透测试"
              aria-label="项目名称"
              aria-invalid={Boolean(error) || undefined}
              aria-describedby={error ? "project-form-error" : undefined}
              data-testid="project-name-input"
              onKeyDown={(event) => {
                if (event.key === "Enter" && (event.nativeEvent.isComposing || event.keyCode === 229)) {
                  event.preventDefault();
                }
              }}
            />
          </div>

          <div className="space-y-2">
            <Label htmlFor="project-description">描述</Label>
            <Textarea
              id="project-description"
              value={state.description}
              onChange={(event) => setState((prev) => ({ ...prev, description: event.target.value }))}
              rows={3}
              placeholder="可选：项目目标、范围或备注"
              aria-label="项目描述"
              aria-invalid={Boolean(error) || undefined}
              aria-describedby={error ? "project-form-error" : undefined}
              data-testid="project-description-input"
              className="max-h-32 text-sm"
            />
            <p className="text-right text-2xs text-muted-foreground tabular-nums">
              {codePointLength(state.description)}/{DESCRIPTION_MAX_CHARS}
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-[1fr_auto]">
            <div className="space-y-2">
              <Label htmlFor="project-color">颜色标识</Label>
              <Select
                value={colorTrimmed || DEFAULT_COLOR_VALUE}
                onValueChange={(value) => setState((prev) => ({ ...prev, color: value }))}
              >
                <SelectTrigger id="project-color" className="w-full" data-testid="project-color-select">
                  <SelectValue placeholder="选择颜色" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={DEFAULT_COLOR_VALUE}>{isEdit ? "默认颜色（清除）" : "默认颜色"}</SelectItem>
                  {PROJECT_COLOR_TOKENS.map((token) => (
                    <SelectItem key={token.value} value={token.value}>
                      <span
                        className="size-2 shrink-0 rounded-full"
                        style={{ backgroundColor: token.hex }}
                        aria-hidden="true"
                      />
                      {token.label}
                    </SelectItem>
                  ))}
                  {isCustomColor ? (
                    <SelectItem value={colorTrimmed}>
                      <span
                        className="size-2 shrink-0 rounded-full"
                        style={{ backgroundColor: projectColorHex(colorTrimmed) }}
                        aria-hidden="true"
                      />
                      当前颜色
                    </SelectItem>
                  ) : null}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <span className="text-sm leading-none font-medium">预览</span>
              <div className="flex h-control items-center gap-2">
                <span
                  className="flex size-avatar-lg items-center justify-center rounded-full text-sm font-semibold text-white shadow-xs"
                  style={{
                    backgroundColor:
                      colorTrimmed && colorTrimmed !== DEFAULT_COLOR_VALUE
                        ? projectColorHex(colorTrimmed)
                        : projectColorHex(null),
                  }}
                  aria-hidden="true"
                >
                  {Array.from(trimmedName || "项")[0]?.toUpperCase()}
                </span>
                <span className="max-w-28 truncate text-xs text-muted-foreground">{trimmedName || "项目名称"}</span>
              </div>
            </div>
          </div>

          <div className="space-y-2">
            <Label htmlFor="project-cwd">工作目录（cwd）</Label>
            <Input
              id="project-cwd"
              value={state.cwd}
              onChange={(event) => setState((prev) => ({ ...prev, cwd: event.target.value }))}
              placeholder={isEdit ? "留空保持当前工作目录" : "留空使用后端默认服务工作目录"}
              aria-label="工作目录"
              aria-invalid={Boolean(error) || undefined}
              aria-describedby={error ? "project-form-error" : "project-cwd-hint"}
              data-testid="project-cwd-input"
              className="font-mono text-xs"
            />
            <p id="project-cwd-hint" className="text-xs leading-relaxed text-muted-foreground">
              {isEdit
                ? "修改工作目录仅影响之后新建的会话，已有会话保持原目录；留空表示保持不变（暂不支持恢复为服务默认目录）。"
                : "留空将使用后端服务的默认工作目录；填写需为已存在的绝对路径。项目会话会继承此目录，用于隔离文件与项目记忆。"}
            </p>
          </div>

          {!isEdit ? (
            <div
              className="space-y-3 rounded-lg border border-border/70 bg-muted/20 p-3"
              data-testid="project-env-section"
            >
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0 space-y-1">
                  <Label htmlFor="project-env-enabled" className="flex items-center gap-2 text-sm font-medium">
                    <Server className="size-icon text-muted-foreground" aria-hidden="true" />
                    启用独立环境
                  </Label>
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    Agent 的命令会在该项目的独立容器里执行。
                  </p>
                </div>
                <Switch
                  id="project-env-enabled"
                  checked={envEffective}
                  disabled={envStatusLoading || !envAvailable}
                  onCheckedChange={(checked) => setState((prev) => ({ ...prev, envEnabled: checked }))}
                  aria-label="启用独立环境"
                  data-testid="project-env-enabled-switch"
                  className="shrink-0"
                />
              </div>
              {envStatusLoading ? (
                <p className="flex items-center gap-1 text-2xs text-muted-foreground" role="status">
                  <Loader2 className="size-icon animate-spin" aria-hidden="true" />
                  正在检查基础镜像状态…
                </p>
              ) : envStatusError ? (
                <div
                  className="flex flex-wrap items-center gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-2xs text-destructive"
                  role="alert"
                  data-testid="project-env-status-error"
                >
                  <CircleAlert className="size-icon shrink-0" aria-hidden="true" />
                  <span className="min-w-0 flex-1 break-words">无法检查基础镜像状态：{envStatusError}</span>
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    onClick={() => setEnvStatusNonce((value) => value + 1)}
                    className="h-control-xs px-2 text-2xs"
                  >
                    重试
                  </Button>
                </div>
              ) : envStatus && !envAvailable ? (
                <div
                  className="flex flex-wrap items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-2xs leading-relaxed text-amber-800 dark:text-amber-200"
                  data-testid="project-env-unavailable-hint"
                >
                  <CircleAlert className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
                  <div className="min-w-0 flex-1 space-y-1">
                    <p>
                      {!envStatus.docker_available
                        ? `Docker 不可用${envStatus.reason ? `：${envStatus.reason}` : ""}，暂时无法启用独立环境。`
                        : "基础镜像尚未构建，暂时无法启用独立环境。"}
                    </p>
                    <AppLink
                      href="/settings#project-env"
                      data-testid="project-env-build-progress-link"
                      className="inline-flex font-medium text-primary hover:underline"
                    >
                      查看构建进度
                    </AppLink>
                  </div>
                </div>
              ) : envStatus && envAvailable ? (
                <p className="text-2xs leading-relaxed text-muted-foreground">
                  独立环境将挂载项目工作目录，容器空闲时自动暂停，再次使用时自动恢复。
                </p>
              ) : null}
            </div>
          ) : null}

          <Collapsible
            open={scopeOpen}
            onOpenChange={(next) => {
              setScopeOpen(next);
              // Collapsing discards any un-committed invalid draft (the fields unmount), so clear
              // the shared error flags to avoid an invisible save-blocking state.
              if (!next) setScopeErrors({ domains: null, ips: null, cidrs: null });
            }}
            data-testid="project-scope-section"
          >
            <div className="rounded-lg border border-border/70 bg-muted/20">
              <div className="flex items-center gap-2 rounded-lg pr-2">
                <CollapsibleTrigger
                  type="button"
                  className="flex min-w-0 flex-1 items-center gap-2 rounded-lg px-3 py-3 text-left text-sm font-medium transition-colors hover:bg-accent/40 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
                  data-testid="project-scope-toggle"
                >
                  <ShieldCheck className="size-icon shrink-0 text-muted-foreground" aria-hidden="true" />
                  <span className="min-w-0 flex-1 truncate">授权范围（Scope）</span>
                  <span className="max-w-32 shrink-0 truncate text-2xs font-normal text-muted-foreground sm:max-w-48">
                    {scopeSummaryText}
                  </span>
                  <ChevronDown
                    className={cn(
                      "size-icon shrink-0 text-muted-foreground transition-transform",
                      scopeOpen && "rotate-180",
                    )}
                    aria-hidden="true"
                  />
                </CollapsibleTrigger>
                {isEdit ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-control-sm shrink-0 gap-1 px-2 text-2xs"
                    onClick={() => setReconOpen(true)}
                    aria-label="从 0xSY Recon 同步"
                    title="从 0xSY Recon 同步"
                    data-testid="project-recon-sync-open"
                  >
                    <Globe className="size-icon" aria-hidden="true" />
                    <span className="hidden sm:inline">从 0xSY Recon 同步</span>
                    <span className="sm:hidden">Recon 同步</span>
                  </Button>
                ) : null}
              </div>
              <CollapsibleContent className="border-t border-border/60 px-3 pt-3 pb-3">
                <div key={`${projectId ?? "new"}:${scopeResetNonce}`} className="min-w-0 space-y-4">
                  <p className="text-2xs leading-relaxed text-muted-foreground">
                    配置授权域名 / 单个 IP / IP 网段后启用 Scope
                    硬拦截；全部留空表示不限制。排除域名优先级高于授权域名。
                  </p>
                  <p
                    className="rounded-md border border-sky-500/25 bg-sky-500/[0.07] px-3 py-2 text-2xs leading-relaxed text-sky-900 dark:text-sky-200"
                    data-testid="project-scope-collection-hint"
                  >
                    这里填写的域名、单个 IP、IP 段会作为该项目的授权范围，用于授权范围检查。
                  </p>

                  {reconNotice ? (
                    <div
                      className="flex items-start gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-2xs leading-relaxed text-emerald-800 dark:text-emerald-200"
                      role="status"
                      data-testid="project-recon-sync-notice"
                    >
                      <CheckCircle2 className="size-icon shrink-0 icon-first-line" aria-hidden="true" />
                      <span className="min-w-0 break-words">{reconNotice}</span>
                    </div>
                  ) : null}

                  <ScopeChipField
                    id="project-scope-domains"
                    label="授权域名"
                    values={state.scope.domains}
                    onChange={(domains) => updateScope({ domains })}
                    placeholder="example.com 或 *.example.com"
                    validateEntry={ACCEPT_ANY_ENTRY}
                    onErrorChange={handleDomainsError}
                    maxEntries={MAX_SCOPE_DOMAINS}
                    maxMessage={`授权域名最多 ${MAX_SCOPE_DOMAINS} 条`}
                    hint={`回车或逗号添加，最多 ${MAX_SCOPE_DOMAINS} 条；支持 *.example.com 通配与带端口的 origin。`}
                    testId="project-scope-domains-input"
                  />

                  <ScopeChipField
                    id="project-scope-exclude-domains"
                    label="排除域名"
                    values={state.scope.excludeDomains}
                    onChange={(excludeDomains) => updateScope({ excludeDomains })}
                    placeholder="cdn.example.com 或 *.cdn.example.com"
                    validateEntry={ACCEPT_ANY_ENTRY}
                    hint="回车或逗号添加；优先级高于授权域名，例如第三方 CDN。"
                    testId="project-scope-exclude-domains-input"
                  />

                  <ScopeChipField
                    id="project-scope-cidrs"
                    label="IP 段（CIDR）"
                    values={state.scope.cidrs}
                    onChange={(cidrs) => updateScope({ cidrs })}
                    placeholder="192.168.1.0/24 或 2001:db8::/32"
                    validateEntry={validateCidrEntry}
                    onErrorChange={handleCidrsError}
                    hint="回车或逗号添加；支持 IPv4 / IPv6 与 CIDR 前缀（如 ::1/128），作为项目授权范围。"
                    testId="project-scope-cidrs-input"
                  />

                  <ScopeChipField
                    id="project-scope-ips"
                    label="单个 IP"
                    values={state.scope.ips}
                    onChange={(ips) => updateScope({ ips })}
                    placeholder="10.0.0.5 或 2001:db8::1"
                    validateEntry={validateSingleIpEntry}
                    onErrorChange={handleIpsError}
                    hint="回车或逗号添加，支持一次填写多个（仅单个 IP，不带 CIDR 前缀）；与域名、IP 段一起作为项目授权范围。"
                    testId="project-scope-ips-input"
                  />

                  <div className="min-w-0 space-y-2">
                    <Label htmlFor="project-scope-ports" className="text-xs font-medium">
                      端口限制
                    </Label>
                    <Input
                      id="project-scope-ports"
                      value={state.scope.portsText}
                      onChange={(event) => updateScope({ portsText: event.target.value })}
                      placeholder="留空不限制，如 80,443,8080"
                      aria-label="端口限制"
                      aria-invalid={portsParsed.error ? true : undefined}
                      aria-describedby={portsParsed.error ? "project-scope-ports-error" : "project-scope-ports-hint"}
                      inputMode="text"
                      autoComplete="off"
                      spellCheck={false}
                      data-testid="project-scope-ports-input"
                      className="font-mono text-xs"
                    />
                    {portsParsed.error ? (
                      <p
                        id="project-scope-ports-error"
                        role="alert"
                        className="text-xs leading-relaxed text-destructive"
                        data-testid="project-scope-ports-error"
                      >
                        {portsParsed.error}
                      </p>
                    ) : (
                      <p id="project-scope-ports-hint" className="text-2xs leading-relaxed text-muted-foreground">
                        逗号分隔的 1–65535 端口；留空表示不限端口。
                      </p>
                    )}
                  </div>

                  <div className="flex items-start justify-between gap-3 rounded-md border border-border/70 bg-background/50 px-3 py-2">
                    <div className="min-w-0 space-y-1">
                      <Label htmlFor="project-scope-allow-ip-direct" className="text-xs font-medium">
                        允许裸 IP 直连
                      </Label>
                      <p className="text-2xs leading-relaxed text-muted-foreground">
                        默认关闭，防止误打未授权源站 IP。开启后仍只允许 CIDR 或授权列表中显式列出的 IP。
                      </p>
                    </div>
                    <Switch
                      id="project-scope-allow-ip-direct"
                      checked={state.scope.allowIpDirect}
                      onCheckedChange={(checked) => updateScope({ allowIpDirect: checked })}
                      aria-label="允许裸 IP 直连"
                      data-testid="project-scope-allow-ip-direct"
                      className="shrink-0"
                    />
                  </div>
                </div>
              </CollapsibleContent>
            </div>
          </Collapsible>

          {error ? (
            <p
              id="project-form-error"
              className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
              role="alert"
              data-testid="project-form-error"
            >
              {error}
            </p>
          ) : null}

          <DialogFooter>
            <Button type="button" variant="outline" disabled={submitting} onClick={() => onOpenChange(false)}>
              取消
            </Button>
            <Button type="submit" disabled={submitting || !trimmedName || scopeInvalid} data-testid="project-form-save">
              {submitting ? <Loader2 className="animate-spin" /> : null}
              {isEdit ? "保存修改" : "创建项目"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
      {isEdit ? (
        <ReconSyncDialog
          open={reconOpen}
          onOpenChange={setReconOpen}
          project={project ?? null}
          onSynced={handleReconSynced}
        />
      ) : null}
    </Dialog>
  );
}
