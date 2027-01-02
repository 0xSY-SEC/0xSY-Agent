// Same-origin API client for `oxsy web` plus the session-level SSE event stream reader.

import { appendScopeParams, scopeBody, scopeQueryString } from "./api-scope";
import { shortModelName } from "./format";
import {
  DEFAULT_REASONING_LEVELS,
  deriveModelProvider,
  isValidReasoningLevel,
  normalizeReasoningLevels,
} from "./models";
import { normalizePlan } from "./plan";
import {
  emptyScopePolicy,
  normalizeProjectEnvLogs,
  normalizeProjectEnvState,
  normalizeScopePolicy,
  type ProjectEnvActionResponse,
  type ProjectEnvLogs,
  type ProjectEnvState,
} from "./projects";
import {
  buildReconSyncBody,
  normalizeReconProjects,
  normalizeReconSyncResult,
  type ReconProject,
  type ReconSyncMode,
  type ReconSyncResult,
  validateReconSyncRequest,
} from "./recon";
import { normalizeTopology } from "./topology";
import type {
  AgentTask,
  AgentTaskStatus,
  AgentTranscript,
  CreatedProjectSession,
  EngagementMode,
  JsSecretRule,
  JsSecretRulesResult,
  Meta,
  ModelInfo,
  ModelLimitsInfo,
  PendingApprovalInfo,
  PermissionDecision,
  ProjectInput,
  ProjectSummary,
  SessionDetail,
  SessionSummary,
  SseEvent,
  UpdateProjectInput,
} from "./types";
import { isAbortError, isRecord } from "./utils";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const BASE = "/api";

async function request(path: string, init?: RequestInit): Promise<Response> {
  try {
    return await fetch(`${BASE}${path}`, init);
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
}

async function readError(res: Response): Promise<string> {
  if (res.status === 401) {
    return "需要 Web 访问令牌（401）：请在弹窗中输入令牌（见 ~/.0xsy/web-token 或 OXSY_HOME/web-token），或用 /?token=<令牌> 打开";
  }
  try {
    const text = (await res.text()).trim();
    if (text) {
      try {
        const data: unknown = JSON.parse(text);
        if (isRecord(data) && typeof data.error === "string" && data.error.trim()) return data.error.trim();
      } catch {
        // Not JSON — fall through to the raw body snippet.
      }
      return text.slice(0, 300);
    }
  } catch {
    // Body already consumed or unreadable.
  }
  return `请求失败（HTTP ${res.status}）`;
}

async function readJson<T>(res: Response): Promise<T> {
  if (!res.ok) throw new ApiError(res.status, await readError(res));
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

function normalizeJsSecretRule(raw: unknown): JsSecretRule | null {
  if (!isRecord(raw)) return null;
  const kind = typeof raw.kind === "string" ? raw.kind.trim() : "";
  const regex = typeof raw.regex === "string" ? raw.regex : "";
  if (!kind || !regex) return null;
  return {
    id: typeof raw.id === "string" && raw.id.trim() ? raw.id.trim() : kind,
    kind,
    label: typeof raw.label === "string" && raw.label.trim() ? raw.label.trim() : kind,
    description: typeof raw.description === "string" ? raw.description.trim() : "",
    group: typeof raw.group === "string" ? raw.group.trim() : "",
    custom: raw.custom === true,
    enabled: raw.enabled !== false,
    masker: typeof raw.masker === "string" ? raw.masker.trim() : "",
    regex,
  };
}

/** GET /api/js-secret-rules — shared sensitive-information rules (same file as 0xSY-Recon). */
export async function fetchJsSecretRules(signal?: AbortSignal): Promise<JsSecretRulesResult> {
  const res = await request("/js-secret-rules", { cache: "no-store", signal });
  const raw = await readJson<unknown>(res);
  const data = isRecord(raw) ? raw : {};
  const rules = Array.isArray(data.rules)
    ? data.rules.map(normalizeJsSecretRule).filter((entry): entry is JsSecretRule => entry !== null)
    : [];
  return {
    rules,
    rules_file: typeof data.rules_file === "string" && data.rules_file.trim() ? data.rules_file.trim() : null,
  };
}

function normalizeSession(raw: unknown): SessionSummary {
  const data = isRecord(raw) ? raw : {};
  const title = typeof data.title === "string" ? data.title.trim() : "";
  const projectId = typeof data.project_id === "string" ? data.project_id.trim() : "";
  const projectName = typeof data.project_name === "string" ? data.project_name.trim() : "";
  const engagementMode = typeof data.engagement_mode === "string" ? data.engagement_mode.trim() : "";
  const scope = normalizeScopePolicy(data.scope);
  return {
    id: String(data.id ?? ""),
    title: title || "新对话",
    updated_at: Number(data.updated_at) || 0,
    message_count: Number(data.message_count) || 0,
    ...(typeof data.custom_title === "boolean" ? { custom_title: data.custom_title } : {}),
    ...(projectId ? { project_id: projectId } : {}),
    ...(projectName ? { project_name: projectName } : {}),
    ...(engagementMode ? { engagement_mode: engagementMode } : {}),
    ...(typeof data.commander === "boolean" ? { commander: data.commander } : {}),
    ...(typeof data.running === "boolean" ? { running: data.running } : {}),
    ...(typeof data.interrupted === "boolean" ? { interrupted: data.interrupted } : {}),
    ...(data.status === "running" || data.status === "interrupted" || data.status === "idle"
      ? { status: data.status }
      : {}),
    ...(scope ? { scope } : {}),
  };
}

function normalizePendingApproval(raw: unknown): PendingApprovalInfo | null {
  if (!isRecord(raw)) return null;
  const requestId = typeof raw.request_id === "string" ? raw.request_id.trim() : "";
  if (!requestId) return null;
  const sessionId = typeof raw.session_id === "string" ? raw.session_id.trim() : "";
  const toolName = typeof raw.tool_name === "string" ? raw.tool_name : "";
  const reason = typeof raw.reason === "string" ? raw.reason : "";
  const summary = typeof raw.summary === "string" ? raw.summary : "";
  const expiresAt = finiteNumber(raw.expires_at_ms);
  return {
    request_id: requestId,
    ...(sessionId ? { session_id: sessionId } : {}),
    tool_name: toolName,
    reason,
    summary,
    ...(expiresAt !== undefined && expiresAt > 0 ? { expires_at_ms: expiresAt } : {}),
  };
}

function normalizePendingApprovals(raw: unknown): PendingApprovalInfo[] {
  if (!Array.isArray(raw)) return [];
  const out: PendingApprovalInfo[] = [];
  for (const entry of raw) {
    const normalized = normalizePendingApproval(entry);
    if (normalized) out.push(normalized);
  }
  return out;
}

function normalizeProject(raw: unknown): ProjectSummary | null {
  if (!isRecord(raw)) return null;
  const id = typeof raw.id === "string" ? raw.id.trim() : "";
  const name = typeof raw.name === "string" ? raw.name.trim() : "";
  if (!id || !name) return null;
  const colorRaw = typeof raw.color === "string" ? raw.color.trim() : "";
  const env = normalizeProjectEnvState(raw.env);
  return {
    id,
    name,
    description: typeof raw.description === "string" ? raw.description : "",
    color: colorRaw ? colorRaw : null,
    cwd: typeof raw.cwd === "string" ? raw.cwd : "",
    scope: normalizeScopePolicy(raw.scope),
    is_default: Boolean(raw.is_default),
    created_at_ms: Number(raw.created_at_ms) || 0,
    updated_at_ms: Number(raw.updated_at_ms) || 0,
    session_count: Math.max(0, Math.round(Number(raw.session_count) || 0)),
    vuln_count: Math.max(0, Math.round(Number(raw.vuln_count) || 0)),
    traffic_count: Math.max(0, Math.round(Number(raw.traffic_count) || 0)),
    ...(env ? { env } : {}),
  };
}

/** Project mutations may respond `{ok, project}` or the bare project object. */
function normalizeProjectResponse(raw: unknown): ProjectSummary {
  const candidate = isRecord(raw) && isRecord(raw.project) ? raw.project : raw;
  const project = normalizeProject(candidate);
  if (!project) throw new ApiError(500, "后端未返回有效的项目数据");
  return project;
}

function normalizeModelInfo(raw: unknown): ModelInfo | null {
  if (!isRecord(raw)) return null;
  const id = typeof raw.id === "string" ? raw.id.trim() : "";
  if (!id) return null;
  const displayName = typeof raw.display_name === "string" ? raw.display_name.trim() : "";
  const providerRaw = typeof raw.provider === "string" ? raw.provider.trim() : "";
  const provider = providerRaw || deriveModelProvider(id);
  const contextRaw = [raw.context_window, raw.contextWindow, raw.context_length, raw.max_context_tokens].find(
    (value): value is number => typeof value === "number" && Number.isFinite(value) && value > 0,
  );
  const contextWindow = contextRaw !== undefined ? Math.floor(contextRaw) : undefined;
  const outputRaw = [raw.max_output_tokens, raw.maxOutputTokens].find(
    (value): value is number => typeof value === "number" && Number.isFinite(value) && value > 0,
  );
  const maxOutputTokens = outputRaw !== undefined ? Math.floor(outputRaw) : undefined;
  return {
    id,
    display_name: displayName || shortModelName(id) || id,
    provider,
    reasoning_levels: normalizeReasoningLevels(raw.reasoning_levels),
    ...(contextWindow !== undefined ? { context_window: contextWindow } : {}),
    ...(maxOutputTokens !== undefined ? { max_output_tokens: maxOutputTokens } : {}),
  };
}

export async function getMeta(): Promise<Meta> {
  const res = await request("/meta", { headers: { Accept: "application/json" }, cache: "no-store" });
  const data = await readJson<Partial<Meta>>(res);
  const model = typeof data.model === "string" ? data.model : "";
  const rawModels = Array.isArray(data.models) ? data.models.map(normalizeModelInfo) : [];
  const models = rawModels.filter((entry): entry is ModelInfo => entry !== null);
  // The configured model is always selectable, even if the gateway catalog doesn't list it.
  if (model && !models.some((entry) => entry.id === model)) {
    models.unshift({
      id: model,
      display_name: shortModelName(model) || model,
      provider: deriveModelProvider(model),
      reasoning_levels: [...DEFAULT_REASONING_LEVELS],
    });
  }
  const reasoning_effort = isValidReasoningLevel(data.reasoning_effort) ? data.reasoning_effort : "none";
  const rawRiskGate = isRecord(data.risk_gate) ? data.risk_gate : null;
  const risk_gate = rawRiskGate
    ? {
        enabled: rawRiskGate.enabled !== false,
        ...(typeof rawRiskGate.level === "string" ? { level: rawRiskGate.level } : {}),
        ...(Array.isArray(rawRiskGate.exempt_paths)
          ? { exempt_paths: rawRiskGate.exempt_paths.filter((v): v is string => typeof v === "string") }
          : {}),
      }
    : undefined;
  const engagement_mode = typeof data.engagement_mode === "string" ? data.engagement_mode.trim() : "";
  const engagement_modes = Array.isArray(data.engagement_modes)
    ? data.engagement_modes.filter((entry): entry is string => typeof entry === "string" && entry.trim() !== "")
    : undefined;
  return {
    name: typeof data.name === "string" ? data.name : "0xSY Agent",
    version: typeof data.version === "string" ? data.version : "",
    cwd: typeof data.cwd === "string" ? data.cwd : "",
    model,
    permission_mode: typeof data.permission_mode === "string" ? data.permission_mode : "",
    ...(risk_gate ? { risk_gate } : {}),
    coordinator_mode: data.coordinator_mode,
    ...(engagement_mode ? { engagement_mode } : {}),
    ...(engagement_modes ? { engagement_modes } : {}),
    tools: Array.isArray(data.tools) ? data.tools : [],
    skills: Array.isArray(data.skills) ? data.skills : [],
    agents: Array.isArray(data.agents) ? data.agents : [],
    reasoning_effort,
    models,
  };
}

function positiveTokenCount(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.floor(value) : null;
}

/**
 * Per-model context window / max output limits (`GET /api/model-limits?model=<id>`).
 * Tolerates 4xx/5xx/network failures by returning null so the settings form stays usable.
 */
export async function getModelLimits(modelId: string): Promise<ModelLimitsInfo | null> {
  const model = modelId.trim();
  if (!model) return null;
  try {
    const res = await request(`/model-limits?model=${encodeURIComponent(model)}`, {
      headers: { Accept: "application/json" },
      cache: "no-store",
    });
    if (!res.ok) return null;
    const raw: unknown = await res.json();
    if (!isRecord(raw)) return null;
    const thresholdRaw = raw.auto_compact_threshold;
    const autoCompactThreshold =
      typeof thresholdRaw === "number" && Number.isFinite(thresholdRaw) && thresholdRaw > 0
        ? Math.floor(thresholdRaw)
        : 0;
    return {
      model: typeof raw.model === "string" && raw.model.trim() ? raw.model.trim() : model,
      context_window: positiveTokenCount(raw.context_window),
      max_output_tokens: positiveTokenCount(raw.max_output_tokens),
      auto_compact_threshold: autoCompactThreshold,
      source: typeof raw.source === "string" && raw.source.trim() ? raw.source.trim() : "fallback",
    };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Projects (GET/POST /api/projects, PATCH/DELETE /api/projects/{id})
// ---------------------------------------------------------------------------

export async function listProjects(): Promise<ProjectSummary[]> {
  const res = await request("/projects", { headers: { Accept: "application/json" }, cache: "no-store" });
  const data = await readJson<{ projects?: unknown[] } | unknown[]>(res);
  const rawList = Array.isArray(data) ? data : Array.isArray(data?.projects) ? data.projects : [];
  const projects: ProjectSummary[] = [];
  for (const entry of rawList) {
    const project = normalizeProject(entry);
    if (project) projects.push(project);
  }
  return projects;
}

export async function getProject(id: string): Promise<ProjectSummary> {
  const res = await request(`/projects/${encodeURIComponent(id)}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
  });
  return normalizeProjectResponse(await readJson<unknown>(res));
}

function projectCreateBody(input: ProjectInput): Record<string, unknown> {
  const body: Record<string, unknown> = { name: input.name.trim() };
  if (input.description !== undefined) body.description = input.description;
  const color = input.color?.trim();
  if (color) body.color = color;
  const cwd = input.cwd?.trim();
  if (cwd) body.cwd = cwd;
  // Older backends ignore unknown fields; newer ones persist the policy (`null` = unrestricted).
  if (input.scope !== undefined) {
    body.scope = input.scope === null ? null : normalizeScopePolicy(input.scope);
  }
  if (typeof input.env_enabled === "boolean") body.env_enabled = input.env_enabled;
  return body;
}

function projectUpdateBody(input: UpdateProjectInput): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  if (input.name !== undefined) body.name = input.name.trim();
  if (input.description !== undefined) body.description = input.description;
  // `null` is the backend's explicit "clear color"; omitting the key means "keep unchanged".
  if (input.color !== undefined) {
    const color = typeof input.color === "string" ? input.color.trim() : "";
    body.color = color ? color : null;
  }
  const cwd = input.cwd?.trim();
  if (cwd) body.cwd = cwd;
  // Omitting the key keeps the existing scope. `null` clears it via an explicit all-empty
  // policy (matches backend `ProjectPatch.scope: Option<ScopePolicy>` clear semantics).
  if (input.scope !== undefined) {
    body.scope = input.scope === null ? emptyScopePolicy() : (normalizeScopePolicy(input.scope) ?? emptyScopePolicy());
  }
  return body;
}

export async function createProject(input: ProjectInput): Promise<ProjectSummary> {
  const res = await request("/projects", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(projectCreateBody(input)),
  });
  return normalizeProjectResponse(await readJson<unknown>(res));
}

export async function updateProject(id: string, input: UpdateProjectInput): Promise<ProjectSummary> {
  const res = await request(`/projects/${encodeURIComponent(id)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(projectUpdateBody(input)),
  });
  return normalizeProjectResponse(await readJson<unknown>(res));
}

export async function deleteProject(
  id: string,
  options?: { force?: boolean; purge?: boolean },
): Promise<{ ok: boolean }> {
  const params = new URLSearchParams();
  if (options?.force) params.set("force", "true");
  if (options?.purge) params.set("purge", "true");
  const query = params.toString() ? `?${params.toString()}` : "";
  const res = await request(`/projects/${encodeURIComponent(id)}${query}`, {
    method: "DELETE",
    headers: { Accept: "application/json" },
  });
  const data = await readJson<{ ok?: unknown }>(res);
  return { ok: data.ok !== false };
}

// ---------------------------------------------------------------------------
// 0xSY Recon sync (GET /api/recon/projects, POST /api/projects/{id}/recon-sync)
// ---------------------------------------------------------------------------

/** List projects exposed by the 0xSY Recon service (502 when Recon is unreachable). */
export async function listReconProjects(signal?: AbortSignal): Promise<ReconProject[]> {
  const res = await request("/recon/projects", {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  return normalizeReconProjects(await readJson<unknown>(res));
}

export interface SyncProjectReconInput {
  reconProjectId: string;
  mode?: ReconSyncMode;
  includeAssets?: boolean;
  includePrivateIps?: boolean;
  /** Confirm an intentionally empty `replace` result (`allow_empty_scope: true`). */
  allowEmptyScope?: boolean;
}

/** Sync one 0xSY Recon project into a project's scope (`POST /api/projects/{id}/recon-sync`). */
export async function syncProjectRecon(
  projectId: string,
  input: SyncProjectReconInput,
  signal?: AbortSignal,
): Promise<ReconSyncResult> {
  const validationError = validateReconSyncRequest({
    projectId,
    reconProjectId: input.reconProjectId,
    mode: input.mode,
  });
  if (validationError) throw new ApiError(400, validationError);
  const res = await request(`/projects/${encodeURIComponent(projectId.trim())}/recon-sync`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(buildReconSyncBody(input)),
    cache: "no-store",
    signal,
  });
  return normalizeReconSyncResult(await readJson<unknown>(res));
}

/**
 * Create a session meta inside a project (`POST /api/projects/{id}/sessions`).
 * The session appears in `GET /api/sessions?project_id=` only after the first message.
 * Pass `mode` to pick the session's engagement mode; omit it to use the global default.
 */
export async function createProjectSession(
  projectId: string,
  mode?: EngagementMode,
  options?: { commander?: boolean },
): Promise<CreatedProjectSession> {
  const body: Record<string, unknown> = {};
  if (mode) body.mode = mode;
  if (options?.commander) body.commander = true;
  const res = await request(`/projects/${encodeURIComponent(projectId)}/sessions`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
  const data = await readJson<{
    ok?: unknown;
    id?: unknown;
    title?: unknown;
    project_id?: unknown;
    cwd?: unknown;
    engagement_mode?: unknown;
    commander?: unknown;
    scope?: unknown;
  }>(res);
  const id = typeof data.id === "string" ? data.id.trim() : "";
  if (!id) throw new ApiError(500, "后端未返回会话 ID");
  const engagementMode =
    typeof data.engagement_mode === "string" && data.engagement_mode.trim() ? data.engagement_mode.trim() : undefined;
  const scope = normalizeScopePolicy(data.scope);
  return {
    id,
    title: typeof data.title === "string" && data.title.trim() ? data.title.trim() : "新对话",
    project_id: typeof data.project_id === "string" && data.project_id ? data.project_id : projectId,
    cwd: typeof data.cwd === "string" ? data.cwd : "",
    ...(engagementMode ? { engagement_mode: engagementMode } : {}),
    ...(typeof data.commander === "boolean" ? { commander: data.commander } : {}),
    ...(scope ? { scope } : {}),
  };
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

export async function listSessions(
  projectId?: string | null,
  options?: { sessionId?: string | null },
): Promise<SessionSummary[]> {
  const params = new URLSearchParams();
  appendScopeParams(params, { projectId, sessionId: options?.sessionId });
  const query = params.toString();
  const res = await request(`/sessions${query ? `?${query}` : ""}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
  });
  const data = await readJson<{ sessions?: unknown[] } | unknown[]>(res);
  const list = Array.isArray(data) ? data : Array.isArray(data?.sessions) ? data.sessions : [];
  return list.map(normalizeSession).filter((s) => s.id !== "");
}

export async function getSession(id: string, scopeProjectId?: string | null): Promise<SessionDetail> {
  const query = scopeQueryString({ projectId: scopeProjectId });
  const res = await request(`/sessions/${encodeURIComponent(id)}${query}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
  });
  const data = await readJson<Partial<SessionDetail>>(res);
  const projectId = typeof data.project_id === "string" ? data.project_id.trim() : "";
  const projectName = typeof data.project_name === "string" ? data.project_name.trim() : "";
  const engagementMode = typeof data.engagement_mode === "string" ? data.engagement_mode.trim() : "";
  const cwd = typeof data.cwd === "string" ? data.cwd.trim() : "";
  const scope = normalizeScopePolicy(data.scope);
  const plan = normalizePlan(data.plan);
  return {
    id: String(data.id ?? id),
    title: typeof data.title === "string" ? data.title : "",
    updated_at: Number(data.updated_at) || 0,
    messages: Array.isArray(data.messages) ? data.messages : [],
    context_tokens:
      typeof data.context_tokens === "number" && Number.isFinite(data.context_tokens) ? data.context_tokens : null,
    ...(typeof data.compact_threshold === "number" && Number.isFinite(data.compact_threshold)
      ? { compact_threshold: data.compact_threshold }
      : {}),
    interrupted: Boolean(data.interrupted),
    interrupted_reason: typeof data.interrupted_reason === "string" ? data.interrupted_reason : null,
    ...(projectId ? { project_id: projectId } : {}),
    ...(projectName ? { project_name: projectName } : {}),
    ...(engagementMode ? { engagement_mode: engagementMode } : {}),
    ...(typeof data.commander === "boolean" ? { commander: data.commander } : {}),
    ...(scope ? { scope } : {}),
    ...(cwd ? { cwd } : {}),
    ...(typeof data.running === "boolean" ? { running: data.running } : {}),
    ...(typeof data.has_pending === "boolean" ? { has_pending: data.has_pending } : {}),
    output_schema: isRecord(data.output_schema) || typeof data.output_schema === "boolean" ? data.output_schema : null,
    ...(Array.isArray(data.pending_approvals)
      ? { pending_approvals: normalizePendingApprovals(data.pending_approvals) }
      : {}),
    ...(Array.isArray(data.reviewer_reports)
      ? {
          reviewer_reports: data.reviewer_reports
            .filter((r) => r && typeof r.id === "string" && r.id !== "")
            .map((r) => ({
              id: String(r.id),
              session_id: typeof r.session_id === "string" ? r.session_id : "",
              run_id: typeof r.run_id === "string" ? r.run_id : undefined,
              reviewer: typeof r.reviewer === "string" ? r.reviewer : undefined,
              category: typeof r.category === "string" ? r.category : undefined,
              rule: typeof r.rule === "string" ? r.rule : undefined,
              tool_name: typeof r.tool_name === "string" ? r.tool_name : undefined,
              detail: typeof r.detail === "string" ? r.detail : undefined,
              action: typeof r.action === "string" ? r.action : undefined,
              created_at_ms:
                typeof r.created_at_ms === "number" && Number.isFinite(r.created_at_ms)
                  ? r.created_at_ms
                  : undefined,
            })),
        }
      : {}),
    topology: normalizeTopology(data.topology),
    corrupt: data.corrupt === true,
    transcript_corrupt: data.transcript_corrupt === true,
    warning: typeof data.warning === "string" && data.warning.trim() ? data.warning.trim() : null,
    plan,
  };
}

function finiteNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function normalizeTaskStatus(raw: unknown): AgentTaskStatus {
  const value = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (value === "pending" || value === "running" || value === "completed" || value === "failed" || value === "killed") {
    return value;
  }
  if (value === "in_progress" || value === "queued") return "running";
  if (value === "canceled" || value === "cancelled" || value === "aborted") return "killed";
  if (value === "error") return "failed";
  return "unknown";
}

function normalizeAgentTask(raw: unknown): AgentTask | null {
  if (!isRecord(raw)) return null;
  const id = typeof raw.id === "string" ? raw.id.trim() : "";
  if (!id) return null;
  const endedAt = finiteNumber(raw.ended_at);
  return {
    id,
    kind: typeof raw.kind === "string" && raw.kind.trim() ? raw.kind.trim() : "agent",
    status: normalizeTaskStatus(raw.status),
    description: typeof raw.description === "string" ? raw.description : "",
    agent_type: typeof raw.agent_type === "string" ? raw.agent_type : "",
    model: typeof raw.model === "string" ? raw.model : undefined,
    started_at: finiteNumber(raw.started_at),
    ended_at: endedAt ?? null,
    duration_ms: finiteNumber(raw.duration_ms),
    turns: finiteNumber(raw.turns),
    input_tokens: finiteNumber(raw.input_tokens),
    output_tokens: finiteNumber(raw.output_tokens),
    error: typeof raw.error === "string" ? raw.error : null,
  };
}

/** Normalize a raw task list (array, or `{tasks:[...]}`) into AgentTask records. */
export function normalizeTaskList(raw: unknown): AgentTask[] {
  const rawList = Array.isArray(raw) ? raw : isRecord(raw) && Array.isArray(raw.tasks) ? raw.tasks : [];
  const tasks: AgentTask[] = [];
  for (const entry of rawList) {
    const task = normalizeAgentTask(entry);
    if (task) tasks.push(task);
  }
  return tasks;
}

/**
 * Background agent tasks of a session. Throws ApiError(404) on backends that predate the endpoint.
 */
export async function getSessionTasks(
  id: string,
  signal?: AbortSignal,
  projectId?: string | null,
): Promise<AgentTask[]> {
  const query = scopeQueryString({ projectId });
  const res = await request(`/sessions/${encodeURIComponent(id)}/tasks${query}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  return normalizeTaskList(await readJson<unknown>(res));
}

/** Stop one background subagent task (`POST /sessions/{id}/tasks/{task_id}/stop`). Throws ApiError(404) if unknown. */
export async function stopTask(
  sessionId: string,
  taskId: string,
  signal?: AbortSignal,
): Promise<{ ok: boolean; was_running: boolean }> {
  const res = await request(`/sessions/${encodeURIComponent(sessionId)}/tasks/${encodeURIComponent(taskId)}/stop`, {
    method: "POST",
    headers: { Accept: "application/json" },
    signal,
  });
  const data = await readJson<{ ok?: boolean; was_running?: boolean }>(res);
  return { ok: Boolean(data.ok), was_running: Boolean(data.was_running) };
}

/**
 * Persisted transcript of a subagent (sync or async) owned by `sessionId`.
 *
 * The backend only serves a transcript whose recorded owner matches the caller's session
 * (AGENTS.md hard constraint 6), so `sessionId` is required: a request without it is rejected
 * with ApiError(400). A record written before ownership was tracked is treated as owned by
 * the default project; a session request alone therefore yields ApiError(404) for it and the
 * caller should fall back to the agent tool result.
 * Throws ApiError(404) while unavailable.
 */
export async function getAgentTranscript(
  agentId: string,
  sessionId: string | undefined,
  signal?: AbortSignal,
  projectId?: string | null,
): Promise<AgentTranscript> {
  const query = scopeQueryString({ projectId, sessionId });
  const res = await request(`/agents/${encodeURIComponent(agentId)}/transcript${query}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  const data = await readJson<Partial<AgentTranscript>>(res);
  return {
    id: typeof data.id === "string" && data.id ? data.id : agentId,
    meta: isRecord(data.meta) ? data.meta : null,
    messages: Array.isArray(data.messages) ? data.messages : [],
  };
}

export type MessageMode = "queue" | "interrupt";

export type MessageAttachmentKind = "image" | "file";

/** Attachment descriptor sent in `POST /sessions/{id}/messages`. */
export interface MessageAttachment {
  id: string;
  filename?: string;
  media_type?: string;
  kind?: MessageAttachmentKind;
}

export interface PostMessageOptions {
  content: string;
  /** Owning project id (sent as both `?project_id=` query and body `project_id`). */
  projectId?: string | null;
  model?: string;
  reasoning_effort?: string;
  /** While a run is active: `queue` (default) delivers at the next model turn; `interrupt` cancels it. */
  mode?: MessageMode;
  /** Client-generated id echoed back by `run_start` / `user_message` events. */
  client_id?: string;
  /** Uploaded attachments to attach to this user message. */
  attachments?: MessageAttachment[];
  /** Session-level structured output JSON Schema applied from the next run. */
  outputSchema?: Record<string, unknown> | boolean;
  /** Clear a previously configured session `output_schema` at the next run start. */
  clearOutputSchema?: boolean;
}

export interface PostMessageResult {
  accepted: "started" | "queued";
  session_id: string;
}

/**
 * Deliver a message to the session (`POST /sessions/{id}/messages`). Returns immediately with
 * `{accepted, session_id}`; run progress arrives on the session events stream.
 */
export async function postMessage(
  id: string,
  options: PostMessageOptions,
  signal?: AbortSignal,
): Promise<PostMessageResult> {
  const body: Record<string, unknown> = { content: options.content };
  const model = options.model?.trim();
  if (model) body.model = model;
  const effort = options.reasoning_effort?.trim();
  if (effort) body.reasoning_effort = effort;
  if (options.mode === "queue" || options.mode === "interrupt") body.mode = options.mode;
  if (options.outputSchema !== undefined) body.output_schema = options.outputSchema;
  if (options.clearOutputSchema) body.clear_output_schema = true;
  const clientId = options.client_id?.trim();
  if (clientId) body.client_id = clientId;
  if (Array.isArray(options.attachments) && options.attachments.length > 0) {
    body.attachments = options.attachments.map((att) => ({
      id: att.id,
      ...(att.filename ? { filename: att.filename } : {}),
      ...(att.media_type ? { media_type: att.media_type } : {}),
      ...(att.kind ? { kind: att.kind } : {}),
    }));
  }
  Object.assign(body, scopeBody({ projectId: options.projectId }));
  const query = scopeQueryString({ projectId: options.projectId });
  const res = await request(`/sessions/${encodeURIComponent(id)}/messages${query}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  const data = await readJson<{ accepted?: unknown; session_id?: unknown }>(res);
  return {
    accepted: data.accepted === "queued" ? "queued" : "started",
    session_id: typeof data.session_id === "string" && data.session_id ? data.session_id : id,
  };
}

export async function abortSession(
  id: string,
  projectId?: string | null,
): Promise<{ ok: boolean; was_running?: boolean }> {
  const query = scopeQueryString({ projectId });
  const res = await request(`/sessions/${encodeURIComponent(id)}/abort${query}`, {
    method: "POST",
    headers: { Accept: "application/json" },
  });
  const data = await readJson<{ ok?: boolean; was_running?: boolean }>(res);
  return { ok: Boolean(data.ok), was_running: data.was_running };
}

export async function deleteSession(id: string, projectId?: string | null): Promise<{ ok: boolean }> {
  const query = scopeQueryString({ projectId });
  const res = await request(`/sessions/${encodeURIComponent(id)}${query}`, {
    method: "DELETE",
    headers: { Accept: "application/json" },
  });
  const data = await readJson<{ ok?: boolean }>(res);
  return { ok: Boolean(data.ok) };
}

// ---------------------------------------------------------------------------
// Interactive tool permission approvals (POST /api/sessions/{id}/permission)
// ---------------------------------------------------------------------------

export interface PermissionDecisionResult {
  ok: boolean;
  session_id?: string;
  request_id?: string;
  decision?: string;
  tool_name?: string;
}

/**
 * Resolve a pending interactive permission request (`POST /api/sessions/{id}/permission`).
 * 200 → `{ ok: true, session_id, request_id, decision, tool_name }`; otherwise throws ApiError:
 * 400 invalid body/decision, 404 unknown request/session, 409 expired/already resolved.
 */
export async function postPermissionDecision(
  sessionId: string,
  requestId: string,
  decision: PermissionDecision,
  signal?: AbortSignal,
  projectId?: string | null,
): Promise<PermissionDecisionResult> {
  const query = scopeQueryString({ projectId });
  const res = await request(`/sessions/${encodeURIComponent(sessionId)}/permission${query}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ request_id: requestId, decision }),
    ...(signal ? { signal } : {}),
  });
  const data = await readJson<{
    ok?: unknown;
    session_id?: unknown;
    request_id?: unknown;
    decision?: unknown;
    tool_name?: unknown;
  }>(res);
  return {
    ok: data.ok !== false,
    ...(typeof data.session_id === "string" ? { session_id: data.session_id } : {}),
    ...(typeof data.request_id === "string" ? { request_id: data.request_id } : {}),
    ...(typeof data.decision === "string" ? { decision: data.decision } : {}),
    ...(typeof data.tool_name === "string" ? { tool_name: data.tool_name } : {}),
  };
}

/** True when `POST /permission` failed because the request is gone (404) or expired/resolved (409). */
export function isPermissionGoneError(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 404 || error.status === 409);
}

// ---------------------------------------------------------------------------
// Session management: rename, search, fork, continue
// ---------------------------------------------------------------------------

export async function renameSession(
  id: string,
  title: string,
  projectId?: string | null,
): Promise<{ ok: boolean; id: string; title: string }> {
  const query = scopeQueryString({ projectId });
  const res = await request(`/sessions/${encodeURIComponent(id)}/rename${query}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ title }),
  });
  const data = await readJson<{ ok?: unknown; id?: unknown; title?: unknown }>(res);
  return {
    ok: data.ok !== false,
    id: typeof data.id === "string" && data.id ? data.id : id,
    title: typeof data.title === "string" && data.title.trim() ? data.title.trim() : title,
  };
}

export interface SessionSearchResult {
  id: string;
  title: string;
  snippet: string;
  updated_at: number;
  match_count: number;
  project_id?: string | null;
  project_name?: string | null;
  /** True when this session's main agent runs in 「指挥」 commander mode. */
  commander?: boolean;
}

/** Full-text session search; omit `projectId` to search across all projects. */
export async function searchSessions(
  query: string,
  limit = 30,
  signal?: AbortSignal,
  projectId?: string | null,
  sessionId?: string | null,
): Promise<SessionSearchResult[]> {
  const params = new URLSearchParams({ q: query, limit: String(limit) });
  appendScopeParams(params, { projectId, sessionId });
  const res = await request(`/sessions/search?${params.toString()}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  const data = await readJson<unknown>(res);
  const rawList = Array.isArray(data) ? data : isRecord(data) && Array.isArray(data.results) ? data.results : [];
  const out: SessionSearchResult[] = [];
  for (const entry of rawList) {
    if (!isRecord(entry)) continue;
    const id = typeof entry.id === "string" ? entry.id : "";
    if (!id) continue;
    const projectIdValue = typeof entry.project_id === "string" ? entry.project_id.trim() : "";
    const projectName = typeof entry.project_name === "string" ? entry.project_name.trim() : "";
    out.push({
      id,
      title: typeof entry.title === "string" && entry.title.trim() ? entry.title : "新对话",
      snippet: typeof entry.snippet === "string" ? entry.snippet : "",
      updated_at: Number(entry.updated_at) || 0,
      match_count: Math.max(1, Math.round(Number(entry.match_count) || 1)),
      ...(projectIdValue ? { project_id: projectIdValue } : {}),
      ...(projectName ? { project_name: projectName } : {}),
      ...(typeof entry.commander === "boolean" ? { commander: entry.commander } : {}),
    });
  }
  return out;
}

export interface ForkSessionOptions {
  message_index: number;
  include_message: boolean;
  title?: string;
}

export async function forkSession(
  id: string,
  options: ForkSessionOptions,
  projectId?: string | null,
): Promise<{ session_id: string; title: string; copied_messages: number; engagement_mode?: string }> {
  const body: Record<string, unknown> = {
    message_index: options.message_index,
    include_message: options.include_message,
  };
  if (options.title?.trim()) body.title = options.title.trim();
  const query = scopeQueryString({ projectId });
  const res = await request(`/sessions/${encodeURIComponent(id)}/fork${query}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
  const data = await readJson<{
    session_id?: unknown;
    title?: unknown;
    copied_messages?: unknown;
    engagement_mode?: unknown;
  }>(res);
  const sessionId = typeof data.session_id === "string" && data.session_id ? data.session_id : "";
  if (!sessionId) throw new ApiError(500, "后端未返回新分支会话 ID");
  const engagementMode =
    typeof data.engagement_mode === "string" && data.engagement_mode.trim() ? data.engagement_mode.trim() : undefined;
  return {
    session_id: sessionId,
    title: typeof data.title === "string" ? data.title : "",
    copied_messages: Number(data.copied_messages) || 0,
    ...(engagementMode ? { engagement_mode: engagementMode } : {}),
  };
}

export async function continueSession(
  id: string,
  projectId?: string | null,
): Promise<{ ok: boolean; session_id: string }> {
  const query = scopeQueryString({ projectId });
  const res = await request(`/sessions/${encodeURIComponent(id)}/continue${query}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: "{}",
  });
  const data = await readJson<{ ok?: unknown; session_id?: unknown }>(res);
  return {
    ok: data.ok !== false,
    session_id: typeof data.session_id === "string" && data.session_id ? data.session_id : id,
  };
}

// ---------------------------------------------------------------------------
// Attachments (raw-byte upload, direct binary download URL)
// ---------------------------------------------------------------------------

export interface AttachmentInfo {
  id: string;
  filename: string;
  path: string;
  media_type: string;
  kind: MessageAttachmentKind;
  size: number;
}

/**
 * Upload one attachment as raw request bytes (NOT multipart/form-data).
 * Endpoint: `POST /api/sessions/{id}/attachments?filename=...&media_type=...` (max 20 MB).
 */
export async function uploadAttachment(
  sessionId: string,
  file: File | Blob,
  filename: string,
  mediaType?: string,
  projectId?: string | null,
): Promise<AttachmentInfo> {
  const mime = (mediaType || file.type || "application/octet-stream").trim() || "application/octet-stream";
  const params = new URLSearchParams({ filename, media_type: mime });
  appendScopeParams(params, { projectId });
  const url = `${BASE}/sessions/${encodeURIComponent(sessionId)}/attachments?${params.toString()}`;
  let res: Response;
  try {
    res = await fetch(url, {
      method: "POST",
      headers: { Accept: "application/json" },
      body: file,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
  if (!res.ok) {
    const detail = await readError(res);
    if (res.status === 413) {
      const suffix = detail && detail !== `请求失败（HTTP ${res.status}）` ? `（${detail}）` : "";
      throw new ApiError(413, `文件超过 20MB 限制${suffix}`);
    }
    throw new ApiError(res.status, detail);
  }
  try {
    const raw: unknown = await res.json();
    const data = isRecord(raw) ? raw : {};
    const id = typeof data.id === "string" && data.id ? data.id : "";
    if (!id) throw new ApiError(res.status, "后端未返回附件 ID");
    return {
      id,
      filename: typeof data.filename === "string" && data.filename ? data.filename : filename,
      path: typeof data.path === "string" ? data.path : "",
      media_type: typeof data.media_type === "string" && data.media_type ? data.media_type : mime,
      kind: data.kind === "image" ? "image" : "file",
      size: Number(data.size) || file.size,
    };
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(res.status, "后端返回了无法解析的附件数据");
  }
}

/** Download URL for a previously uploaded attachment. */
export function attachmentDownloadUrl(sessionId: string, fileId: string, projectId?: string | null): string {
  const query = scopeQueryString({ projectId });
  return `${BASE}/attachments/${encodeURIComponent(sessionId)}/${encodeURIComponent(fileId)}${query}`;
}

// ---------------------------------------------------------------------------
// SSE parsing (fetch → ReadableStream → TextDecoder)
// ---------------------------------------------------------------------------

/** One decoded SSE frame: `id:` / `event:` / joined `data:` lines (comments ignored). */
export interface SseMessage {
  id?: string;
  event?: string;
  data: string;
}

/**
 * Parse one SSE frame (lines separated by "\n"). Comment lines (`:...`) and blank lines are
 * ignored; `data:` lines are joined, `id:` and `event:` fields are captured.
 */
export function parseSseMessage(frame: string): SseMessage | null {
  let id: string | undefined;
  let eventName: string | undefined;
  const dataLines: string[] = [];
  for (const rawLine of frame.split("\n")) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (!line || line.startsWith(":")) continue;
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "data") dataLines.push(value);
    else if (field === "id") id = value;
    else if (field === "event") eventName = value;
  }
  if (dataLines.length === 0) return null;
  return { id, event: eventName, data: dataLines.join("\n") };
}

export interface SessionEventsOptions {
  /** Owning project id (sent as `?project_id=` so the backend validates session ownership). */
  projectId?: string | null;
  /** Resume cursor: replays buffered events with `seq > since`, then live. Omit for live-only. */
  since?: number | null;
  /**
   * Last observed server event-log epoch. Forwarded as `?epoch=...` so the server sets
   * `hello.reset` when the backend restarted (new epoch) even if `since` still fits the new log.
   */
  epoch?: string | null;
  signal?: AbortSignal;
  /** Called for each parsed event with its sequence number (from JSON `seq` or the SSE `id:` line). */
  onEvent: (event: SseEvent, seq: number | null) => void;
  /** Called once the HTTP response is open and events start flowing. */
  onOpen?: () => void;
  /** Called when the connection fails before/while streaming (never for deliberate aborts). */
  onError?: (error: unknown) => void;
}

/**
 * Open the long-lived session event stream (`GET /sessions/{id}/events[?since=N&epoch=E]`) and
 * dispatch parsed events until the stream ends, errors, or `signal` aborts. Resolves when the
 * server closes the stream cleanly; rejects on fetch/stream errors (rethrow of the error passed to
 * `onError`).
 */
export async function openSessionEvents(sessionId: string, options: SessionEventsOptions): Promise<void> {
  const { projectId, since, epoch, signal, onEvent, onOpen, onError } = options;
  const cursor = typeof since === "number" && Number.isFinite(since) ? Math.max(0, Math.floor(since)) : null;
  const params = new URLSearchParams();
  if (cursor !== null) params.set("since", String(cursor));
  const epochValue = typeof epoch === "string" ? epoch.trim() : "";
  if (epochValue) params.set("epoch", epochValue);
  appendScopeParams(params, { projectId });
  const encodedParams = params.toString();
  const query = encodedParams ? `?${encodedParams}` : "";

  let res: Response;
  try {
    res = await request(`/sessions/${encodeURIComponent(sessionId)}/events${query}`, {
      headers: { Accept: "text/event-stream" },
      cache: "no-store",
      signal,
    });
    if (!res.ok) throw new ApiError(res.status, await readError(res));
    if (!res.body) throw new ApiError(0, "事件流不可用");
  } catch (error) {
    if (!isAbortError(error) && !signal?.aborted) onError?.(error);
    throw error;
  }
  if (signal?.aborted) {
    // Aborted between the response headers arriving and the reader loop starting: never notify
    // the consumer or dispatch frames from a superseded stream.
    try {
      await res.body.cancel();
    } catch {
      // Body already closed.
    }
    return;
  }

  onOpen?.();

  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let reachedEnd = false;

  const emitFrame = (frame: string) => {
    // A single read() can resolve with a chunk containing many frames after the stream was
    // aborted (session switch): stop dispatching immediately instead of draining the buffer.
    if (signal?.aborted) return;
    const message = parseSseMessage(frame);
    if (!message) return;
    const payload = message.data.trim();
    if (!payload || payload === "[DONE]") return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(payload);
    } catch {
      return; // Malformed JSON frame — skip it rather than breaking the stream.
    }
    if (!isRecord(parsed) || typeof parsed.type !== "string") return;
    const event = parsed as unknown as SseEvent;
    let seq: number | null = typeof event.seq === "number" && Number.isFinite(event.seq) ? event.seq : null;
    if (seq === null && message.id !== undefined && /^\d+$/.test(message.id.trim())) {
      seq = Number(message.id.trim());
    }
    onEvent(event, seq);
  };

  try {
    while (true) {
      if (signal?.aborted) break;
      const { value, done } = await reader.read();
      if (done) {
        reachedEnd = true;
        break;
      }
      if (signal?.aborted) break;
      if (value) buffer += decoder.decode(value, { stream: true });
      buffer = buffer.replace(/\r\n/g, "\n");
      let sep = buffer.indexOf("\n\n");
      while (sep !== -1) {
        if (signal?.aborted) break;
        const frame = buffer.slice(0, sep);
        buffer = buffer.slice(sep + 2);
        emitFrame(frame);
        sep = buffer.indexOf("\n\n");
      }
      if (signal?.aborted) break;
    }
    if (!signal?.aborted) {
      buffer += decoder.decode();
      buffer = buffer.replace(/\r\n/g, "\n");
      if (buffer.trim()) emitFrame(buffer);
    }
  } catch (error) {
    if (!signal?.aborted && !isAbortError(error)) onError?.(error);
    throw error;
  } finally {
    if (!reachedEnd) {
      // Consumer stopped early (abort/unmount): tell the browser we no longer need the body.
      try {
        await reader.cancel();
      } catch {
        // Stream already closed / errored — nothing to cancel.
      }
    }
    reader.releaseLock();
  }
}

// ---------------------------------------------------------------------------
// Project container environment (`/api/projects/{id}/env*`)
// ---------------------------------------------------------------------------

export async function getProjectEnv(projectId: string, signal?: AbortSignal): Promise<ProjectEnvState> {
  const res = await request(`/projects/${encodeURIComponent(projectId)}/env`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  const env = normalizeProjectEnvState(await readJson<unknown>(res));
  if (!env) throw new ApiError(500, "后端返回了无法解析的项目环境状态");
  return env;
}

async function projectEnvAction(
  projectId: string,
  action: "start" | "stop" | "restart",
  signal?: AbortSignal,
): Promise<ProjectEnvActionResponse> {
  const res = await request(`/projects/${encodeURIComponent(projectId)}/env/${action}`, {
    method: "POST",
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  const raw = await readJson<unknown>(res);
  const record = isRecord(raw) ? raw : {};
  const env = normalizeProjectEnvState(record.env ?? raw);
  if (!env) throw new ApiError(500, "后端返回了无法解析的项目环境状态");
  return { ok: record.ok !== false, env };
}

export function startProjectEnv(projectId: string, signal?: AbortSignal): Promise<ProjectEnvActionResponse> {
  return projectEnvAction(projectId, "start", signal);
}

export function stopProjectEnv(projectId: string, signal?: AbortSignal): Promise<ProjectEnvActionResponse> {
  return projectEnvAction(projectId, "stop", signal);
}

export function restartProjectEnv(projectId: string, signal?: AbortSignal): Promise<ProjectEnvActionResponse> {
  return projectEnvAction(projectId, "restart", signal);
}

export async function getProjectEnvLogs(projectId: string, signal?: AbortSignal): Promise<ProjectEnvLogs> {
  const res = await request(`/projects/${encodeURIComponent(projectId)}/env/logs`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  return normalizeProjectEnvLogs(await readJson<unknown>(res));
}
