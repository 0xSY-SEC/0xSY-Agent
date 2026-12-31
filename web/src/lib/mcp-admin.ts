// Types and same-origin fetch helpers for MCP server administration (`/api/mcp/servers`).

import { ApiError } from "./api";
import { errorMessage, isRecord } from "./utils";

export type McpServerStatus = "connected" | "connecting" | "failed" | "disabled" | "disconnected";

export type McpTransport = "stdio" | "http" | "streamable-http" | "sse";

export interface McpToolInfo {
  name: string;
  description: string;
}

export interface McpPromptArgument {
  name: string;
  description: string | null;
  required: boolean;
}

export interface McpPromptInfo {
  name: string;
  description: string;
  arguments: McpPromptArgument[];
}

export interface McpServerInfo {
  name: string;
  transport: string;
  target: string;
  enabled: boolean;
  status: McpServerStatus;
  error: string | null;
  latency_ms: number | null;
  tools_count: number;
  tools: McpToolInfo[];
  prompts_count: number;
  prompts: McpPromptInfo[];
  has_resources: boolean;
}

const BASE = "/api/mcp/servers";

const KNOWN_STATUSES = new Set<string>(["connected", "connecting", "failed", "disabled", "disconnected"]);

async function request(path: string, init?: RequestInit): Promise<Response> {
  try {
    return await fetch(`${BASE}${path}`, init);
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端服务");
  }
}

async function readError(res: Response): Promise<string> {
  try {
    const text = (await res.text()).trim();
    if (text) {
      try {
        const data: unknown = JSON.parse(text);
        if (isRecord(data) && typeof data.error === "string" && data.error.trim()) return data.error.trim();
      } catch {
        // Not JSON — fall back to the raw body snippet.
      }
      return text.slice(0, 300);
    }
  } catch {
    // Body already consumed or unreadable.
  }
  return `请求失败（HTTP ${res.status}）`;
}

async function readJson(res: Response): Promise<unknown> {
  if (!res.ok) throw new ApiError(res.status, await readError(res));
  try {
    return await res.json();
  } catch {
    throw new ApiError(res.status, "后端返回了无法解析的数据");
  }
}

function normalizeTool(raw: unknown): McpToolInfo | null {
  if (!isRecord(raw) || typeof raw.name !== "string" || !raw.name) return null;
  return {
    name: raw.name,
    description: typeof raw.description === "string" ? raw.description : "",
  };
}

function normalizePromptArgument(raw: unknown): McpPromptArgument | null {
  if (!isRecord(raw) || typeof raw.name !== "string" || !raw.name) return null;
  return {
    name: raw.name,
    description: typeof raw.description === "string" && raw.description ? raw.description : null,
    required: Boolean(raw.required),
  };
}

function normalizePrompt(raw: unknown): McpPromptInfo | null {
  if (!isRecord(raw) || typeof raw.name !== "string" || !raw.name) return null;
  const args = Array.isArray(raw.arguments) ? raw.arguments : [];
  const argumentsList: McpPromptArgument[] = [];
  for (const arg of args) {
    const normalized = normalizePromptArgument(arg);
    if (normalized) argumentsList.push(normalized);
  }
  return {
    name: raw.name,
    description: typeof raw.description === "string" ? raw.description : "",
    arguments: argumentsList,
  };
}

export function normalizeMcpServer(raw: unknown, fallbackName = ""): McpServerInfo | null {
  if (!isRecord(raw)) return null;
  const name = typeof raw.name === "string" && raw.name ? raw.name : fallbackName;
  if (!name) return null;

  const rawStatus = typeof raw.status === "string" ? raw.status : "";
  const status: McpServerStatus = KNOWN_STATUSES.has(rawStatus) ? (rawStatus as McpServerStatus) : "disconnected";

  const tools: McpToolInfo[] = [];
  if (Array.isArray(raw.tools)) {
    for (const entry of raw.tools) {
      const tool = normalizeTool(entry);
      if (tool) tools.push(tool);
    }
  }

  const prompts: McpPromptInfo[] = [];
  if (Array.isArray(raw.prompts)) {
    for (const entry of raw.prompts) {
      const prompt = normalizePrompt(entry);
      if (prompt) prompts.push(prompt);
    }
  }

  const enabled = typeof raw.enabled === "boolean" ? raw.enabled : status !== "disabled";

  return {
    name,
    transport: typeof raw.transport === "string" && raw.transport ? raw.transport : "stdio",
    target: typeof raw.target === "string" ? raw.target : "",
    enabled,
    status,
    error: typeof raw.error === "string" && raw.error ? raw.error : null,
    latency_ms: typeof raw.latency_ms === "number" && Number.isFinite(raw.latency_ms) ? raw.latency_ms : null,
    tools_count:
      typeof raw.tools_count === "number" && Number.isFinite(raw.tools_count) ? raw.tools_count : tools.length,
    tools,
    prompts_count:
      typeof raw.prompts_count === "number" && Number.isFinite(raw.prompts_count) ? raw.prompts_count : prompts.length,
    prompts,
    has_resources: Boolean(raw.has_resources),
  };
}

function normalizeServerList(raw: unknown): McpServerInfo[] {
  const list = isRecord(raw) && Array.isArray(raw.servers) ? raw.servers : Array.isArray(raw) ? raw : [];
  const servers: McpServerInfo[] = [];
  for (const entry of list) {
    const server = normalizeMcpServer(entry);
    if (server) servers.push(server);
  }
  return servers;
}

export async function listMcpServers(signal?: AbortSignal): Promise<McpServerInfo[]> {
  const res = await request("", {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  return normalizeServerList(await readJson(res));
}

export async function reconnectMcpServer(name: string, signal?: AbortSignal): Promise<McpServerInfo> {
  const res = await request(`/${encodeURIComponent(name)}/reconnect`, {
    method: "POST",
    headers: { Accept: "application/json" },
    signal,
  });
  const data = await readJson(res);
  const server = isRecord(data) ? normalizeMcpServer(data.server, name) : null;
  if (!server) throw new ApiError(res.status, "后端未返回服务器状态");
  return server;
}

export async function toggleMcpServer(name: string, enabled: boolean, signal?: AbortSignal): Promise<McpServerInfo> {
  const res = await request(`/${encodeURIComponent(name)}/toggle`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ enabled }),
    signal,
  });
  const data = await readJson(res);
  const server = isRecord(data) ? normalizeMcpServer(data.server, name) : null;
  if (!server) throw new ApiError(res.status, "后端未返回服务器状态");
  return server;
}

// ---------------------------------------------------------------------------
// Server config CRUD (POST / PATCH / DELETE / GET config)
// ---------------------------------------------------------------------------

/** Redacted representation of one env/header entry returned by `GET /api/mcp/servers/{name}`. */
export interface McpSecretStatus {
  name: string;
  is_set: boolean;
}

export interface McpServerConfigPayload {
  name: string;
  transport?: string;
  command?: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string> | null;
  url?: string;
  headers?: Record<string, string> | null;
  disabled?: boolean;
}

export type McpServerConfigPatch = Partial<{
  transport: string | null;
  command: string | null;
  args: string[] | null;
  cwd: string | null;
  /** Key mapped to: new value (set), "" (keep existing), null (delete); whole field null clears all. */
  env: Record<string, string | null> | null;
  url: string | null;
  headers: Record<string, string | null> | null;
  disabled: boolean | null;
}>;

export interface McpServerStoredConfig {
  name: string;
  transport: string;
  command: string;
  args: string[];
  /** Redacted status list (`name`, `is_set`) — secret values are never returned by the backend. */
  env: McpSecretStatus[];
  url: string;
  headers: McpSecretStatus[];
  cwd: string;
  disabled: boolean;
}

export interface McpServerConfigDetail {
  config: McpServerStoredConfig;
  scope: string;
  server: McpServerInfo | null;
}

/** Editable row for env/header entries; existing rows only know whether a value is set. */
export interface McpSecretRow {
  key: string;
  value: string;
  /** True for entries loaded from the server (value hidden; empty submit keeps the existing value). */
  existing?: boolean;
  /** True when the backend reports the existing entry has a non-empty value. */
  isSet?: boolean;
}

/**
 * Normalize the backend's redacted `env`/`headers` list (`[{name, is_set}]`, name-sorted).
 * Also tolerates legacy object maps by keeping only the key + whether a value exists — raw
 * secret strings are never retained.
 */
export function normalizeMcpSecretStatuses(raw: unknown): McpSecretStatus[] {
  const byName = new Map<string, boolean>();
  if (Array.isArray(raw)) {
    for (const entry of raw) {
      if (!isRecord(entry)) continue;
      const name = typeof entry.name === "string" ? entry.name.trim() : "";
      if (!name) continue;
      byName.set(name, entry.is_set === true);
    }
  } else if (isRecord(raw)) {
    for (const [key, value] of Object.entries(raw)) {
      const name = key.trim();
      if (!name) continue;
      byName.set(name, typeof value === "string" && value.length > 0);
    }
  }
  return Array.from(byName.entries())
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([name, is_set]) => ({ name, is_set }));
}

/** Convert redacted status entries into editable rows (values hidden; `isSet` drives the placeholder). */
export function secretRowsFromStatuses(statuses: McpSecretStatus[]): McpSecretRow[] {
  return statuses.map((status) => ({
    key: status.name,
    value: "",
    existing: true,
    isSet: status.is_set,
  }));
}

/**
 * Find a blank-key row with a value (invalid input). Empty rows are ignored.
 */
export function mcpSecretRowsError(rows: McpSecretRow[]): string | null {
  for (const row of rows) {
    if (!row.key.trim() && row.value.trim() !== "") return "存在未填写键名的行";
  }
  return null;
}

/**
 * Build the `env` / `headers` object for a CREATE request: only non-empty keys with non-empty
 * values are sent (empty rows are ignored). Returns `undefined` when nothing should be sent.
 */
export function buildMcpSecretCreate(rows: McpSecretRow[]): Record<string, string> | undefined {
  const out: Record<string, string> = {};
  for (const row of rows) {
    const key = row.key.trim();
    if (!key || row.value === "") continue;
    out[key] = row.value;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Build the PATCH body for `env` / `headers` from the redacted original statuses and current rows:
 * - untouched existing entries submit `""` (keep the stored secret);
 * - edited/new entries submit their new value;
 * - removed existing entries submit `null`;
 * - deleting every entry sends `null` for the whole field (clear all);
 * - when nothing changed, returns `undefined` (omit the field so it is not modified).
 */
export function buildMcpSecretPatch(
  original: McpSecretStatus[],
  rows: McpSecretRow[],
): Record<string, string | null> | null | undefined {
  const originalNames = new Set(original.map((entry) => entry.name));
  const currentByKey = new Map<string, McpSecretRow>();
  for (const row of rows) {
    const key = row.key.trim();
    if (!key) continue;
    currentByKey.set(key, row);
  }
  const deletions: string[] = [];
  const keptBlank: Array<[string, string]> = [];
  const additions: Array<[string, string]> = [];
  let changed = false;

  for (const status of original) {
    const row = currentByKey.get(status.name);
    if (!row) {
      deletions.push(status.name);
      changed = true;
      continue;
    }
    if (row.value !== "") {
      additions.push([status.name, row.value]);
      changed = true;
    } else {
      keptBlank.push([status.name, ""]);
    }
  }
  for (const [key, row] of currentByKey) {
    if (originalNames.has(key)) continue;
    if (row.value !== "") {
      additions.push([key, row.value]);
      changed = true;
    }
  }

  if (!changed) return undefined;
  if (currentByKey.size === 0) return null;
  const patch: Record<string, string | null> = {};
  for (const name of deletions) patch[name] = null;
  for (const [name, value] of keptBlank) patch[name] = value;
  for (const [name, value] of additions) patch[name] = value;
  return patch;
}

/** True when a backend 403 means the platform has no web access token configured for MCP admin. */
export function isMcpAccessTokenRequiredError(error: unknown): boolean {
  return error instanceof ApiError && error.status === 403;
}

/**
 * Human-readable MCP mutation error. Backend 403 reasons already explain the missing access
 * token; if a shorter 403 body is returned, append the configuration guidance explicitly.
 */
export function formatMcpError(error: unknown): string {
  const message = errorMessage(error);
  if (isMcpAccessTokenRequiredError(error) && !/访问令牌|OXSY_WEB_TOKEN|web-token/i.test(message)) {
    return `${message}（平台尚未配置访问令牌；请先按服务端部署说明配置访问令牌后重试）`;
  }
  return message;
}

export function normalizeMcpStoredConfig(raw: unknown, fallbackName: string): McpServerStoredConfig {
  const data = isRecord(raw) ? raw : {};
  const args = Array.isArray(data.args) ? data.args.filter((v): v is string => typeof v === "string") : [];
  const rawTransport = typeof data.transport === "string" ? data.transport.trim() : "";
  return {
    name: typeof data.name === "string" && data.name ? data.name : fallbackName,
    transport: rawTransport || (typeof data.command === "string" && data.command ? "stdio" : "streamable-http"),
    command: typeof data.command === "string" ? data.command : "",
    args,
    env: normalizeMcpSecretStatuses(data.env),
    url: typeof data.url === "string" ? data.url : "",
    headers: normalizeMcpSecretStatuses(data.headers),
    cwd: typeof data.cwd === "string" ? data.cwd.trim() : "",
    disabled: Boolean(data.disabled),
  };
}

export async function createMcpServer(input: McpServerConfigPayload, signal?: AbortSignal): Promise<McpServerInfo> {
  const res = await request("", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(input),
    signal,
  });
  const data = await readJson(res);
  const server = isRecord(data) ? normalizeMcpServer(data.server, input.name) : null;
  if (!server) throw new ApiError(res.status, "后端未返回服务器状态");
  return server;
}

export async function getMcpServerConfig(name: string, signal?: AbortSignal): Promise<McpServerConfigDetail> {
  const res = await request(`/${encodeURIComponent(name)}`, {
    headers: { Accept: "application/json" },
    cache: "no-store",
    signal,
  });
  const data = await readJson(res);
  if (!isRecord(data)) throw new ApiError(res.status, "后端未返回服务器配置");
  return {
    config: normalizeMcpStoredConfig(data.config, name),
    scope: typeof data.scope === "string" ? data.scope : "user",
    server: normalizeMcpServer(data.server, name),
  };
}

export async function updateMcpServer(
  name: string,
  patch: McpServerConfigPatch,
  signal?: AbortSignal,
): Promise<McpServerInfo> {
  const res = await request(`/${encodeURIComponent(name)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(patch),
    signal,
  });
  const data = await readJson(res);
  const server = isRecord(data) ? normalizeMcpServer(data.server, name) : null;
  if (!server) throw new ApiError(res.status, "后端未返回服务器状态");
  return server;
}

export async function deleteMcpServer(name: string, signal?: AbortSignal): Promise<void> {
  const res = await request(`/${encodeURIComponent(name)}`, {
    method: "DELETE",
    headers: { Accept: "application/json" },
    signal,
  });
  await readJson(res);
}
