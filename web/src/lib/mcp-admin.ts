// Types and same-origin fetch helpers for MCP server administration (`/api/mcp/servers`).

import { ApiError } from "./api";
import { isRecord } from "./utils";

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

export interface McpServerConfigPayload {
  name: string;
  transport?: string;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  headers?: Record<string, string>;
  disabled?: boolean;
}

export type McpServerConfigPatch = Partial<{
  transport: string | null;
  command: string | null;
  args: string[] | null;
  env: Record<string, string> | null;
  url: string | null;
  headers: Record<string, string> | null;
  disabled: boolean | null;
}>;

export interface McpServerStoredConfig {
  name: string;
  transport: string;
  command: string;
  args: string[];
  env: Record<string, string>;
  url: string;
  headers: Record<string, string>;
  disabled: boolean;
}

export interface McpServerConfigDetail {
  config: McpServerStoredConfig;
  scope: string;
  server: McpServerInfo | null;
}

function stringRecord(raw: unknown): Record<string, string> {
  if (!isRecord(raw)) return {};
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (typeof value === "string") out[key] = value;
  }
  return out;
}

function normalizeStoredConfig(raw: unknown, fallbackName: string): McpServerStoredConfig {
  const data = isRecord(raw) ? raw : {};
  const args = Array.isArray(data.args) ? data.args.filter((v): v is string => typeof v === "string") : [];
  const rawTransport = typeof data.transport === "string" ? data.transport.trim() : "";
  return {
    name: typeof data.name === "string" && data.name ? data.name : fallbackName,
    transport: rawTransport || (typeof data.command === "string" && data.command ? "stdio" : "streamable-http"),
    command: typeof data.command === "string" ? data.command : "",
    args,
    env: stringRecord(data.env),
    url: typeof data.url === "string" ? data.url : "",
    headers: stringRecord(data.headers),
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
    config: normalizeStoredConfig(data.config, name),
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
