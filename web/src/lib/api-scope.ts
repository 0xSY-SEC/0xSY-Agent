// Shared ownership-scope helpers for backend APIs that accept `project_id` / `session_id`
// (and `unassigned=true` for records with no project/session owner).
//
// Call sites should pass the scope that identifies the resource they are acting on:
// - a chat/session resource uses the session's own project id (not a stale active project);
// - a project-wide list uses the active project id;
// - a task with neither session nor project uses `unassigned=true`.

export interface ApiScope {
  projectId?: string | null;
  sessionId?: string | null;
  /** Select records/tasks with no project/session ownership (`unassigned=true`). */
  unassigned?: boolean;
}

export interface ScopeQueryValues {
  project_id?: string;
  session_id?: string;
  unassigned?: "true";
}

/** Trim an id, treating empty/whitespace-only values as absent. */
export function cleanScopeId(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}

/**
 * Normalize an {@link ApiScope} into wire values:
 * - `project_id` / `session_id` are trimmed and omitted when empty;
 * - `unassigned` is only emitted when requested and neither project nor session is set.
 */
export function scopeValues(scope?: ApiScope | null): ScopeQueryValues {
  if (!scope) return {};
  const values: ScopeQueryValues = {};
  const projectId = cleanScopeId(scope.projectId);
  const sessionId = cleanScopeId(scope.sessionId);
  if (projectId) values.project_id = projectId;
  if (sessionId) values.session_id = sessionId;
  if (scope.unassigned === true && !projectId && !sessionId) values.unassigned = "true";
  return values;
}

/** Append the normalized scope parameters to an existing `URLSearchParams`. */
export function appendScopeParams(search: URLSearchParams, scope?: ApiScope | null): void {
  for (const [key, value] of Object.entries(scopeValues(scope))) {
    search.set(key, value);
  }
}

/** Build a `?project_id=...&session_id=...` query string (empty when unscoped). */
export function scopeQueryString(scope?: ApiScope | null): string {
  const search = new URLSearchParams();
  appendScopeParams(search, scope);
  const query = search.toString();
  return query ? `?${query}` : "";
}

/** Append a scope query to a path that may already carry query parameters. */
export function withScopeQuery(path: string, scope?: ApiScope | null): string {
  const query = scopeQueryString(scope);
  if (!query) return path;
  return `${path}${path.includes("?") ? "&" : "?"}${query.slice(1)}`;
}

/** JSON-body fields for scope (`project_id` / `session_id`; never `unassigned`). */
export function scopeBody(scope?: ApiScope | null): { project_id?: string; session_id?: string } {
  const values = scopeValues(scope);
  const body: { project_id?: string; session_id?: string } = {};
  if (values.project_id) body.project_id = values.project_id;
  if (values.session_id) body.session_id = values.session_id;
  return body;
}

/** Identity comparison used to detect that a response belongs to an older scope. */
export function sameScopeIdentity(a?: ApiScope | null, b?: ApiScope | null): boolean {
  const left = scopeValues(a);
  const right = scopeValues(b);
  return (
    left.project_id === right.project_id && left.session_id === right.session_id && left.unassigned === right.unassigned
  );
}

/** True for a backend 403 (usually a project/session ownership conflict). */
export function isForbiddenScopeError(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as { status?: unknown }).status === 403;
}

/**
 * True when a 403 belongs to a superseded project/session scope (e.g. the user switched project
 * while the request was in flight) and must be discarded silently instead of shown as an error.
 */
export function isStaleScopeError(error: unknown, requested?: ApiScope | null, current?: ApiScope | null): boolean {
  if (!isForbiddenScopeError(error)) return false;
  return !sameScopeIdentity(requested, current);
}
