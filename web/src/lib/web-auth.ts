// Web access token login & global 401 handling (BUG-58).
//
// When oxsy web runs with `--require-token` / `OXSY_WEB_TOKEN` / `<OXSY_HOME>/web-token`, every
// `/api/*` call without a valid token returns 401 `{"error":"web access token required"}`.
// This module:
// 1. Wraps `window.fetch` once to catch `/api/` 401s from any helper (lib/api, config-api, tasks,
//    traffic, direct fetch, ...), open ONE shared token dialog, exchange `GET /api/meta?token=`
//    for the HttpOnly `oxsy_token` cookie, and transparently retry the original request once.
// 2. Handles `?token=` / `?access_token=` in the address bar by exchanging it for the cookie
//    and stripping it from the URL.

export const WEB_TOKEN_STORAGE_KEY = "oxsy.webToken";

export interface WebAuthGateState {
  open: boolean;
  message: string;
  /** True once at least one `/api/` 401 has been observed (shows a manual reopen button if dismissed). */
  tokenRequired: boolean;
}

const INITIAL_STATE: WebAuthGateState = { open: false, message: "", tokenRequired: false };
let state: WebAuthGateState = INITIAL_STATE;
const listeners = new Set<() => void>();

let nativeFetch: typeof fetch | null = null;
let installed = false;
let loginPromise: Promise<boolean> | null = null;
let pendingResolve: ((ok: boolean) => void) | null = null;

function emit(): void {
  for (const listener of listeners) listener();
}

function setState(next: WebAuthGateState): void {
  if (state.open === next.open && state.message === next.message && state.tokenRequired === next.tokenRequired) {
    return;
  }
  state = next;
  emit();
}

export function getWebAuthState(): WebAuthGateState {
  return state;
}

export function subscribeWebAuth(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function getStoredWebToken(): string | null {
  if (typeof window === "undefined") return null;
  try {
    const value = window.sessionStorage.getItem(WEB_TOKEN_STORAGE_KEY);
    return value && value.trim() ? value.trim() : null;
  } catch {
    return null;
  }
}

function storeWebToken(token: string | null): void {
  if (typeof window === "undefined") return;
  try {
    if (token) window.sessionStorage.setItem(WEB_TOKEN_STORAGE_KEY, token);
    else window.sessionStorage.removeItem(WEB_TOKEN_STORAGE_KEY);
  } catch {
    // sessionStorage unavailable (privacy mode) — the HttpOnly cookie still works.
  }
}

/** Strip `token` / `access_token` from the address bar after exchanging it for a cookie. */
export function stripTokenFromUrl(): void {
  if (typeof window === "undefined") return;
  try {
    const url = new URL(window.location.href);
    if (!url.searchParams.has("token") && !url.searchParams.has("access_token")) return;
    url.searchParams.delete("token");
    url.searchParams.delete("access_token");
    window.history.replaceState(window.history.state, "", `${url.pathname}${url.search}${url.hash}`);
  } catch {
    // History API unavailable — ignore.
  }
}

function rawFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const f = nativeFetch ?? (typeof window !== "undefined" ? window.fetch.bind(window) : fetch);
  return f(input, init);
}

export function openTokenLoginDialog(message?: string): void {
  requestTokenLogin(message ?? "后端启用了 Web 访问令牌，请输入令牌以继续。");
}

export function closeTokenLoginDialog(): void {
  finishTokenLogin(false);
}

function finishTokenLogin(ok: boolean): void {
  const resolve = pendingResolve;
  pendingResolve = null;
  loginPromise = null;
  setState({ ...state, open: false, tokenRequired: ok ? false : state.tokenRequired });
  resolve?.(ok);
}

function requestTokenLogin(message: string): Promise<boolean> {
  if (typeof window === "undefined") return Promise.resolve(false);
  if (loginPromise) {
    if (message && state.message !== message) setState({ ...state, open: true, message });
    return loginPromise;
  }
  setState({ open: true, message, tokenRequired: true });
  loginPromise = new Promise<boolean>((resolve) => {
    pendingResolve = resolve;
  });
  return loginPromise;
}

/**
 * Exchange a token via `GET /api/meta?token=<token>` (backend sets the HttpOnly `oxsy_token`
 * cookie on success). Keeps the token in sessionStorage as a Bearer header fallback and
 * resolves all pending 401 retries when it was triggered by the dialog.
 */
export async function loginWithToken(token: string): Promise<{ ok: true } | { ok: false; message: string }> {
  const clean = token.trim();
  if (!clean) return { ok: false, message: "请输入访问令牌" };
  let res: Response;
  try {
    res = await rawFetch(`/api/meta?token=${encodeURIComponent(clean)}`, {
      method: "GET",
      headers: { Accept: "application/json" },
      cache: "no-store",
      credentials: "same-origin",
    });
  } catch {
    return { ok: false, message: "无法连接后端服务，请稍后重试" };
  }
  if (!res.ok) {
    if (res.status === 401) return { ok: false, message: "令牌无效，请核对后重新输入" };
    return { ok: false, message: `验证失败（HTTP ${res.status}），请稍后重试` };
  }
  storeWebToken(clean);
  stripTokenFromUrl();
  if (pendingResolve || state.open) finishTokenLogin(true);
  else setState({ ...state, tokenRequired: false });
  return { ok: true };
}

function isSameOriginApiRequest(input: RequestInfo | URL): boolean {
  if (typeof window === "undefined") return false;
  try {
    const raw = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const url = new URL(raw, window.location.origin);
    return url.origin === window.location.origin && (url.pathname === "/api" || url.pathname.startsWith("/api/"));
  } catch {
    return false;
  }
}

/** Install the global `window.fetch` 401 interceptor (idempotent; returns uninstall cleanup). */
export function installWebAuthInterceptor(): () => void {
  if (typeof window === "undefined") return () => {};
  if (installed) return () => {};
  installed = true;
  const originalFetch = window.fetch.bind(window);
  nativeFetch = originalFetch;

  const wrappedFetch: typeof fetch = async (input, init) => {
    if (!isSameOriginApiRequest(input)) return originalFetch(input, init);

    const buildInit = (): RequestInit | undefined => {
      const token = getStoredWebToken();
      if (!token) return init;
      const baseHeaders = init?.headers ?? (input instanceof Request ? input.headers : undefined);
      const headers = new Headers(baseHeaders);
      if (!headers.has("Authorization") && !headers.has("X-OXSY-Token")) {
        headers.set("Authorization", `Bearer ${token}`);
      }
      return { ...init, headers };
    };

    const effectiveInit = buildInit();
    // Clone a Request before the first fetch so its body is still available for the 401 retry.
    const primaryInput = input instanceof Request ? input.clone() : input;
    const response = await originalFetch(primaryInput, effectiveInit);
    if (response.status !== 401) return response;

    // Backend returns 401 exclusively from the web access-token middleware.
    const loggedIn = await requestTokenLogin("后端启用了 Web 访问令牌（401），请输入令牌后继续");
    if (!loggedIn) return response;
    try {
      const retryInput = input instanceof Request ? input.clone() : input;
      return await originalFetch(retryInput, buildInit());
    } catch {
      return response;
    }
  };

  window.fetch = wrappedFetch;

  // If the URL already carries `?token=...` (e.g. static dev server, or cookie not yet set),
  // exchange it proactively so SSE / images / downloads get the HttpOnly cookie too.
  try {
    const params = new URL(window.location.href).searchParams;
    const urlToken = params.get("token") ?? params.get("access_token");
    if (urlToken && urlToken.trim()) {
      void loginWithToken(urlToken);
    }
  } catch {
    // Ignore URL parse errors.
  }

  return () => {
    if (window.fetch === wrappedFetch) window.fetch = originalFetch;
    installed = false;
    nativeFetch = null;
  };
}
