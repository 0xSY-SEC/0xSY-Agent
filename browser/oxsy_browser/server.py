"""stdio JSON Lines JSON-RPC server for the 0xSY-Agent browser sidecar.

Transport: one JSON object per line on stdin/stdout (UTF-8).
Requests:  {"id": 1, "method": "start", "params": {...}}
Responses: {"id": 1, "result": {...}}  or  {"id": 1, "error": {"message": "..."}}
Notify:    {"method": "traffic"|"traffic_ws"|"screencast", "params": {...}}   (no id)

Methods: ping, start, stop, state, act, takeover, screencast_start, screencast_stop, input, view,
set_policy, bindings, cancel (request_id-scoped cancellation of an in-flight act/state).

stdout carries ONLY protocol lines: ``main()`` duplicates fd 1 for the protocol
writer and points fd 1 / sys.stdout at stderr so stray prints from libraries
cannot corrupt the stream. All logs go to stderr.
"""

from __future__ import annotations

import asyncio
import atexit
import contextvars
import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import __version__, browser_use_version
from .chrome import (
    ChromiumNotFoundError,
    ChromeInstance,
    find_chromium,
    is_within_profile_root,
    launch_chromium,
    mark_user_data_dir,
    prepare_user_data_dir,
    terminate_process,
)
from .control import CdpControl, ControlError
from .engine import BrowserEngine, EngineError
from .netguard import SocksPolicyProxy
from .security import DomainPolicy, redact_obj, redact_text, sanitize_traffic_payload, secret_values
from .tabscope import TabScopeError
from .traffic import InterceptionError, TrafficCapture
from .upload_registry import UploadRegistry

logger = logging.getLogger("oxsy_browser")

DEFAULT_SCREENSHOT_DIR = os.path.join(tempfile.gettempdir(), "oxsy-browser-shots")
DEFAULT_DOWNLOAD_DIR = os.path.join(tempfile.gettempdir(), "oxsy-browser-downloads")


class RpcError(Exception):
    """Error returned to the caller as ``{"error": {"message": ...}}``."""


_MAX_CDP_DISCOVERY_BYTES = 65_536


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects during external CDP discovery."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


# Proxy env vars bypassed (same as chrome._LOCAL_OPENER), but redirects disabled so a
# discovery endpoint cannot bounce us onto another host before we check webSocketDebuggerUrl.
_CDP_DISCOVERY_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirectHandler()
)


def _parse_cdp_url(value: Any) -> urllib.parse.SplitResult:
    """Parse a CDP HTTP(S)/WS(S) URL, rejecting userinfo, fragments, whitespace and bad ports."""
    if not isinstance(value, str) or not value:
        raise ValueError("URL must be a non-empty string")
    if any(ord(ch) <= 32 or ord(ch) == 127 or ch == "\\" for ch in value):
        raise ValueError("URL must not contain whitespace, control characters or backslashes")
    parts = urllib.parse.urlsplit(value)
    if parts.scheme not in ("http", "https", "ws", "wss"):
        raise ValueError(f"unsupported URL scheme {parts.scheme!r}")
    if not parts.hostname:
        raise ValueError("URL must include a hostname")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid port in URL {value!r}") from exc
    if port == 0:
        raise ValueError("port 0 is not allowed")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("URL must not contain user information (@)")
    if parts.fragment:
        raise ValueError("URL must not contain a fragment")
    return parts


def _cdp_authority(parts: urllib.parse.SplitResult) -> tuple[str, int]:
    default_port = 443 if parts.scheme in ("https", "wss") else 80
    return (parts.hostname or "").lower(), parts.port if parts.port is not None else default_port


def _fetch_cdp_version(base: str, timeout: float = 5.0) -> dict[str, Any]:
    """GET ``<base>/json/version`` without following redirects, capped at 64 KiB."""
    with _CDP_DISCOVERY_OPENER.open(base + "/json/version", timeout=timeout) as resp:
        status = getattr(resp, "status", 200)
        if status != 200:
            raise ValueError(f"CDP discovery returned HTTP {status}")
        raw = resp.read(_MAX_CDP_DISCOVERY_BYTES + 1)
    if len(raw) > _MAX_CDP_DISCOVERY_BYTES:
        raise ValueError(f"CDP discovery response exceeds {_MAX_CDP_DISCOVERY_BYTES} bytes")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("CDP discovery response is not a JSON object")
    return payload


def _validate_discovered_ws_url(discovery_base: str, ws_url: Any) -> str | None:
    """Validate ``webSocketDebuggerUrl`` returned by an http(s) discovery endpoint.

    Missing/empty values keep the legacy ``None`` fallback (callers then skip the dedicated
    browser-level websocket). Present values must be same-authority ``ws(s)://`` URLs and must
    use ``wss://`` when discovery itself used ``https://``.
    """
    if ws_url is None or ws_url == "":
        return None
    if not isinstance(ws_url, str):
        raise RpcError("invalid webSocketDebuggerUrl in CDP discovery response: expected a string")
    try:
        ws_parts = _parse_cdp_url(ws_url)
        base_parts = _parse_cdp_url(discovery_base)
    except ValueError as exc:
        raise RpcError(f"invalid webSocketDebuggerUrl from {discovery_base}/json/version: {exc}") from exc
    if ws_parts.scheme not in ("ws", "wss"):
        raise RpcError(
            f"invalid webSocketDebuggerUrl scheme {ws_parts.scheme!r} (expected ws:// or wss://)"
        )
    if base_parts.scheme == "https" and ws_parts.scheme != "wss":
        raise RpcError("HTTPS CDP discovery returned an insecure ws:// webSocketDebuggerUrl (expected wss://)")
    if _cdp_authority(ws_parts) != _cdp_authority(base_parts):
        raise RpcError(
            f"CDP discovery returned mismatched webSocketDebuggerUrl authority "
            f"({ws_parts.netloc} != {base_parts.netloc}); if a reverse proxy exposes WebSocket on a "
            "different host, pass the full ws:// or wss:// URL as cdp_url directly"
        )
    return ws_url


def _remove_profile_dir(path: str) -> None:
    """Remove a temporary Chrome profile directory.

    On Windows, Chrome child processes can release file locks slightly after process
    exit and create read-only cache files; retry briefly and clear read-only flags.
    """
    if sys.platform != "win32":
        shutil.rmtree(path, ignore_errors=True)
        return

    def _on_error(func, target, _exc_info):
        try:
            os.chmod(target, stat.S_IWRITE)
            func(target)
        except Exception:
            pass

    deadline = time.monotonic() + 5.0
    while True:
        shutil.rmtree(path, ignore_errors=False, onerror=_on_error)
        if not os.path.exists(path):
            return
        if time.monotonic() >= deadline:
            shutil.rmtree(path, ignore_errors=True)
            return
        time.sleep(0.2)


def _require_int(params: dict, name: str, action: str) -> int:
    if name not in params or params[name] is None:
        raise RpcError(f"{action} requires integer '{name}'")
    value = params[name]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RpcError(f"{action} '{name}' must be an integer, got {value!r}")
    if isinstance(value, float) and not value.is_integer():
        raise RpcError(f"{action} '{name}' must be an integer, got {value!r}")
    return int(value)


def _coerce_int(
    value: Any, name: str, *, default: int | None = None, lo: int | None = None, hi: int | None = None
) -> int:
    if value is None:
        value = default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RpcError(f"'{name}' must be a number, got {value!r}")
    if isinstance(value, float) and not value.is_integer():
        raise RpcError(f"'{name}' must be an integer, got {value!r}")
    result = int(value)
    if lo is not None and result < lo:
        raise RpcError(f"'{name}' must be >= {lo}")
    if hi is not None and result > hi:
        result = hi
    return result


def _string_list(value: Any, name: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) for item in value):
        raise RpcError(f"'{name}' must be a list of strings")
    return [item for item in value if item.strip()]


def _policy_from_params(params: dict) -> DomainPolicy:
    """Build a DomainPolicy from ``start`` / ``set_policy`` params (fail closed on bad types)."""
    allow_domains = _string_list(params.get("allow_domains"), "allow_domains")
    block_domains = _string_list(params.get("block_domains"), "block_domains")
    block_private = bool(params.get("block_private", False))
    allow_metadata = bool(params.get("allow_metadata", False))
    try:
        return DomainPolicy(
            allow_domains=allow_domains,
            block_domains=block_domains,
            block_private=block_private,
            allow_metadata=allow_metadata,
            scope=params.get("scope"),
        )
    except ValueError as exc:
        raise RpcError(f"invalid browser policy: {exc}") from exc


_VIEW_ACTIONS = frozenset(
    {"state", "navigate", "back", "forward", "reload", "new_tab", "activate_tab", "close_tab"}
)
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")

# Per-RPC total deadline budgets (seconds). Rust client timeouts are set with a grace margin
# above these so a slow view write returns a JSON-RPC error instead of tripping the Rust hard
# timeout; inner sub-steps share the remaining budget via `_remaining_timeout`.
_VIEW_WRITE_BUDGET = 20.0
_VIEW_STATE_BUDGET = 2.0
_RPC_DEADLINE: contextvars.ContextVar[float | None] = contextvars.ContextVar(
    "oxsy_rpc_deadline", default=None
)


def _rpc_budget_for(method: str, params: dict) -> float | None:
    """Total wall-clock budget for one RPC (None = unlimited, e.g. start/stop)."""
    if method in ("start", "stop"):
        return None
    if method == "view":
        action = params.get("action", "state") if isinstance(params, dict) else "state"
        return _VIEW_STATE_BUDGET if action == "state" else _VIEW_WRITE_BUDGET
    if method == "act":
        action = params.get("action") if isinstance(params, dict) else None
        if action == "wait":
            try:
                secs = float((params or {}).get("seconds", 1.0))
            except (TypeError, ValueError):
                secs = 1.0
            secs = max(0.0, min(secs, 300.0))
            return secs + 15.0
        if action in ("evaluate_js", "evaluate_js_raw", "extract"):
            return 40.0
        if action in ("download", "screenshot", "get_state"):
            return 65.0
        return 95.0
    if method == "state":
        return 65.0
    if method == "takeover":
        return 30.0
    if method == "input":
        return 12.0
    if method == "screencast_start":
        return 15.0
    if method in ("screencast_stop", "bindings", "ping", "cancel"):
        return 8.0
    return 40.0


def _remaining_timeout(cap: float) -> float:
    """Clamp a sub-step timeout to the remaining per-RPC deadline budget."""
    deadline = _RPC_DEADLINE.get()
    if deadline is None:
        return cap
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RpcError("RPC deadline exceeded")
    return max(0.05, min(cap, remaining))


async def _bounded_sleep(seconds: float) -> None:
    deadline = _RPC_DEADLINE.get()
    if deadline is not None:
        seconds = min(seconds, max(0.0, deadline - time.monotonic()))
    if seconds > 0:
        await asyncio.sleep(seconds)


def _normalize_view_url(raw: str) -> str:
    """Normalize a human-typed address-bar URL to http/https/about:blank (no policy check)."""
    if not isinstance(raw, str):
        raise RpcError("'url' must be a string")
    text = raw.strip()
    if not text:
        raise RpcError("url must not be empty")
    low = text.lower()
    if low == "about:blank":
        return "about:blank"
    if low.startswith("http://") or low.startswith("https://"):
        return text
    # Bare host:port local inputs (localhost:8080/x) are hosts, not a URL scheme.
    parts = re.split(r"[/\s]", text, maxsplit=1)
    host_part = parts[0] if parts else ""
    host_only = host_part.split(":", 1)[0]
    is_ipv4 = False
    try:
        ipaddress.IPv4Address(host_only)
        is_ipv4 = True
    except ValueError:
        is_ipv4 = False
    if host_part.lower().startswith("localhost") or host_part.startswith("[") or is_ipv4:
        return f"http://{text}"
    if _URL_SCHEME_RE.match(text):
        raise RpcError("unsupported url scheme: only http/https/about:blank allowed")
    return f"https://{text}"


class Sidecar:
    """Implements the JSON-RPC methods on top of Chromium + browser-use + CDP capture/control."""

    def __init__(self, write_line: Callable[[dict], None]):
        self._write_line = write_line
        self._engine: BrowserEngine | None = None
        self._traffic: TrafficCapture | None = None
        self._netguard: SocksPolicyProxy | None = None
        self._control: CdpControl | None = None
        self._policy: DomainPolicy | None = None
        self._secrets: dict[str, str] = {}
        self._control_mode: str = "agent"
        self._chrome_proc: subprocess.Popen | None = None
        self._chrome_pid: int | None = None
        self._cdp_url: str | None = None
        self._external = False
        self._temp_user_data_dir: str | None = None
        self._user_data_dir: str | None = None
        self._started_at: float | None = None
        self._screencast_pinned = False
        self._screencast_prev_target: str | None = None
        # Serializes stateful browser operations; lightweight control/HITL RPCs (view/input/
        # takeover/screencast/bindings/ping) bypass this lock so a long action (e.g. wait) never
        # blocks the human control channel.
        self._browser_lock = asyncio.Lock()
        # The currently executing serialized browser operation (`act` / `state`), used by the
        # `cancel` RPC to stop one specific in-flight request without affecting other tabs or
        # killing Chrome: {"token", "task", "request_id", "owner", "tab_handle", "method"}.
        self._active_op: dict[str, Any] | None = None

    # ------------------------------------------------------------------ plumbing

    _SERIALIZED_METHODS = frozenset({"start", "stop", "state", "act", "set_policy"})

    def notify(self, method: str, params: dict) -> None:
        if method in ("traffic", "traffic_ws"):
            params = sanitize_traffic_payload(params, self._secrets)
        self._write_line({"method": method, "params": params})

    def redact(self, value: Any) -> Any:
        values = secret_values(self._secrets)
        return redact_obj(value, values) if values else value

    def redact_text_value(self, text: str) -> str:
        return redact_text(text, secret_values(self._secrets))

    def _rpc_budget(self, method: str, params: dict) -> float | None:
        return _rpc_budget_for(method, params)

    async def handle(self, method: str, params: dict, request_id: Any = None) -> dict:
        try:
            try:
                budget = self._rpc_budget(method, params)
            except Exception:
                budget = None

            async def _run() -> dict:
                if method in self._SERIALIZED_METHODS:
                    async with self._browser_lock:
                        # Only long page operations (`act` / `state`) are cancellable by a
                        # request-scoped `cancel`; `start`/`stop`/`set_policy` keep their own
                        # lifecycle cleanup and are not interrupted mid-way.
                        track = method in ("act", "state")
                        token = object()
                        if track:
                            owner = params.get("owner") if isinstance(params, dict) else None
                            tab_handle = params.get("tab_handle") if isinstance(params, dict) else None
                            self._active_op = {
                                "token": token,
                                "task": asyncio.current_task(),
                                "request_id": request_id,
                                "owner": owner if isinstance(owner, str) else None,
                                "tab_handle": tab_handle if isinstance(tab_handle, str) else None,
                                "method": method,
                            }
                        try:
                            return await self._dispatch(method, params)
                        finally:
                            if track and self._active_op is not None and self._active_op.get("token") is token:
                                self._active_op = None
                return await self._dispatch(method, params)

            if budget is None or budget <= 0:
                return await _run()
            token = _RPC_DEADLINE.set(time.monotonic() + float(budget))
            try:
                return await asyncio.wait_for(_run(), timeout=float(budget))
            except asyncio.TimeoutError:
                # Prefer stopping the in-flight navigation over leaving a wedged page loading.
                await self._best_effort_stop_loading()
                raise RpcError(
                    f"{method} timed out after {float(budget):g}s (RPC deadline exceeded)"
                ) from None
            finally:
                _RPC_DEADLINE.reset(token)
        except RpcError as exc:
            message = self.redact_text_value(str(exc))
            if message != str(exc):
                raise RpcError(message) from None
            raise

    async def _dispatch(self, method: str, params: dict) -> dict:
        if method == "ping":
            return self._ping(params)
        if method == "start":
            return await self._start(params)
        if method == "stop":
            return await self._stop(params)
        if method == "state":
            return await self._state(params)
        if method == "act":
            return await self._act(params)
        if method == "set_policy":
            return await self._set_policy(params)
        if method == "takeover":
            return await self._takeover(params)
        if method == "screencast_start":
            return await self._screencast_start(params)
        if method == "screencast_stop":
            return await self._screencast_stop(params)
        if method == "input":
            return await self._input(params)
        if method == "view":
            return await self._view(params)
        if method == "bindings":
            return await self._bindings(params)
        if method == "cancel":
            return await self._cancel(params)
        raise RpcError(f"unknown method: {method}")

    async def _cancel(self, params: dict) -> dict:
        """Stop one in-flight request (request_id-scoped) or best-effort StopLoading on the
        active target (legacy control-RPC timeout path); never kills Chrome.

        With ``request_id`` only the matching running ``act``/``state`` task is cancelled
        (the cancelled coroutine unwinds its waits, releases ``_browser_lock`` and lets the
        next operation run); other operations and other tabs are untouched. StopLoading is
        additionally sent to that owner's tab when known.
        """
        control = self._control
        engine = self._engine
        target_id: str | None = None
        cancelled = False
        request_id = None
        owner: str | None = None
        tab_handle: str | None = None
        if isinstance(params, dict):
            raw_rid = params.get("request_id")
            if isinstance(raw_rid, int) and not isinstance(raw_rid, bool):
                request_id = raw_rid
            raw_owner = params.get("owner")
            if isinstance(raw_owner, str) and raw_owner.strip():
                owner = raw_owner.strip()
            raw_tab_handle = params.get("tab_handle")
            if isinstance(raw_tab_handle, str) and raw_tab_handle.strip():
                tab_handle = raw_tab_handle.strip()
            raw_tid = params.get("tab_id")
            if isinstance(raw_tid, str) and raw_tid.strip():
                target_id = raw_tid.strip()
        if request_id is not None:
            active = self._active_op
            if (
                active is not None
                and active.get("request_id") == request_id
                and active.get("method") in ("act", "state")
            ):
                task = active.get("task")
                if task is not None and not task.done() and task is not asyncio.current_task():
                    task.cancel()
                    cancelled = True
        if target_id is None and owner is not None and engine is not None and getattr(engine, "started", False):
            scope = getattr(engine, "scope", None)
            finder = getattr(scope, "find_binding", None)
            if callable(finder):
                try:
                    binding = await asyncio.wait_for(finder(owner, tab_handle), timeout=0.5)
                    if binding is not None:
                        candidate = getattr(binding, "target_id", None)
                        if isinstance(candidate, str) and candidate:
                            target_id = candidate
                except Exception as exc:
                    logger.debug("cancel owner target lookup failed: %s", exc)
        if target_id is None and control is not None:
            try:
                target_id = control.screencast_target
            except Exception:
                target_id = None
        if target_id is None and engine is not None and engine.started:
            try:
                target_id = engine.focus_target_id()
            except Exception:
                target_id = None
        if target_id is None and control is not None:
            try:
                target_id = next(iter(control._sessions.keys()), None)
            except Exception:
                target_id = None
        if control is not None and target_id:
            try:
                await asyncio.wait_for(
                    control._send_on_target(target_id, "Page.stopLoading", {}), timeout=3.0
                )
            except Exception as exc:
                logger.debug("cancel Page.stopLoading failed: %s", exc)
        return {
            "ok": True,
            "target_id": target_id,
            "cancelled": cancelled,
            "request_id": request_id,
        }

    def _take_blocked_navigation(self, engine: BrowserEngine, target_id: str | None) -> dict | None:
        if not target_id:
            return None
        scope = getattr(engine, "scope", None)
        take = getattr(scope, "take_blocked_navigation", None)
        if not callable(take):
            return None
        try:
            return take(target_id)
        except Exception:
            return None

    async def _raise_if_blocked_navigation(
        self, engine: BrowserEngine, target_id: str | None, *, abort: bool = False
    ) -> None:
        blocked = self._take_blocked_navigation(engine, target_id)
        if not blocked:
            return
        if abort and target_id:
            scope = getattr(engine, "scope", None)
            abort_fn = getattr(scope, "_abort_target_to_blank", None)
            if callable(abort_fn):
                try:
                    await abort_fn(target_id)
                except Exception:
                    pass
        raise RpcError(
            "Navigation blocked by URL policy: "
            f"{blocked.get('reason')} (blocked request {blocked.get('url')})"
        )

    async def _sleep_and_check_blocked(
        self, engine: BrowserEngine, target_id: str | None, seconds: float
    ) -> None:
        deadline = time.monotonic() + seconds
        rpc_deadline = _RPC_DEADLINE.get()
        if rpc_deadline is not None:
            deadline = min(deadline, rpc_deadline)
        while True:
            await self._raise_if_blocked_navigation(engine, target_id, abort=True)
            now = time.monotonic()
            if now >= deadline:
                return
            await asyncio.sleep(min(0.05, deadline - now))

    async def _best_effort_stop_loading(self) -> None:
        try:
            await asyncio.wait_for(self._cancel({}), timeout=0.8)
        except Exception as exc:
            logger.debug("best-effort stopLoading failed: %s", exc)

    def _require_engine(self) -> BrowserEngine:
        if self._engine is None or not self._engine.started:
            raise RpcError("browser not started (call start first)")
        return self._engine

    # ``act`` actions that only read from an already-loaded page and never make the browser issue a
    # new request. They stay available when request interception is broken so the user can still
    # inspect the tab; every other action is refused (fail closed).
    _READONLY_ACT_ACTIONS = frozenset({"get_state", "tabs", "find_elements", "screenshot", "wait"})

    def _interception_error(self) -> str | None:
        """Message when the active policy needs request interception but a page session has none.

        ``None`` when interception is not required (no policy / no traffic capture) or every
        attached page session has ``Fetch`` enabled.
        """
        traffic = self._traffic
        if traffic is None or not traffic.interception_wanted():
            return None
        unprotected = traffic.unprotected_sessions()
        if not unprotected:
            return None
        detail = "; ".join(
            f"{sid[-8:]}: {err}" for sid, err in sorted(unprotected.items())
        )
        return (
            "request interception is not active on "
            f"{len(unprotected)} open tab(s); refusing to act because their requests would leave "
            f"the browser without the scope/URL policy being enforced (CDP Fetch.enable failed: "
            f"{detail}). Restart the browser (stop + start) or retry set_policy to re-enable it."
        )

    def _require_interception(self) -> None:
        message = self._interception_error()
        if message is not None:
            raise RpcError(message)

    def _require_control(self) -> CdpControl:
        if self._control is None:
            raise RpcError("CDP control channel is not available")
        return self._control

    # ------------------------------------------------------------------ ping

    def _ping(self, params: dict) -> dict:
        return {"pong": True, "browser_use": browser_use_version()}

    # ------------------------------------------------------------------ start / stop

    @staticmethod
    def _resolve_external_cdp(cdp_url: str) -> tuple[str, str | None]:
        """Validate an external cdp_url and return ``(cdp_url_for_browser_use, browser_ws_url)``.

        External Chromium is not launched with the sidecar's SOCKS policy proxy, so URL-policy
        checks still run via CDP ``Fetch`` interception but Chrome re-resolves hostnames after
        validation (DNS rebinding window). ``_start`` / ``_set_policy`` therefore fail closed
        whenever ``block_private`` or an enforced scope requires address pinning.
        """
        url = cdp_url.strip() if isinstance(cdp_url, str) else ""
        try:
            parts = _parse_cdp_url(url)
        except ValueError as exc:
            raise RpcError(f"invalid cdp_url {cdp_url!r} (expected http://host:port or ws://...): {exc}") from exc
        if parts.scheme in ("ws", "wss"):
            return url, url
        base = url.rstrip("/")
        try:
            version = _fetch_cdp_version(base, timeout=5.0)
        except Exception as exc:
            raise RpcError(f"cannot reach external CDP endpoint {base}/json/version: {exc}") from exc
        ws_url = _validate_discovered_ws_url(base, version.get("webSocketDebuggerUrl"))
        return base, ws_url

    @staticmethod
    def _collect_secrets(params_value: Any) -> dict[str, str]:
        """Secrets from start params plus OXSY_SECRET_<NAME> env vars (env takes precedence)."""
        secrets: dict[str, str] = {}
        if params_value is not None:
            if not isinstance(params_value, dict):
                raise RpcError("'sensitive_data' must be an object mapping NAME to value")
            for name, value in params_value.items():
                if not isinstance(name, str):
                    continue
                if isinstance(value, str) and value:
                    secrets[name] = value
        for env_name, value in os.environ.items():
            if env_name.startswith("OXSY_SECRET_") and isinstance(value, str) and value:
                name = env_name[len("OXSY_SECRET_") :]
                if name:
                    secrets[name] = value
        return secrets

    async def _start(self, params: dict) -> dict:
        if self._engine is not None and self._engine.started:
            return {
                "cdp_url": self._cdp_url,
                "pid": None if self._external else self._chrome_pid,
                "already_running": True,
            }
        # clean up anything left over from a failed/partial start
        await self._teardown()

        headless = params.get("headless", True)
        if headless is None:
            headless = True
        headless = bool(headless)
        cdp_url_param = params.get("cdp_url") or None
        user_data_dir = params.get("user_data_dir") or None
        profiles_root = params.get("profiles_root") or None
        screenshot_dir = params.get("screenshot_dir") or DEFAULT_SCREENSHOT_DIR
        capture_traffic = params.get("capture_traffic", True)
        if capture_traffic is None:
            capture_traffic = True
        capture_traffic = bool(capture_traffic)
        window_size = params.get("window_size") or [1280, 800]
        try:
            width, height = int(window_size[0]), int(window_size[1])
        except Exception as exc:
            raise RpcError(f"invalid window_size {window_size!r} (expected [width, height])") from exc
        if width <= 0 or height <= 0:
            raise RpcError(f"invalid window_size {window_size!r} (width/height must be positive)")

        upload_root = params.get("upload_root") or params.get("cwd") or os.getcwd()
        max_tabs = _coerce_int(params.get("max_tabs"), "max_tabs", default=16, lo=1, hi=1000)
        policy = _policy_from_params(params)
        if cdp_url_param and (policy.block_private or policy.scope.enforced):
            raise RpcError(
                "external cdp_url is not supported with block_private or an enforced scope: "
                "the sidecar cannot route an external Chromium through its SOCKS policy proxy "
                "or pin validated DNS addresses, so DNS rebinding could bypass the URL policy; "
                "omit cdp_url (use a sidecar-managed browser) or disable block_private/scope"
            )
        if policy.active and not capture_traffic:
            raise RpcError(
                "request interception is required by the active URL/scope policy but "
                "`capture_traffic` is false; enable traffic capture (CDP Fetch interception) "
                "or disable the policy"
            )
        secrets = self._collect_secrets(params.get("sensitive_data"))
        # Available immediately so traffic notifications emitted during startup are redacted.
        self._secrets = secrets

        try:
            screenshot_path = Path(str(screenshot_dir)).expanduser().resolve()
            screenshot_path.mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            raise RpcError(f"cannot create screenshot_dir {screenshot_dir!r}: {exc}") from exc

        chrome_proc: subprocess.Popen | None = None
        temp_udd: str | None = None
        external = False
        pid: int | None = None
        browser_ws_url: str | None = None
        stored_udd: str | None = None
        netguard: SocksPolicyProxy | None = None

        if cdp_url_param:
            external = True
            emitted_cdp_url, browser_ws_url = await asyncio.to_thread(
                self._resolve_external_cdp, str(cdp_url_param)
            )
            if user_data_dir:
                udd_path = Path(str(user_data_dir)).expanduser().resolve()
                try:
                    udd_path.mkdir(parents=True, exist_ok=True)
                except Exception as exc:
                    raise RpcError(f"cannot create user_data_dir {udd_path}: {exc}") from exc
                stored_udd = str(udd_path)
            download_dir = Path(stored_udd) / "downloads" if stored_udd else Path(DEFAULT_DOWNLOAD_DIR)
        else:
            try:
                executable, source = await asyncio.to_thread(find_chromium)
            except ChromiumNotFoundError as exc:
                raise RpcError(str(exc)) from exc
            logger.info("using Chromium executable %s (%s)", executable, source)
            if user_data_dir:
                udd_path = Path(str(user_data_dir)).expanduser().resolve()
                try:
                    udd_path.mkdir(parents=True, exist_ok=True)
                except Exception as exc:
                    raise RpcError(f"cannot create user_data_dir {udd_path}: {exc}") from exc
                udd = str(udd_path)
                # Only empty/new profiles inside the sidecar's own `profiles_root` are marked
                # here as sidecar-managed; legacy non-empty profiles created under that root
                # are backfilled by `prepare_user_data_dir`. Anything outside the root (e.g.
                # the user's real Chrome profile, or a symlink under the root pointing out)
                # is never marked.
                if not (udd_path / ".oxsy-sidecar-profile").exists():
                    try:
                        is_empty = not any(udd_path.iterdir())
                    except Exception:
                        is_empty = False
                    if is_empty and is_within_profile_root(udd, profiles_root):
                        mark_user_data_dir(udd)
                # Kill orphan Chrome processes for sidecar-managed profiles and drop stale locks.
                try:
                    await asyncio.to_thread(prepare_user_data_dir, udd, profiles_root)
                except Exception as exc:
                    logger.warning("prepare_user_data_dir(%s) failed: %s", udd, exc)
                stored_udd = udd
            else:
                udd = tempfile.mkdtemp(prefix="oxsy-chrome-profile-")
                temp_udd = udd
                stored_udd = udd
            try:
                # Every self-launched Chromium connection goes through the local SOCKS5 policy
                # proxy so WebSocket handshakes (which CDP Fetch cannot pause) are checked before
                # the upstream socket is opened.
                netguard = SocksPolicyProxy(policy)
                await netguard.start()
                proxy_url = f"socks5://127.0.0.1:{netguard.port}"
                # launch_chromium polls synchronously with time.sleep/urllib (up to ~100s);
                # run it in a worker thread so ping/view/input RPCs never block on the event loop.
                instance: ChromeInstance = await asyncio.to_thread(
                    launch_chromium,
                    executable,
                    udd,
                    headless=headless,
                    window_size=(width, height),
                    proxy_url=proxy_url,
                )
            except Exception as exc:
                if netguard is not None:
                    try:
                        await netguard.stop()
                    except Exception:
                        pass
                    netguard = None
                if temp_udd:
                    _remove_profile_dir(temp_udd)
                raise RpcError(str(exc)) from exc
            chrome_proc = instance.proc
            pid = instance.proc.pid
            emitted_cdp_url = instance.cdp_url
            ws = instance.version.get("webSocketDebuggerUrl") if isinstance(instance.version, dict) else None
            browser_ws_url = ws if isinstance(ws, str) and ws else None
            download_dir = Path(udd) / "downloads"

        try:
            download_dir.mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            if chrome_proc is not None:
                terminate_process(chrome_proc)
            if netguard is not None:
                try:
                    await netguard.stop()
                except Exception:
                    pass
            if temp_udd:
                _remove_profile_dir(temp_udd)
            raise RpcError(f"cannot create download dir {download_dir}: {exc}") from exc

        control: CdpControl | None = None
        engine: BrowserEngine | None = None
        traffic: TrafficCapture | None = None
        upload_registry = UploadRegistry()
        try:
            if policy.active and not browser_ws_url:
                raise RpcError(
                    "request interception is required by the active URL/scope policy but the "
                    "browser websocket URL is unavailable; refusing to start without "
                    "request-level policy enforcement"
                )
            if browser_ws_url:
                control = CdpControl(browser_ws_url, notify=self.notify)
                await control.start()
                await control.wait_connected(timeout=10.0)
            download_backend: str | Path = download_dir if (not external or stored_udd) else Path(DEFAULT_DOWNLOAD_DIR)
            engine = BrowserEngine(
                screenshot_path,
                download_backend,
                upload_registry=upload_registry,
                upload_root=upload_root,
            )
            await engine.attach(
                emitted_cdp_url,
                headless=headless,
                window_size=(width, height),
                control=control,
                policy=policy,
                max_tabs=max_tabs,
            )
            if capture_traffic:
                if browser_ws_url:
                    def _on_blocked_request(target_id, url, reason, resource_type):
                        try:
                            if target_id and resource_type == "Document":
                                scope = getattr(engine, "scope", None)
                                recorder = getattr(scope, "record_blocked_navigation", None)
                                if callable(recorder):
                                    recorder(target_id, url, reason)
                        except Exception:
                            pass

                    traffic = TrafficCapture(
                        browser_ws_url,
                        emit=lambda p: self.notify("traffic", p),
                        emit_ws=lambda p: self.notify("traffic_ws", p),
                        owner_lookup=self.owner_for_target,
                        script_max_body_bytes=params.get("script_max_body_bytes"),
                        upload_registry=upload_registry,
                        secrets=secrets,
                        policy=policy,
                        on_blocked=_on_blocked_request,
                        ws_proxy_active=netguard is not None,
                    )
                    if netguard is not None:
                        netguard.set_blocked_callback(traffic.record_proxy_block)
                        netguard.set_target_lookup(traffic.lookup_target_url)
                    await traffic.start()
                    await traffic.wait_ready(timeout=10.0)
                    if policy.active and browser_ws_url:
                        # An enforcing policy needs request interception on every open page.
                        # Give late attaches a moment, then fail closed if a session is still
                        # unprotected instead of returning a browser that leaks requests.
                        await traffic.ensure_interception()
                        unprotected = traffic.unprotected_sessions()
                        if unprotected:
                            raise InterceptionError(unprotected)
                    if engine.scope is not None:
                        # New owner tabs wait for Network.enable before their first navigation.
                        engine.scope.network_ready = traffic.wait_target_ready
                else:
                    logger.warning(
                        "traffic capture requested but no browser websocket URL is available for %s",
                        emitted_cdp_url,
                    )
        except Exception as exc:
            if traffic is not None:
                try:
                    await traffic.stop()
                except Exception:
                    pass
            if control is not None:
                try:
                    await control.stop()
                except Exception:
                    pass
            if engine is not None:
                try:
                    await engine.detach()
                except Exception:
                    pass
            if chrome_proc is not None:
                terminate_process(chrome_proc)
            if netguard is not None:
                try:
                    await netguard.stop()
                except Exception:
                    pass
                netguard = None
            if temp_udd:
                _remove_profile_dir(temp_udd)
            self._secrets = {}
            message = str(exc) or f"failed to start browser: {type(exc).__name__}"
            raise RpcError(message) from exc

        self._engine = engine
        self._traffic = traffic
        self._netguard = netguard
        self._control = control
        self._policy = policy
        self._secrets = secrets
        self._control_mode = "agent"
        self._screencast_pinned = False
        self._screencast_prev_target = None
        self._chrome_proc = chrome_proc
        self._chrome_pid = pid
        self._cdp_url = emitted_cdp_url
        self._external = external
        self._temp_user_data_dir = temp_udd
        self._user_data_dir = stored_udd
        self._started_at = time.monotonic()
        logger.info(
            "started: cdp_url=%s pid=%s external=%s traffic=%s control=%s policy=%s secrets=%d",
            emitted_cdp_url,
            pid,
            external,
            bool(traffic),
            bool(control),
            "active" if policy.active else "off",
            len(secrets),
        )
        return {"cdp_url": emitted_cdp_url, "pid": pid, "already_running": False}

    async def _stop(self, params: dict) -> dict:
        await self._teardown()
        return {"ok": True}

    async def _set_policy(self, params: dict) -> dict:
        """Replace the active URL/SSRF/scope policy without restarting Chrome (BUG-26).

        Also re-asserts CDP ``Fetch`` interception on every page session that is already open, so
        tabs that predate an enforcing scope (or whose earlier enable failed) are intercepted too.
        Fails closed with a JSON-RPC error if a session still cannot be intercepted.
        """
        if self._engine is None or not self._engine.started:
            raise RpcError("browser not started (call start first)")
        policy = _policy_from_params(params)
        if self._external and (policy.block_private or policy.scope.enforced):
            raise RpcError(
                "cannot enable block_private/scope policy on an external CDP browser: the "
                "sidecar cannot route external Chromium through its SOCKS policy proxy or pin "
                "validated DNS addresses (DNS rebinding window); restart without cdp_url"
            )
        self._policy = policy
        if self._netguard is not None:
            self._netguard.set_policy(policy)
        setter = getattr(self._engine, "set_policy", None)
        if callable(setter):
            setter(policy)
        traffic = self._traffic
        if traffic is None:
            if policy.active:
                raise RpcError(
                    "failed to enforce the browser policy: request interception is unavailable "
                    "(traffic capture is not active); refusing to run with an unenforced policy"
                )
        else:
            try:
                await traffic.set_policy(policy)
            except InterceptionError as exc:
                # Keep the stricter of the two policies in force (never silently fall back to the
                # previous, weaker one) but tell the caller the interception is not in place.
                raise RpcError(
                    f"failed to enforce the new browser policy: {exc}"
                ) from exc
            if policy.active:
                unprotected = traffic.unprotected_sessions()
                if unprotected:
                    raise RpcError(self._interception_error() or "request interception is not active")
        return {"ok": True, "policy_active": policy.active}

    async def _teardown(self) -> None:
        traffic, self._traffic = self._traffic, None
        if traffic is not None:
            try:
                await traffic.stop()
            except Exception as exc:
                logger.warning("traffic capture stop failed: %s", exc)
        control, self._control = self._control, None
        if control is not None:
            try:
                await control.stop()
            except Exception as exc:
                logger.warning("control channel stop failed: %s", exc)
        engine, self._engine = self._engine, None
        if engine is not None:
            try:
                await engine.detach()
            except Exception as exc:
                logger.warning("browser-use detach failed: %s", exc)
        proc, self._chrome_proc = self._chrome_proc, None
        if proc is not None:
            try:
                terminate_process(proc)
            except Exception as exc:
                logger.warning("Chromium terminate failed: %s", exc)
        netguard, self._netguard = self._netguard, None
        if netguard is not None:
            try:
                await netguard.stop()
            except Exception as exc:
                logger.warning("SOCKS policy proxy stop failed: %s", exc)
        temp_udd, self._temp_user_data_dir = self._temp_user_data_dir, None
        if temp_udd:
            _remove_profile_dir(temp_udd)
        self._chrome_pid = None
        self._cdp_url = None
        self._external = False
        self._started_at = None
        self._policy = None
        self._secrets = {}
        self._control_mode = "agent"
        self._screencast_pinned = False
        self._screencast_prev_target = None
        self._user_data_dir = None

    def force_cleanup_sync(self) -> None:
        """Last-resort synchronous cleanup (atexit / unhandled exit): kill a self-launched Chrome."""
        netguard, self._netguard = self._netguard, None
        if netguard is not None:
            try:
                netguard.close_sync()
            except Exception:
                pass
        proc, self._chrome_proc = self._chrome_proc, None
        if proc is not None:
            try:
                terminate_process(proc, timeout=2.0)
            except Exception:
                pass
        temp_udd, self._temp_user_data_dir = self._temp_user_data_dir, None
        if temp_udd:
            _remove_profile_dir(temp_udd)
        self._chrome_pid = None

    # ------------------------------------------------------------------ state

    def owner_for_target(self, target_id: str | None) -> str | None:
        """Traffic attribution callback: owner (or handle-binding key) bound to a target."""
        if not target_id:
            return None
        engine = self._engine
        scope = getattr(engine, "scope", None) if engine is not None else None
        if scope is None:
            return None
        try:
            return scope.owner_for_target(target_id)
        except Exception:
            return None

    async def _bindings(self, params: dict) -> dict:
        engine = self._engine
        if engine is None or not engine.started:
            return {"bindings": []}
        owner, tab_handle = self._owner_params(params)
        try:
            return {"bindings": await engine.bindings(owner=owner, tab_handle=tab_handle)}
        except EngineError as exc:
            raise RpcError(str(exc)) from exc

    @staticmethod
    def _owner_params(params: dict) -> tuple[str | None, str | None]:
        """Extract the optional (owner, tab_handle) affinity params."""
        owner = params.get("owner")
        if owner is None or owner == "":
            return None, None
        if not isinstance(owner, str):
            raise RpcError("'owner' must be a string")
        tab_handle = params.get("tab_handle")
        if tab_handle is None or tab_handle == "":
            tab_handle = None
        elif not isinstance(tab_handle, str):
            raise RpcError("'tab_handle' must be a string")
        return owner, tab_handle

    async def _state(self, params: dict) -> dict:
        engine = self._require_engine()
        owner, tab_handle = self._owner_params(params)
        if owner is not None:
            try:
                state = await engine.owner_state(owner, tab_handle)
                # Enforce URL policy on the owner tab before returning any DOM state.
                await engine.verify_target_url_policy(state.get("tab_id"), state.get("url") or "")
                state["bindings"] = await engine.bindings(owner=owner, tab_handle=tab_handle)
            except EngineError as exc:
                raise RpcError(str(exc)) from exc
            return self.redact(state)
        try:
            state = await engine.get_state(include_text=True, include_elements=True)
            await engine.verify_url_policy(state["url"])
        except EngineError as exc:
            raise RpcError(str(exc)) from exc
        return self.redact(state)

    # ------------------------------------------------------------------ act

    async def _act_result(
        self,
        engine: BrowserEngine,
        message: str,
        with_state: bool,
        *,
        sensitive: bool = False,
        extra: dict[str, Any] | None = None,
    ) -> dict:
        result: dict[str, Any] = {"ok": True, "message": message}
        if with_state:
            state = await engine.get_state(include_text=True, include_elements=True)
            await engine.verify_url_policy(state["url"])
            result["url"] = state["url"]
            result["title"] = state["title"]
            result["tabs"] = state["tabs"]
            result["state_text"] = state["state_text"]
            result["elements"] = state["elements"]
            for key in ("elements_total", "elements_truncated"):
                if key in state:
                    result[key] = state[key]
        else:
            loc = await engine.get_location()
            await engine.verify_url_policy(loc["url"])
            result["url"] = loc["url"]
            result["title"] = loc["title"]
            result["tabs"] = loc["tabs"]
        if sensitive:
            result["sensitive"] = True
        if extra:
            result.update(extra)
        return self.redact(result)

    async def _sync_screencast(self) -> None:
        """Keep an active screencast attached to the right tab."""
        control = self._control
        if control is None or not control.screencast_active:
            return
        if self._engine is None or not self._engine.started:
            return
        if self._screencast_pinned:
            # Owner/tab_id-pinned screencast: stay on that tab; stop if the tab disappeared.
            target = control.screencast_target
            if target and not await self._engine.target_alive(target):
                await self._screencast_stop({})
            return
        target_id = self._engine.focus_target_id()
        if not target_id or target_id == control.screencast_target:
            return
        # Never follow a focus change into another owner's tab (unpinned viewer must not see
        # other agents' pages).
        scope = getattr(self._engine, "scope", None)
        if scope is not None:
            try:
                current_owner = scope.owner_for_target(control.screencast_target)
                next_owner = scope.owner_for_target(target_id)
            except Exception:
                current_owner = next_owner = None
            if current_owner and next_owner and current_owner != next_owner:
                logger.warning(
                    "screencast retarget skipped: focus target belongs to another owner (%s -> %s)",
                    current_owner,
                    next_owner,
                )
                return
        try:
            await control.screencast_retarget(target_id)
        except Exception as exc:
            logger.warning("screencast retarget failed: %s", exc)

    async def _owner_act(self, engine: BrowserEngine, owner: str, params: dict) -> dict:
        action = params.get("action")
        if not isinstance(action, str) or not action:
            raise RpcError("act requires an 'action' string")
        if self._control_mode == "human" and action not in ("get_state", "find_elements"):
            raise RpcError("browser is under user control (human takeover)")
        secret_name: str | None = None
        secret_value: str | None = None
        if action == "type":
            secret = params.get("secret")
            if secret is not None:
                if not isinstance(secret, str) or not secret:
                    raise RpcError("type 'secret' must be a non-empty secret name")
                if secret not in self._secrets:
                    raise RpcError(f"unknown secret name: {secret}")
                secret_name = secret
                secret_value = self._secrets[secret]
        try:
            result = await engine.owner_act(
                owner, params, secret_name=secret_name, secret_value=secret_value
            )
        except EngineError as exc:
            raise RpcError(str(exc)) from exc
        # Owner actions never retarget the viewer's screencast (they must not drift to another
        # owner's page); explicit view actions retarget via _ensure_view_on_screen instead.
        return self.redact(result)

    async def _act(self, params: dict) -> dict:
        engine = self._require_engine()
        action = params.get("action")
        if not isinstance(action, str) or not action:
            raise RpcError("act requires an 'action' string")
        if action not in self._READONLY_ACT_ACTIONS:
            # Fail closed: a click/type/navigate on a tab whose request interception is not
            # active would let the requests it triggers leave Chrome unchecked.
            self._require_interception()
        owner, _tab_handle = self._owner_params(params)
        if owner is not None:
            return await self._owner_act(engine, owner, params)
        if self._control_mode == "human" and action not in ("get_state", "find_elements"):
            raise RpcError("browser is under user control (human takeover)")

        try:
            if action == "navigate":
                url = params.get("url")
                if not isinstance(url, str) or not url.strip():
                    raise RpcError("navigate requires a non-empty 'url'")
                message = await engine.navigate(url)
                await asyncio.sleep(0)
                await self._raise_if_blocked_navigation(
                    engine, engine.focus_target_id(), abort=True
                )
                return await self._act_result(engine, message, with_state=True)

            if action == "click":
                index = _require_int(params, "index", "click")
                message = await engine.click(index)
                await self._sync_screencast()
                return await self._act_result(engine, message, with_state=True)

            if action == "type":
                index = _require_int(params, "index", "type")
                submit = bool(params.get("submit", False))
                secret_name = params.get("secret")
                if secret_name is not None:
                    if not isinstance(secret_name, str) or not secret_name:
                        raise RpcError("type 'secret' must be a non-empty secret name")
                    if secret_name not in self._secrets:
                        raise RpcError(f"unknown secret name: {secret_name}")
                    message = await engine.type_text(
                        index,
                        submit=submit,
                        secret_name=secret_name,
                        secret_value=self._secrets[secret_name],
                    )
                    return await self._act_result(engine, message, with_state=True)
                text = params.get("text")
                if text is None:
                    text = ""
                if not isinstance(text, str):
                    raise RpcError("type 'text' must be a string")
                message = await engine.type_text(index, text, submit=submit)
                return await self._act_result(engine, message, with_state=True)

            if action == "scroll":
                direction = params.get("direction", "down")
                amount = params.get("amount", 600)
                message = await engine.scroll(direction, amount)
                return await self._act_result(engine, message, with_state=False)

            if action == "back":
                message = await engine.go_back()
                return await self._act_result(engine, message, with_state=True)

            if action == "forward":
                message = await engine.go_forward()
                return await self._act_result(engine, message, with_state=True)

            if action == "wait":
                seconds = params.get("seconds", 1.0)
                if isinstance(seconds, bool):
                    raise RpcError("wait 'seconds' must be a number")
                try:
                    seconds = float(seconds)
                except (TypeError, ValueError) as exc:
                    raise RpcError(f"wait 'seconds' must be a number, got {seconds!r}") from exc
                if seconds < 0:
                    raise RpcError("wait 'seconds' must be >= 0")
                seconds = min(seconds, 300.0)
                await asyncio.sleep(seconds)
                return await self._act_result(engine, f"Waited {seconds:g}s", with_state=False)

            if action == "get_state":
                return await self._act_result(engine, "Got page state", with_state=True)

            if action == "find_elements":
                result = await engine.find_elements(
                    text=params.get("text"),
                    tag=params.get("tag"),
                    limit=params.get("limit"),
                )
                return self.redact(result)

            if action == "screenshot":
                full_page = bool(params.get("full_page", False))
                path = await engine.screenshot(full_page=full_page)
                result = await self._act_result(engine, f"Screenshot saved to {path}", with_state=False)
                result = self.redact(result)
                result["screenshot_path"] = path
                return result

            if action == "tabs":
                loc = await engine.get_location()
                tabs = loc["tabs"]
                return self.redact(
                    {
                        "ok": True,
                        "message": f"{len(tabs)} tab(s) open",
                        "url": loc["url"],
                        "title": loc["title"],
                        "tabs": tabs,
                        "bindings": await engine.bindings(),
                    }
                )

            if action == "switch_tab":
                index = _require_int(params, "index", "switch_tab")
                message = await engine.switch_tab(index)
                await self._sync_screencast()
                return await self._act_result(engine, message, with_state=True)

            # ---------------- E3: extended actions ----------------

            if action == "new_tab":
                url = params.get("url")
                if url is not None and not isinstance(url, str):
                    raise RpcError("new_tab 'url' must be a string")
                message = await engine.new_tab(url)
                if url:
                    await asyncio.sleep(0)
                    await self._raise_if_blocked_navigation(
                        engine, engine.focus_target_id(), abort=True
                    )
                await self._sync_screencast()
                return await self._act_result(engine, message, with_state=True)

            if action == "close_tab":
                tab_index = params.get("tab_index")
                if tab_index is not None:
                    tab_index = _require_int(params, "tab_index", "close_tab")
                message = await engine.close_tab(tab_index)
                await self._sync_screencast()
                return await self._act_result(engine, message, with_state=True)

            if action == "select_option":
                index = _require_int(params, "index", "select_option")
                values = params.get("values")
                if values is None and "value" in params:
                    values = params.get("value")
                if isinstance(values, str):
                    values = [values]
                if not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values):
                    raise RpcError("select_option requires 'values' (list of strings) or 'value' (string)")
                message = await engine.select_option(index, values)
                return await self._act_result(engine, message, with_state=True)

            if action == "hover":
                index = params.get("index")
                if index is not None:
                    index = _require_int(params, "index", "hover")
                    message = await engine.hover(index=index)
                else:
                    if params.get("x") is None or params.get("y") is None:
                        raise RpcError("hover requires 'index' or both 'x' and 'y'")
                    message = await engine.hover(x=params.get("x"), y=params.get("y"))
                return await self._act_result(engine, message, with_state=False)

            if action == "press_key":
                key = params.get("key")
                if not isinstance(key, str) or not key.strip():
                    raise RpcError("press_key requires a non-empty 'key'")
                message = await engine.press_key(key)
                return await self._act_result(engine, message, with_state=True)

            if action == "upload_file":
                index = _require_int(params, "index", "upload_file")
                file_paths = params.get("file_paths")
                if file_paths is None and isinstance(params.get("file_path"), str):
                    file_paths = [params["file_path"]]
                message = await engine.upload_file(index, file_paths)
                return await self._act_result(engine, message, with_state=True)

            if action == "evaluate_js":
                script = params.get("script")
                if not isinstance(script, str) or not script.strip():
                    raise RpcError("evaluate_js requires a non-empty 'script'")
                message = await engine.evaluate_js(script)
                return await self._act_result(engine, message, with_state=True, sensitive=True)

            if action == "evaluate_js_raw":
                script = params.get("script")
                if not isinstance(script, str) or not script.strip():
                    raise RpcError("evaluate_js_raw requires a non-empty 'script'")
                message = await engine.evaluate_js_raw(
                    script,
                    max_chars=params.get("max_chars"),
                    timeout_ms=params.get("timeout_ms"),
                )
                return await self._act_result(engine, message, with_state=False, sensitive=True)

            if action == "extract":
                selector = params.get("selector")
                if not isinstance(selector, str) or not selector.strip():
                    raise RpcError("extract requires a non-empty CSS 'selector'")
                attribute = params.get("attribute")
                if attribute is not None and not isinstance(attribute, str):
                    raise RpcError("extract 'attribute' must be a string")
                message = await engine.extract(selector, attribute, params.get("limit", 50))
                return await self._act_result(engine, message, with_state=False)

            if action == "download":
                url = params.get("url")
                index = params.get("index")
                if url is not None and not isinstance(url, str):
                    raise RpcError("download 'url' must be a string")
                if index is not None:
                    index = _require_int(params, "index", "download")
                if url is None and index is None:
                    raise RpcError("download requires either 'url' or 'index'")
                path, message = await engine.download(url=url, index=index)
                return await self._act_result(engine, message, with_state=True, extra={"file_path": path})

            if action == "click_xy":
                if "x" not in params or "y" not in params or params.get("x") is None or params.get("y") is None:
                    raise RpcError("click_xy requires 'x' and 'y'")
                message = await engine.click_xy(params.get("x"), params.get("y"))
                return await self._act_result(engine, message, with_state=True)

            raise RpcError(f"unknown action: {action}")
        except EngineError as exc:
            raise RpcError(str(exc)) from exc

    # ------------------------------------------------------------------ E4: takeover / screencast / input

    async def _takeover(self, params: dict) -> dict:
        mode = params.get("mode")
        if mode not in ("human", "agent"):
            raise RpcError(f"invalid takeover mode {mode!r} (expected 'human' or 'agent')")
        engine = self._require_engine()
        self._control_mode = mode
        result: dict[str, Any] = {"ok": True, "mode": mode, "control_mode": mode}
        if mode == "agent":
            try:
                state = await engine.get_state(include_text=True, include_elements=True)
                await engine.verify_url_policy(state["url"])
            except EngineError as exc:
                raise RpcError(str(exc)) from exc
            result["state"] = self.redact(state)
        logger.info("control mode -> %s", mode)
        return result

    async def _screencast_start(self, params: dict) -> dict:
        engine = self._require_engine()
        control = self._require_control()
        quality = _coerce_int(params.get("quality"), "quality", default=70, lo=1, hi=100)
        max_width = _coerce_int(params.get("max_width"), "max_width", default=1280, lo=16, hi=8192)
        max_height = _coerce_int(params.get("max_height"), "max_height", default=800, lo=16, hi=8192)
        owner, _tab_handle = self._owner_params(params)
        tab_id = params.get("tab_id")
        if tab_id == "":
            tab_id = None
        if tab_id is not None and not isinstance(tab_id, str):
            raise RpcError("'tab_id' must be a string")
        pinned = owner is not None or tab_id is not None
        if pinned:
            try:
                target_id, pinned = await engine.scope.resolve_screencast_target(params)
            except (EngineError, TabScopeError) as exc:
                raise RpcError(str(exc)) from exc
            if target_id is None:
                raise RpcError("could not resolve screencast target")
            if not self._screencast_pinned:
                self._screencast_prev_target = engine.focus_target_id()
            self._screencast_pinned = True
            # Headless Chrome only produces screencast frames for the active tab, so bring the
            # requested owner/tab_id tab to the front. browser-use's focus/selector state is untouched.
            try:
                await engine.activate_target(target_id)
            except Exception as exc:
                logger.debug("activateTarget for pinned screencast failed: %s", exc)
        else:
            target_id = engine.focus_target_id()
            if not target_id:
                raise RpcError("no active page target for screencast")
            self._screencast_pinned = False
            self._screencast_prev_target = None
        try:
            await control.screencast_start(
                target_id, quality=quality, max_width=max_width, max_height=max_height
            )
        except ControlError as exc:
            raise RpcError(str(exc)) from exc
        return {"ok": True}

    async def _screencast_stop(self, params: dict) -> dict:
        control = self._control
        if control is not None:
            try:
                await control.screencast_stop()
            except Exception as exc:
                logger.warning("screencast_stop failed: %s", exc)
        if self._screencast_pinned:
            prev = self._screencast_prev_target
            self._screencast_pinned = False
            self._screencast_prev_target = None
            if prev and self._engine is not None and self._engine.started:
                try:
                    if await self._engine.target_alive(prev):
                        await self._engine.activate_target(prev)
                except Exception as exc:
                    logger.debug("restoring previous active tab after screencast failed: %s", exc)
        return {"ok": True}

    async def _input(self, params: dict) -> dict:
        control = self._require_control()
        if self._control_mode != "human":
            # Sidecar-side defense line: raw mouse/key/text input is only accepted during
            # explicit human takeover (the Web layer rejects this too).
            raise RpcError(
                "browser input rejected: instance control_mode is "
                f"'{self._control_mode}' (expected 'human' — call takeover mode human first)"
            )
        # Route input to the page the user actually sees: explicit tab_id/owner first,
        # then the active screencast target, falling back to the focused target.
        target_id = await self._resolve_view_target(params)
        try:
            await control.dispatch_input(params, target_id)
        except ControlError as exc:
            raise RpcError(str(exc)) from exc
        return {"ok": True}

    async def _resolve_view_target(self, params: dict) -> str:
        """Resolve target_id using the exact same priority as ``input``:
        explicit ``tab_id`` -> owner binding -> active screencast target -> engine focus target.
        """
        engine = self._require_engine()
        control = self._require_control()
        owner, tab_handle = self._owner_params(params)
        target_id: str | None = None
        tab_id = params.get("tab_id")
        if isinstance(tab_id, str) and tab_id.strip():
            target_id = tab_id.strip()
            if owner is not None:
                scope = getattr(engine, "scope", None)
                accessible = getattr(scope, "_target_accessible", None)
                if callable(accessible) and not accessible(owner, target_id, tab_handle):
                    raise RpcError("tab target is not owned by or shared with this owner")
        else:
            if owner is not None:
                try:
                    binding, _created = await engine.scope.ensure_binding(owner, tab_handle)
                    target_id = binding.target_id
                except (EngineError, TabScopeError) as exc:
                    raise RpcError(str(exc)) from exc
        if target_id is None and control.screencast_active and control.screencast_target:
            target_id = control.screencast_target
        if not target_id:
            target_id = engine.focus_target_id()
        if not target_id:
            raise RpcError("no active page target")
        return target_id

    # ------------------------------------------------------------------ E4: view (live HITL page state + navigation)

    async def _enforce_view_target_policy(self, engine: BrowserEngine, target_id: str | None) -> None:
        """Validate a live-view tab URL against the URL policy (aborts to about:blank on block)."""
        if not target_id:
            return
        scope = getattr(engine, "scope", None)
        fn = getattr(scope, "_enforce_target_policy", None) if scope is not None else None
        if not callable(fn):
            return
        try:
            await asyncio.wait_for(fn(target_id), timeout=_remaining_timeout(6.0))
        except TabScopeError as exc:
            raise RpcError(str(exc)) from exc
        except asyncio.TimeoutError as exc:
            raise RpcError("URL policy verification timed out") from exc

    async def _enforce_view_target_policy_now(
        self, engine: BrowserEngine, target_id: str | None
    ) -> None:
        """Immediate post-Page.navigate policy check (frame tree, no JS context required)."""
        if not target_id:
            return
        scope = getattr(engine, "scope", None)
        fn = getattr(scope, "_enforce_target_policy_now", None) if scope is not None else None
        if not callable(fn):
            await self._enforce_view_target_policy(engine, target_id)
            return
        try:
            await asyncio.wait_for(fn(target_id), timeout=_remaining_timeout(6.0))
        except TabScopeError as exc:
            raise RpcError(str(exc)) from exc
        except asyncio.TimeoutError as exc:
            raise RpcError("URL policy verification timed out") from exc

    async def _view(self, params: dict) -> dict:
        if not isinstance(params, dict):
            raise RpcError("'params' must be a JSON object")
        engine = self._require_engine()
        control = self._require_control()

        action = params.get("action", "state")
        if not isinstance(action, str) or action not in _VIEW_ACTIONS:
            raise RpcError(
                f"invalid view action {action!r} (expected one of {', '.join(sorted(_VIEW_ACTIONS))})"
            )

        url_param = params.get("url")
        if url_param is not None and not isinstance(url_param, str):
            raise RpcError("'url' must be a string")
        tab_id_param = params.get("tab_id")
        if tab_id_param is not None and (
            not isinstance(tab_id_param, str) or not tab_id_param.strip()
        ):
            raise RpcError("'tab_id' must be a non-empty string")
        ignore_cache_param = params.get("ignore_cache")
        if ignore_cache_param is not None and not isinstance(ignore_cache_param, bool):
            raise RpcError("'ignore_cache' must be a boolean")

        # Write actions are only accepted during explicit human takeover.
        if action != "state" and self._control_mode != "human":
            raise RpcError(
                "browser view write actions require human takeover (instance control_mode is "
                f"'{self._control_mode}'; call takeover mode human first)"
            )

        owner, tab_handle = self._owner_params(params)

        def owner_allows(target_id: str) -> bool:
            if owner is None:
                return True
            scope = getattr(engine, "scope", None)
            acc = getattr(scope, "_target_accessible", None)
            if callable(acc):
                return bool(acc(owner, target_id, tab_handle))
            return True

        norm_url: str | None = None
        if action == "navigate":
            if url_param is None or not url_param.strip():
                raise RpcError("navigate requires a non-empty 'url'")
            norm_url = _normalize_view_url(url_param)
        elif action == "new_tab":
            if isinstance(url_param, str) and url_param.strip():
                norm_url = _normalize_view_url(url_param)
            else:
                norm_url = "about:blank"
        elif action == "activate_tab":
            if not isinstance(tab_id_param, str) or not tab_id_param.strip():
                raise RpcError("activate_tab requires a non-empty 'tab_id'")

        if action in ("navigate", "new_tab") and norm_url and norm_url != "about:blank":
            try:
                checked = await engine.validate_target_url(norm_url)
                if isinstance(checked, str) and checked:
                    norm_url = checked
            except EngineError as exc:
                raise RpcError(str(exc)) from exc
            except Exception as exc:
                raise RpcError(str(exc)) from exc

        if action == "state":
            preferred: str | None = None
            try:
                preferred = await self._resolve_view_target(params)
            except RpcError:
                preferred = None
            return await self._view_state(
                engine,
                control,
                preferred_target=preferred,
                owner=owner,
                tab_handle=tab_handle,
            )

        if action == "activate_tab":
            tab_id = tab_id_param.strip()
            if not owner_allows(tab_id):
                raise RpcError("tab target is not owned by or shared with this owner")
            fresh = await self._view_page_targets(engine)
            if fresh is not None and tab_id not in [t["target_id"] for t in fresh]:
                raise RpcError(f"tab target not found: {tab_id}")
            await self._focus_view_target(engine, tab_id, "view_activate_tab")
            await self._enforce_view_target_policy(engine, tab_id)
            if control.screencast_active:
                try:
                    await control.screencast_retarget(tab_id)
                except ControlError as exc:
                    raise RpcError(str(exc)) from exc
            return await self._view_state(
                engine,
                control,
                selected_override=tab_id,
                owner=owner,
                tab_handle=tab_handle,
            )

        if action == "new_tab":
            new_target_id = await self._view_new_tab(engine, control, norm_url or "about:blank")
            await self._enforce_view_target_policy(engine, new_target_id)
            return await self._view_state(
                engine,
                control,
                selected_override=new_target_id,
                owner=owner,
                tab_handle=tab_handle,
            )

        # Remaining actions act on a single resolved page target.
        fresh = await self._view_page_targets(engine)
        target_id = await self._view_resolve_action_target(params, fresh)
        if not owner_allows(target_id):
            raise RpcError("tab target is not owned by or shared with this owner")

        if action == "navigate":
            try:
                res = await asyncio.wait_for(
                    control.page_navigate(target_id, norm_url or ""),
                    timeout=_remaining_timeout(15.0),
                )
            except (ControlError, EngineError) as exc:
                raise RpcError(str(exc)) from exc
            except asyncio.TimeoutError as exc:
                raise RpcError("navigate timed out") from exc
            # Immediately enforce the URL policy after Page.navigate returns (redirects to
            # metadata/private targets are aborted before the load finishes).
            await self._raise_if_blocked_navigation(engine, target_id, abort=True)
            await self._enforce_view_target_policy_now(engine, target_id)
            await self._sleep_and_check_blocked(engine, target_id, 0.6)
            await self._ensure_view_on_screen(engine, control, target_id)
            await self._enforce_view_target_policy(engine, target_id)
            extra: dict[str, Any] = {}
            if isinstance(res, dict) and isinstance(res.get("errorText"), str) and res["errorText"]:
                extra["warning"] = res["errorText"]
            return await self._view_state(
                engine,
                control,
                preferred_target=target_id,
                extra=extra,
                owner=owner,
                tab_handle=tab_handle,
            )

        if action in ("back", "forward"):
            try:
                hist = await asyncio.wait_for(
                    control._send_on_target(target_id, "Page.getNavigationHistory", {}),
                    timeout=_remaining_timeout(8.0),
                )
                entries = hist.get("entries") or []
                cur_idx = hist.get("currentIndex", 0)
                dest = None
                if isinstance(cur_idx, int) and isinstance(entries, list):
                    if action == "back" and 0 < cur_idx < len(entries):
                        dest = entries[cur_idx - 1]
                    elif action == "forward" and 0 <= cur_idx + 1 < len(entries):
                        dest = entries[cur_idx + 1]
                if isinstance(dest, dict) and dest.get("id") is not None:
                    await asyncio.wait_for(
                        control._send_on_target(
                            target_id,
                            "Page.navigateToHistoryEntry",
                            {"entryId": dest["id"]},
                        ),
                        timeout=_remaining_timeout(15.0),
                    )
            except (ControlError, EngineError) as exc:
                raise RpcError(str(exc)) from exc
            except asyncio.TimeoutError as exc:
                raise RpcError(f"{action} timed out") from exc
            await self._enforce_view_target_policy_now(engine, target_id)
            await self._sleep_and_check_blocked(engine, target_id, 0.4)
            await self._ensure_view_on_screen(engine, control, target_id)
            await self._enforce_view_target_policy(engine, target_id)
            return await self._view_state(
                engine,
                control,
                preferred_target=target_id,
                owner=owner,
                tab_handle=tab_handle,
            )

        if action == "reload":
            ignore_cache = bool(ignore_cache_param) if ignore_cache_param is not None else False
            try:
                await asyncio.wait_for(
                    control._send_on_target(
                        target_id, "Page.reload", {"ignoreCache": ignore_cache}
                    ),
                    timeout=_remaining_timeout(15.0),
                )
            except (ControlError, EngineError) as exc:
                raise RpcError(str(exc)) from exc
            except asyncio.TimeoutError as exc:
                raise RpcError("reload timed out") from exc
            await self._enforce_view_target_policy_now(engine, target_id)
            await self._sleep_and_check_blocked(engine, target_id, 0.4)
            await self._ensure_view_on_screen(engine, control, target_id)
            await self._enforce_view_target_policy(engine, target_id)
            return await self._view_state(
                engine,
                control,
                preferred_target=target_id,
                owner=owner,
                tab_handle=tab_handle,
            )

        # action == "close_tab"
        was_casting = bool(control.screencast_active)
        await self._view_close_tab(engine, control, target_id, was_casting=was_casting)
        return await self._view_state(engine, control, owner=owner, tab_handle=tab_handle)

    async def _view_page_targets(self, engine: BrowserEngine) -> list[dict] | None:
        """Fresh page targets from ``Target.getTargets`` (filtered); ``None`` if unavailable."""
        raw_infos: list | None = None
        session = getattr(engine, "_session", None)
        if session is not None:
            try:
                res = await asyncio.wait_for(
                    session.cdp_client.send.Target.getTargets(),
                    timeout=_remaining_timeout(5.0),
                )
                if isinstance(res, dict) and isinstance(res.get("targetInfos"), list):
                    raw_infos = res["targetInfos"]
            except Exception as exc:
                logger.debug("view session Target.getTargets failed: %s", exc)
        if raw_infos is None and self._control is not None:
            try:
                res = await asyncio.wait_for(
                    self._control._send("Target.getTargets", {}),
                    timeout=_remaining_timeout(5.0),
                )
                if isinstance(res, dict) and isinstance(res.get("targetInfos"), list):
                    raw_infos = res["targetInfos"]
            except Exception as exc:
                logger.debug("view control Target.getTargets failed: %s", exc)
        if raw_infos is None:
            return None
        out: list[dict] = []
        for info in raw_infos:
            if not isinstance(info, dict) or info.get("type") != "page":
                continue
            tid = info.get("targetId")
            if not isinstance(tid, str) or not tid:
                continue
            url = info.get("url") if isinstance(info.get("url"), str) else ""
            if url.startswith("devtools://") or url.startswith("chrome-extension://"):
                continue
            title = info.get("title") if isinstance(info.get("title"), str) else ""
            out.append({"target_id": tid, "url": url, "title": title})
        return out

    async def _view_resolve_action_target(
        self, params: dict, fresh: list[dict] | None
    ) -> str:
        tab_id_param = params.get("tab_id")
        has_explicit = isinstance(tab_id_param, str) and bool(tab_id_param.strip())
        owner, tab_handle = self._owner_params(params)
        target_id = await self._resolve_view_target(params)
        if fresh is not None:
            scope = getattr(self._engine, "scope", None) if self._engine is not None else None
            vis = getattr(scope, "_visible_target_ids", None)
            ids = [t["target_id"] for t in fresh]
            if owner is not None and callable(vis):
                ids = [tid for tid in ids if tid in vis(owner, tab_handle)]
            if owner is not None and target_id not in ids:
                # The owner binding may have created a fresh tab after `fresh` was fetched.
                fresh2 = await self._view_page_targets(self._engine)
                if fresh2 is not None:
                    fresh = fresh2
                    ids = [t["target_id"] for t in fresh]
                    if callable(vis):
                        ids = [tid for tid in ids if tid in vis(owner, tab_handle)]
            if has_explicit and target_id not in ids:
                raise RpcError(f"tab target not found: {target_id}")
            if not ids:
                raise RpcError("no open page target")
            if target_id not in ids:
                target_id = ids[0]
        return target_id

    async def _focus_view_target(
        self, engine: BrowserEngine, target_id: str, label: str
    ) -> None:
        """Bring a tab to front both for browser-use (focus target) and Chrome (active target)."""
        focus_fn = getattr(engine, "_focus_target", None)
        if callable(focus_fn):
            try:
                await asyncio.wait_for(focus_fn(target_id, label), timeout=_remaining_timeout(10.0))
            except Exception as exc:
                logger.debug("%s: _focus_target failed: %s", label, exc)
        try:
            await asyncio.wait_for(
                engine.activate_target(target_id), timeout=_remaining_timeout(10.0)
            )
        except Exception as exc:
            logger.debug("%s: activate_target failed: %s", label, exc)

    async def _ensure_view_on_screen(
        self, engine: BrowserEngine, control: CdpControl, target_id: str
    ) -> None:
        if control.screencast_active and target_id and control.screencast_target != target_id:
            await self._focus_view_target(engine, target_id, "view_target")
            try:
                await control.screencast_retarget(target_id)
            except Exception as exc:
                logger.debug("view screencast_retarget failed: %s", exc)

    async def _resume_screencast_on_target(
        self, control: CdpControl, target_id: str, *, force: bool = False
    ) -> None:
        """Move screencast to ``target_id``; restart it if Chrome detached it when a tab closed."""
        if not target_id:
            return
        if not control.screencast_active and not force:
            return
        try:
            if control.screencast_active:
                if control.screencast_target != target_id:
                    await control.screencast_retarget(target_id)
            else:
                params = dict(getattr(control, "_cast_params", None) or {})
                await control.screencast_start(
                    target_id,
                    quality=int(params.get("quality", 70)),
                    max_width=int(params.get("maxWidth", 1280)),
                    max_height=int(params.get("maxHeight", 800)),
                )
        except Exception as exc:
            logger.debug("view screencast resume/retarget failed: %s", exc)

    async def _view_state(
        self,
        engine: BrowserEngine,
        control: CdpControl,
        *,
        preferred_target: str | None = None,
        selected_override: str | None = None,
        extra: dict[str, Any] | None = None,
        owner: str | None = None,
        tab_handle: str | None = None,
    ) -> dict:
        fresh = await self._view_page_targets(engine)
        items = fresh or []
        if owner is not None:
            scope = getattr(engine, "scope", None)
            vis = getattr(scope, "_visible_target_ids", None)
            if callable(vis):
                visible = vis(owner, tab_handle)
                items = [t for t in items if t["target_id"] in visible]
        try:
            focus_tid = engine.focus_target_id()
        except Exception:
            focus_tid = None
        screencast_target = control.screencast_target or None

        if selected_override is not None:
            active_target_id = selected_override
        else:
            active_target_id = (
                screencast_target or preferred_target or focus_tid or None
            )
        item_ids = [t["target_id"] for t in items]
        if owner is not None and active_target_id not in item_ids:
            active_target_id = item_ids[0] if item_ids else None

        url = ""
        title = ""
        sel_info = next(
            (t for t in items if t["target_id"] == active_target_id), None
        )
        if sel_info is not None:
            url = sel_info["url"] or ""
            title = sel_info["title"] or ""
        elif (active_target_id is not None or items) and owner is None:
            try:
                loc = await asyncio.wait_for(
                    engine.get_location(), timeout=_remaining_timeout(5.0)
                )
                if isinstance(loc, dict):
                    url = loc.get("url") or ""
                    title = loc.get("title") or ""
            except Exception as exc:
                logger.debug("view get_location failed: %s", exc)

        tabs: list[dict[str, Any]] = []
        for t in items:
            tid = t["target_id"]
            is_active = (
                (tid == screencast_target)
                if screencast_target
                else (tid == active_target_id)
            )
            tabs.append(
                {
                    "target_id": tid,
                    "id": tid,
                    "url": t["url"] or "",
                    "title": t["title"] or "",
                    "type": "page",
                    "active": bool(is_active),
                }
            )

        can_go_back = False
        can_go_forward = False
        hist_target = active_target_id if active_target_id in item_ids else (item_ids[0] if item_ids else None)
        if hist_target:
            try:
                hist = await asyncio.wait_for(
                    control._send_on_target(hist_target, "Page.getNavigationHistory", {}),
                    timeout=_remaining_timeout(5.0),
                )
                entries = hist.get("entries") or []
                cur_idx = hist.get("currentIndex", 0)
                if isinstance(entries, list) and isinstance(cur_idx, int):
                    can_go_back = cur_idx > 0
                    can_go_forward = cur_idx + 1 < len(entries)
            except Exception as exc:
                logger.debug("view getNavigationHistory failed: %s", exc)

        # Never return live-view state for a tab whose URL violates the policy.
        if owner is not None:
            enforce_target = active_target_id if active_target_id in item_ids else None
        else:
            enforce_target = (
                active_target_id
                if active_target_id in item_ids
                else (focus_tid if focus_tid in item_ids else (item_ids[0] if item_ids else None))
            )
        if enforce_target:
            await self._enforce_view_target_policy(engine, enforce_target)
        result: dict[str, Any] = {
            "ok": True,
            "running": True,
            "url": url,
            "title": title,
            "active_target_id": active_target_id,
            "screencast_target": screencast_target,
            "can_go_back": bool(can_go_back),
            "can_go_forward": bool(can_go_forward),
            "tabs": tabs,
        }
        if extra:
            result.update(extra)
        return self.redact(result)

    async def _view_new_tab(
        self, engine: BrowserEngine, control: CdpControl, norm_url: str
    ) -> str:
        session = getattr(engine, "_session", None)
        new_target_id: str | None = None
        if session is not None and hasattr(session, "_cdp_create_new_page"):
            try:
                new_target_id = await asyncio.wait_for(
                    session._cdp_create_new_page("about:blank"),
                    timeout=_remaining_timeout(15.0),
                )
            except Exception as exc:
                raise RpcError(f"new_tab failed to create page: {exc}") from exc
        if not new_target_id:
            try:
                created = await asyncio.wait_for(
                    control._send("Target.createTarget", {"url": "about:blank"}),
                    timeout=_remaining_timeout(10.0),
                )
                new_target_id = created.get("targetId")
            except Exception as exc:
                raise RpcError(f"new_tab failed to create page: {exc}") from exc
        if not isinstance(new_target_id, str) or not new_target_id:
            raise RpcError("new_tab failed to create page")

        TabCreatedEvent = self._view_tab_event_class("TabCreatedEvent")
        if session is not None and TabCreatedEvent is not None:
            try:
                event_url = "about:blank" if norm_url == "about:blank" else norm_url
                await asyncio.wait_for(
                    session.event_bus.dispatch(
                        TabCreatedEvent(target_id=new_target_id, url=event_url)
                    ),
                    timeout=_remaining_timeout(15.0),
                )
            except Exception as exc:
                logger.debug("new_tab TabCreatedEvent dispatch failed: %s", exc)

        await self._focus_view_target(engine, new_target_id, "view_new_tab")

        if norm_url != "about:blank":
            try:
                await asyncio.wait_for(
                    control.page_navigate(new_target_id, norm_url),
                    timeout=_remaining_timeout(15.0),
                )
            except (ControlError, EngineError) as exc:
                raise RpcError(str(exc)) from exc
            except asyncio.TimeoutError as exc:
                raise RpcError("new_tab navigation timed out") from exc
            await self._raise_if_blocked_navigation(engine, new_target_id, abort=True)
            await self._enforce_view_target_policy_now(engine, new_target_id)
            await self._sleep_and_check_blocked(engine, new_target_id, 0.5)

        if control.screencast_active:
            try:
                await control.screencast_retarget(new_target_id)
            except Exception as exc:
                logger.debug("new_tab screencast_retarget failed: %s", exc)
        return new_target_id

    @staticmethod
    def _view_tab_event_class(name: str):
        try:
            from browser_use.browser import events as bu_events

            return getattr(bu_events, name, None)
        except Exception:
            return None

    async def _view_close_tab(
        self,
        engine: BrowserEngine,
        control: CdpControl,
        target_id: str,
        *,
        was_casting: bool = False,
    ) -> None:
        closed_via_engine = False
        if hasattr(engine, "_tabs_internal") and hasattr(engine, "close_tab"):
            try:
                internal_tabs = await asyncio.wait_for(
                    engine._tabs_internal(), timeout=_remaining_timeout(8.0)
                )
            except Exception:
                internal_tabs = []
            idx = next(
                (
                    i
                    for i, t in enumerate(internal_tabs or [])
                    if isinstance(t, dict) and t.get("_target_id") == target_id
                ),
                None,
            )
            if idx is not None:
                try:
                    await asyncio.wait_for(
                        engine.close_tab(idx), timeout=_remaining_timeout(20.0)
                    )
                    closed_via_engine = True
                except Exception as exc:
                    logger.debug("view close_tab via engine failed, using CDP: %s", exc)

        if not closed_via_engine:
            before = await self._view_page_targets(engine)
            remaining = (
                [t["target_id"] for t in before if t["target_id"] != target_id]
                if before is not None
                else None
            )
            if remaining is not None and len(remaining) == 0:
                replacement = await self._view_create_blank_page(engine, control)
                if replacement:
                    await self._focus_view_target(engine, replacement, "view_close_tab_new")
            session = getattr(engine, "_session", None)
            closed = False
            if session is not None:
                try:
                    await asyncio.wait_for(
                        session.cdp_client.send.Target.closeTarget(
                            params={"targetId": target_id}
                        ),
                        timeout=_remaining_timeout(10.0),
                    )
                    closed = True
                except Exception as exc:
                    logger.debug("view session closeTarget failed: %s", exc)
            if not closed:
                try:
                    await asyncio.wait_for(
                        control._send("Target.closeTarget", {"targetId": target_id}),
                        timeout=_remaining_timeout(10.0),
                    )
                except ControlError as exc:
                    raise RpcError(str(exc)) from exc

        await _bounded_sleep(0.3)
        after = await self._view_page_targets(engine)
        after_ids = [t["target_id"] for t in after] if after is not None else []
        try:
            focus_after = engine.focus_target_id()
        except Exception:
            focus_after = None

        if control.screencast_active or was_casting:
            sc_tid = control.screencast_target
            cast_target_alive = (
                control.screencast_active
                and bool(sc_tid)
                and (after is None or sc_tid in after_ids)
            )
            if not cast_target_alive:
                next_tid = None
                if focus_after and (after is None or focus_after in after_ids) and focus_after != target_id:
                    next_tid = focus_after
                elif after_ids:
                    next_tid = next(
                        (x for x in after_ids if x != target_id), after_ids[0]
                    )
                if next_tid:
                    await self._focus_view_target(engine, next_tid, "view_close_tab_next")
                    await self._resume_screencast_on_target(
                        control, next_tid, force=was_casting
                    )
        if not control.screencast_active and not was_casting and (
            after is not None
            and after_ids
            and (not focus_after or focus_after not in after_ids)
        ):
            await self._focus_view_target(engine, after_ids[0], "view_close_tab_focus")

    async def _view_create_blank_page(
        self, engine: BrowserEngine, control: CdpControl
    ) -> str | None:
        session = getattr(engine, "_session", None)
        new_target_id: str | None = None
        if session is not None and hasattr(session, "_cdp_create_new_page"):
            try:
                new_target_id = await asyncio.wait_for(
                    session._cdp_create_new_page("about:blank"),
                    timeout=_remaining_timeout(15.0),
                )
            except Exception as exc:
                raise RpcError(f"close_tab failed to open replacement tab: {exc}") from exc
        if not new_target_id:
            try:
                created = await asyncio.wait_for(
                    control._send("Target.createTarget", {"url": "about:blank"}),
                    timeout=_remaining_timeout(10.0),
                )
                new_target_id = created.get("targetId")
            except Exception as exc:
                raise RpcError(f"close_tab failed to open replacement tab: {exc}") from exc
        if not isinstance(new_target_id, str) or not new_target_id:
            return None
        TabCreatedEvent = self._view_tab_event_class("TabCreatedEvent")
        if session is not None and TabCreatedEvent is not None:
            try:
                await asyncio.wait_for(
                    session.event_bus.dispatch(
                        TabCreatedEvent(target_id=new_target_id, url="about:blank")
                    ),
                    timeout=_remaining_timeout(10.0),
                )
            except Exception as exc:
                logger.debug("close_tab replacement TabCreatedEvent failed: %s", exc)
        return new_target_id


def encode_protocol_message(obj: dict) -> str | None:
    """Serialize one JSON-RPC protocol line for stdout.

    Returns ``None`` (and logs) when the object cannot be JSON-serialized; callers must not
    treat that as a closed pipe.
    """
    try:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
    except Exception as exc:
        logger.warning("protocol message could not be serialized: %s", exc)
        return None


async def _serve(out) -> None:
    loop = asyncio.get_running_loop()
    shutdown = asyncio.Event()
    closed = {"flag": False}

    def write_line(obj: dict) -> None:
        if closed["flag"]:
            return
        payload = encode_protocol_message(obj)
        if payload is None:
            # A serialization failure must never be mistaken for a closed stdout (which would
            # tear down the whole sidecar).
            return
        try:
            out.write(payload)
            out.flush()
        except Exception as exc:
            logger.info("protocol stdout closed: %s", exc)
            closed["flag"] = True
            shutdown.set()

    sidecar = Sidecar(write_line)
    _active_sidecars.append(sidecar)

    stdin = sys.stdin
    try:
        stdin = open(sys.stdin.fileno(), "r", encoding="utf-8", errors="replace", closefd=False)
    except Exception:
        stdin = sys.stdin

    queue: asyncio.Queue[str | None] = asyncio.Queue()

    def _stdin_reader() -> None:
        try:
            for line in stdin:
                try:
                    loop.call_soon_threadsafe(queue.put_nowait, line)
                except RuntimeError:
                    break
        except Exception as exc:
            logger.debug("stdin read error: %s", exc)
        finally:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, None)
            except Exception:
                pass

    threading.Thread(target=_stdin_reader, daemon=True, name="oxsy-stdin").start()

    tasks: set[asyncio.Task] = set()

    def _cancel_tasks() -> None:
        for task in list(tasks):
            if not task.done():
                task.cancel()

    def _on_signal(signum: int) -> None:
        logger.info("received signal %s; shutting down", signum)
        shutdown.set()
        _cancel_tasks()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _on_signal, sig)
        except (NotImplementedError, RuntimeError):
            if sys.platform == "win32":
                # Windows ProactorEventLoop has no add_signal_handler; use signal.signal and
                # marshal the shutdown onto the event loop thread.
                def _handler(signum: int, _frame: Any, _sig: int = sig) -> None:
                    try:
                        loop.call_soon_threadsafe(_on_signal, _sig)
                    except RuntimeError:
                        pass

                try:
                    signal.signal(sig, _handler)
                except (OSError, ValueError, RuntimeError):
                    pass

    if sys.platform == "win32" and hasattr(signal, "SIGBREAK"):
        try:
            signal.signal(signal.SIGBREAK, lambda _s, _f: loop.call_soon_threadsafe(_on_signal, signal.SIGBREAK))
        except (OSError, ValueError, RuntimeError):
            pass

    async def handle_line(line: str) -> None:
        line = line.strip()
        if not line:
            return
        try:
            msg = json.loads(line)
        except Exception as exc:
            write_line({"id": None, "error": {"message": f"invalid JSON: {exc}"}})
            return
        if not isinstance(msg, dict):
            write_line({"id": None, "error": {"message": "request must be a JSON object"}})
            return
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            write_line({"id": req_id, "error": {"message": "'params' must be a JSON object"}})
            return
        if not isinstance(method, str) or not method:
            write_line({"id": req_id, "error": {"message": "missing 'method'"}})
            return
        try:
            result = await sidecar.handle(method, params, request_id=req_id)
            write_line({"id": req_id, "result": result})
        except RpcError as exc:
            write_line({"id": req_id, "error": {"message": str(exc)}})
        except asyncio.CancelledError:
            # Request-scoped cancel (or teardown) cancelled this RPC task: answer the original
            # request with a normal RPC error so clients awaiting it can distinguish a
            # cancelled operation from a dead sidecar. Chrome stays alive.
            try:
                write_line({"id": req_id, "error": {"message": "operation cancelled"}})
            except Exception:
                pass
            return
        except Exception as exc:
            logger.exception("unhandled error while handling %s", method)
            message = sidecar.redact_text_value(f"{type(exc).__name__}: {exc}")
            write_line({"id": req_id, "error": {"message": message}})

    while not shutdown.is_set():
        get_task = asyncio.create_task(queue.get())
        shut_task = asyncio.create_task(shutdown.wait())
        done, pending = await asyncio.wait({get_task, shut_task}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        if shut_task in done and shut_task.result():
            break
        if get_task not in done or get_task.cancelled():
            if shutdown.is_set():
                break
            continue
        line = get_task.result()
        if line is None:
            break  # EOF on stdin
        if shutdown.is_set():
            break
        if line.strip():
            # Handle requests concurrently: stateful browser methods are serialized inside
            # Sidecar.handle via _browser_lock, while HITL control RPCs (view/input/takeover/
            # screencast/bindings) bypass it so a long `wait` action never blocks the user.
            task = asyncio.create_task(handle_line(line))
            tasks.add(task)
            task.add_done_callback(tasks.discard)

    _cancel_tasks()
    if tasks:
        await asyncio.wait(list(tasks), timeout=5.0)

    # Graceful teardown: stop capture/control, disconnect browser-use, kill self-launched Chromium.
    try:
        await asyncio.wait_for(sidecar.handle("stop", {}), timeout=20.0)
    except Exception as exc:
        logger.warning("teardown during shutdown failed: %s", exc)
    try:
        _active_sidecars.remove(sidecar)
    except ValueError:
        pass


_active_sidecars: list[Sidecar] = []


def _force_cleanup_all() -> None:
    for sidecar in list(_active_sidecars):
        try:
            sidecar.force_cleanup_sync()
        except Exception:
            pass


atexit.register(_force_cleanup_all)


def main() -> None:
    # Isolate the protocol channel before anything else can print:
    # keep the real stdout on a private fd, then point fd 1 (and sys.stdout) at stderr.
    try:
        protocol_fd = os.dup(1)
        os.dup2(2, 1)
    except OSError:
        protocol_fd = 1
    sys.stdout = sys.stderr
    try:
        out = os.fdopen(protocol_fd, "w", encoding="utf-8", buffering=1, newline="\n")
    except Exception:
        out = sys.stdout

    # Environment defaults must be in place before browser_use is imported (it happens lazily on `start`).
    os.environ.setdefault("ANONYMIZED_TELEMETRY", "false")
    os.environ.setdefault("BROWSER_USE_CLOUD_SYNC", "false")
    os.environ.setdefault("BROWSER_USE_LOGGING_LEVEL", "warning")

    level_name = os.environ.get("OXSY_BROWSER_LOG_LEVEL", "info").upper()
    level = getattr(logging, level_name, logging.INFO)
    logging.basicConfig(
        stream=sys.stderr,
        level=level,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    logging.getLogger("browser_use").setLevel(logging.WARNING)

    logger.info("oxsy_browser %s starting (browser-use %s, pid %d)", __version__, browser_use_version(), os.getpid())

    # Importing browser-use takes several seconds; warm it up in the background so the
    # first `start` request does not pay the full import cost. engine.prewarm_browser_use()
    # shares a lock with engine.attach so the two never import browser-use concurrently.
    def _prewarm() -> None:
        try:
            from .engine import prewarm_browser_use

            prewarm_browser_use()
            logger.debug("browser-use import prewarmed")
        except Exception as exc:
            logger.debug("browser-use prewarm failed: %s", exc)

    threading.Thread(target=_prewarm, daemon=True, name="oxsy-prewarm").start()

    try:
        asyncio.run(_serve(out))
    except KeyboardInterrupt:
        pass
    finally:
        _force_cleanup_all()
        _active_sidecars.clear()
        try:
            out.flush()
            out.close()
        except Exception:
            pass
        logger.info("oxsy_browser exited")
