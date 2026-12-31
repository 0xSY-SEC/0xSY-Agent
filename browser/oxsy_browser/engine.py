"""browser-use adapter: drives BrowserSession + Tools registry without the LLM Agent loop.

All browser-use imports are lazy (inside methods) so the sidecar can answer
``ping`` and ``stop`` without paying the import cost and so a missing/broken
browser-use install produces a clear JSON-RPC error at ``start`` time.

Besides the original actions (navigate/click/type/scroll/back/forward/wait/
get_state/screenshot/tabs/switch_tab) this module implements the extended E3
actions (new_tab/close_tab/select_option/hover/press_key/upload_file/
evaluate_js/extract/download/click_xy), sensitive ``type(secret=...)`` and the
post-navigation URL policy enforcement.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .security import DomainPolicy, UrlBlockedError, validate_upload_paths
from .state_summary import (
    MAX_FIND_LIMIT,
    compact_elements,
    compact_state_text,
    find_matching_elements,
    parse_find_query,
)
from .tabscope import TabScope, TabScopeError

logger = logging.getLogger("oxsy_browser.engine")

# browser-use uses lazy module __getattr__ imports; importing it concurrently from the startup
# prewarm thread and the event-loop thread can deadlock on Python's per-module import locks.
# All browser-use imports therefore go through this lock.
_BROWSER_USE_IMPORT_LOCK = threading.Lock()


def import_browser_use():
    """Thread-safe import of browser-use's low-level classes (serialized with the prewarm thread)."""
    with _BROWSER_USE_IMPORT_LOCK:
        from browser_use import BrowserProfile, BrowserSession, Tools

        return BrowserProfile, BrowserSession, Tools


def prewarm_browser_use() -> None:
    """Import the browser-use modules the sidecar uses (called from a background thread at startup)."""
    with _BROWSER_USE_IMPORT_LOCK:
        from browser_use import BrowserProfile, BrowserSession, Tools  # noqa: F401
        from browser_use.actor.utils import get_key_info  # noqa: F401
        from browser_use.dom.serializer.serializer import DOMTreeSerializer  # noqa: F401
        from browser_use.dom.service import DomService  # noqa: F401

DEFAULT_ACTION_TIMEOUT = 90.0
STATE_TIMEOUT = 60.0
SCREENSHOT_TIMEOUT = 60.0
DOWNLOAD_TIMEOUT = 60.0
MAX_EVAL_CHARS = 10000
EXTRACT_MAX_CHARS = 10000

_SELECT_OPTION_JS = r"""
function(values) {
  const el = this;
  if (!el || !el.tagName || el.tagName.toLowerCase() !== 'select') {
    return {ok: false, error: 'element is not a <select>'};
  }
  const norm = s => String(s).replace(/\s+/g, ' ').trim().toLowerCase();
  const opts = Array.from(el.options);
  const matched = [];
  for (const raw of values) {
    const want = norm(raw);
    const hit = opts.find(o => norm(o.value) === want || norm(o.text) === want || norm(o.label) === want);
    if (!hit) {
      return {ok: false, error: 'option not found: ' + raw + ' (available: ' + opts.map(o => o.value).join(', ') + ')'};
    }
    matched.push(hit);
  }
  el.focus();
  if (el.multiple) {
    for (const o of opts) o.selected = matched.includes(o);
  } else {
    el.value = matched[matched.length - 1].value;
  }
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return {
    ok: true,
    selected: Array.from(el.selectedOptions).map(o => o.value),
    labels: Array.from(el.selectedOptions).map(o => o.text.trim()),
  };
}
"""

_CENTER_JS = r"""
function() {
  const el = this.nodeType === 1 ? this : this.parentElement;
  if (!el) throw new Error('element has no box');
  el.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
  const r = el.getBoundingClientRect();
  if (!r.width && !r.height) throw new Error('element has zero size');
  return {x: r.left + r.width / 2, y: r.top + r.height / 2};
}
"""


class EngineError(RuntimeError):
    """Action/state failure surfaced to the JSON-RPC caller."""


def _clean_error(err: Any) -> str:
    if isinstance(err, BaseException):
        text = str(err).strip()
        return text or type(err).__name__
    text = str(err).strip()
    return text or "unknown error"


def _result_text(result: Any, default: str) -> str:
    content = getattr(result, "extracted_content", None)
    if isinstance(content, str) and content.strip():
        return content.strip()
    return default


def _element_dict(index: int, node: Any) -> dict[str, Any]:
    text = ""
    try:
        text = (node.get_all_children_text() or "").strip()
    except Exception:
        text = ""
    if not text:
        ax = getattr(node, "ax_node", None)
        name = getattr(ax, "name", None) if ax is not None else None
        if isinstance(name, str):
            text = name.strip()
    tag = ""
    try:
        tag = (node.tag_name or "").lower()
    except Exception:
        tag = ""
    attrs = getattr(node, "attributes", None)
    attributes: dict[str, str] = {}
    if isinstance(attrs, dict):
        for k, v in attrs.items():
            attributes[str(k)] = "" if v is None else str(v)
    return {
        "index": int(index),
        "tag": tag,
        "text": text[:2000],
        "attributes": attributes,
    }


class BrowserEngine:
    """Thin, deterministic wrapper around browser-use's low-level browser session."""

    def __init__(
        self,
        screenshot_dir: str | Path,
        download_dir: str | Path | None = None,
        upload_registry: Any | None = None,
        upload_root: str | Path | None = None,
    ):
        self.screenshot_dir = Path(screenshot_dir).expanduser().resolve()
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        self._upload_registry = upload_registry
        self.upload_root = upload_root
        if download_dir is not None:
            self.download_dir = Path(download_dir).expanduser().resolve()
        else:
            self.download_dir = self.screenshot_dir.parent / "downloads"
        self.download_dir.mkdir(parents=True, exist_ok=True)
        self._session: Any = None
        self._tools: Any = None
        self._control: Any = None
        self._policy: DomainPolicy = DomainPolicy()
        self.scope: TabScope | None = None
        self._shot_seq = 0

    @property
    def started(self) -> bool:
        return self._session is not None

    # ------------------------------------------------------------------ lifecycle

    async def attach(
        self,
        cdp_url: str,
        headless: bool,
        window_size: tuple[int, int],
        control: Any = None,
        policy: DomainPolicy | None = None,
        max_tabs: int = 16,
    ) -> None:
        """Attach browser-use to an existing Chrome via CDP (never launches a browser itself)."""
        try:
            BrowserProfile, BrowserSession, Tools = import_browser_use()
        except Exception as exc:  # pragma: no cover - broken install
            raise EngineError(f"failed to import browser-use: {exc}") from exc

        width, height = int(window_size[0]), int(window_size[1])
        started = time.monotonic()
        session = None
        last_error: Exception | None = None
        attempts = 3
        for attempt in range(1, attempts + 1):
            profile = BrowserProfile(
                cdp_url=cdp_url,
                headless=bool(headless),
                # Headless browser-use applies this viewport via Emulation.setDeviceMetricsOverride.
                viewport={"width": width, "height": height},
                # Keep the sidecar quiet: no extension downloads, no DOM highlight overlays, no captcha watchdog.
                enable_default_extensions=False,
                highlight_elements=False,
                captcha_solver=False,
                # Align browser-use's download watchdog with the sidecar's download directory.
                downloads_path=str(self.download_dir),
            )
            candidate = BrowserSession(browser_profile=profile)
            try:
                # browser-use's connect() has an internal 15s timeout; under heavy host load it can
                # fire spuriously, so allow a generous outer timeout and retry a couple of times.
                await asyncio.wait_for(candidate.start(), timeout=90.0)
                session = candidate
                break
            except Exception as exc:
                last_error = exc
                logger.warning(
                    "browser-use attach attempt %d/%d failed: %s", attempt, attempts, _clean_error(exc)
                )
                try:
                    await asyncio.wait_for(candidate.stop(), timeout=5.0)
                except Exception:
                    pass
                if attempt < attempts:
                    await asyncio.sleep(0.5)
        if session is None:
            raise EngineError(f"browser-use attach to {cdp_url} failed: {_clean_error(last_error)}")
        self._session = session
        self._tools = Tools()
        self._control = control
        self._policy = policy if policy is not None else DomainPolicy()
        self.scope = TabScope(
            session=session,
            policy=self._policy,
            control=control,
            screenshot_dir=self.screenshot_dir,
            download_dir=self.download_dir,
            max_tabs=max_tabs,
            upload_registry=self._upload_registry,
            upload_root=self.upload_root,
        )
        logger.info("browser-use attached to %s in %.2fs (max_tabs=%d)", cdp_url, time.monotonic() - started, max_tabs)

    def set_policy(self, policy: DomainPolicy) -> None:
        """Swap the URL/scope policy on the engine and its TabScope (BUG-26)."""
        self._policy = policy
        if self.scope is not None:
            self.scope._policy = policy

    async def detach(self) -> None:
        """Disconnect browser-use from CDP without closing the browser process."""
        session, self._session = self._session, None
        self._tools = None
        self._control = None
        self.scope = None
        if session is None:
            return
        try:
            await asyncio.wait_for(session.stop(), timeout=10.0)
        except Exception as exc:
            logger.warning("browser-use session stop failed: %s", exc)

    # ------------------------------------------------------------------ helpers

    def _require_session(self) -> Any:
        if self._session is None:
            raise EngineError("browser not started (call start first)")
        return self._session

    def _require_control(self) -> Any:
        if self._control is None:
            raise EngineError("CDP control channel is not available")
        return self._control

    def focus_target_id(self) -> str | None:
        session = self._session
        return getattr(session, "agent_focus_target_id", None) if session is not None else None

    # ------------------------------------------------------------------ owner-scoped tabs (multi-agent affinity)

    async def owner_state(self, owner: str, tab_handle: str | None = None) -> dict[str, Any]:
        self._require_session()
        if self.scope is None:
            raise EngineError("tab scope is not initialized")
        try:
            return await self.scope.state(owner, tab_handle)
        except TabScopeError as exc:
            raise EngineError(str(exc)) from exc

    async def owner_act(
        self,
        owner: str,
        params: dict[str, Any],
        *,
        secret_name: str | None = None,
        secret_value: str | None = None,
    ) -> dict[str, Any]:
        self._require_session()
        if self.scope is None:
            raise EngineError("tab scope is not initialized")
        try:
            return await self.scope.act(owner, params, secret_name=secret_name, secret_value=secret_value)
        except TabScopeError as exc:
            raise EngineError(str(exc)) from exc

    async def bindings(self, owner: str | None = None, tab_handle: str | None = None) -> list[dict[str, Any]]:
        if self.scope is None:
            return []
        try:
            return await self.scope.bindings(owner=owner, tab_handle=tab_handle)
        except TabScopeError as exc:
            raise EngineError(str(exc)) from exc

    async def activate_target(self, target_id: str) -> None:
        """Bring a tab to the front in Chrome (used only by owner-pinned screencast)."""
        session = self._require_session()
        await session.cdp_client.send.Target.activateTarget(params={"targetId": target_id})

    async def target_alive(self, target_id: str | None) -> bool:
        if not target_id or self._session is None:
            return False
        try:
            res = await asyncio.wait_for(self._session.cdp_client.send.Target.getTargets(), timeout=5.0)
        except Exception:
            return False
        return any(
            isinstance(info, dict) and info.get("targetId") == target_id and info.get("type") == "page"
            for info in (res.get("targetInfos") or [])
        )

    async def _exec(self, action: str, params: dict[str, Any], timeout: float = DEFAULT_ACTION_TIMEOUT) -> Any:
        session = self._require_session()
        try:
            result = await asyncio.wait_for(
                self._tools.registry.execute_action(action_name=action, params=params, browser_session=session),
                timeout=timeout,
            )
        except EngineError:
            raise
        except asyncio.TimeoutError as exc:
            raise EngineError(f"action '{action}' timed out after {timeout:.0f}s") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        error = getattr(result, "error", None)
        if error:
            raise EngineError(_clean_error(error))
        return result

    async def _require_element(self, index: int) -> Any:
        session = self._require_session()
        node = await session.get_element_by_index(index)
        if node is None:
            raise EngineError(
                f"element index {index} not found in current page state "
                "(call get_state first and use an index from state_text/elements)"
            )
        return node

    async def _resolve_object_id(self, node: Any) -> tuple[Any, str]:
        """Resolve a selector-map node to (cdp_session, objectId)."""
        session = self._require_session()
        try:
            cdp_session = await session.cdp_client_for_node(node)
            resolved = await cdp_session.cdp_client.send.DOM.resolveNode(
                params={"backendNodeId": node.backend_node_id}, session_id=cdp_session.session_id
            )
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        object_id = (resolved.get("object") or {}).get("objectId")
        if not object_id:
            raise EngineError("could not resolve element to a DOM object (page may have changed)")
        return cdp_session, object_id

    async def _eval_value(self, expression: str, timeout: float = 8.0) -> Any:
        session = self._require_session()
        try:
            cdp_session = await asyncio.wait_for(session.get_or_create_cdp_session(focus=False), timeout=timeout)
            res = await asyncio.wait_for(
                cdp_session.cdp_client.send.Runtime.evaluate(
                    params={"expression": expression, "returnByValue": True},
                    session_id=cdp_session.session_id,
                ),
                timeout=timeout,
            )
            return (res.get("result") or {}).get("value")
        except Exception as exc:
            logger.debug("Runtime.evaluate failed for %r: %s", expression[:60], exc)
            return None

    async def _runtime_evaluate(self, expression: str, await_promise: bool = True, timeout: float = 30.0) -> Any:
        """Runtime.evaluate with exception reporting + returnByValue (via browser-use's CDP session)."""
        session = self._require_session()
        try:
            cdp_session = await asyncio.wait_for(session.get_or_create_cdp_session(focus=False), timeout=timeout)
            res = await asyncio.wait_for(
                cdp_session.cdp_client.send.Runtime.evaluate(
                    params={"expression": expression, "returnByValue": True, "awaitPromise": await_promise},
                    session_id=cdp_session.session_id,
                ),
                timeout=timeout,
            )
        except asyncio.TimeoutError as exc:
            raise EngineError(f"evaluate_js timed out after {timeout:.0f}s") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        details = res.get("exceptionDetails")
        if details:
            exc_info = details.get("exception") or {}
            text = exc_info.get("description") or details.get("text") or "JavaScript exception"
            raise EngineError(f"JavaScript error: {_clean_error(text)}")
        result = res.get("result") or {}
        if "value" in result:
            return result["value"]
        kind = result.get("type")
        if kind in ("undefined", None):
            return None
        if kind == "object" and result.get("subtype") == "null":
            return None
        desc = result.get("unserializableValue") or result.get("description") or kind
        return str(desc)

    async def _page_location(self) -> dict[str, str] | None:
        """Fresh URL/title straight from the focused page via Runtime.evaluate."""
        # Object literal + returnByValue: immune to a page overwriting `JSON.stringify`.
        value = await self._eval_value(
            "(() => ({url: location.href, title: document.title}))()"
        )
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except Exception:
                return None
        if isinstance(value, dict):
            return {
                "url": value.get("url") if isinstance(value.get("url"), str) else "",
                "title": value.get("title") if isinstance(value.get("title"), str) else "",
            }
        return None

    async def _tabs_internal(self) -> list[dict[str, Any]]:
        session = self._require_session()
        try:
            cached = await session.get_tabs()
        except Exception as exc:
            logger.debug("get_tabs failed: %s", exc)
            cached = []
        fresh: dict[str, dict] = {}
        try:
            res = await asyncio.wait_for(session.cdp_client.send.Target.getTargets(), timeout=5.0)
            for info in res.get("targetInfos", []) or []:
                if isinstance(info, dict) and info.get("targetId"):
                    fresh[info["targetId"]] = info
        except Exception as exc:
            logger.debug("Target.getTargets failed: %s", exc)
        focus = session.agent_focus_target_id
        tabs: list[dict[str, Any]] = []
        for tab in cached:
            info = fresh.get(tab.target_id) or {}
            url = info.get("url") or tab.url or ""
            title = info.get("title") or tab.title or ""
            tabs.append(
                {
                    "url": url,
                    "title": title,
                    "active": tab.target_id == focus,
                    "_target_id": tab.target_id,
                }
            )
        return tabs

    @staticmethod
    def _public_tabs(tabs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {"url": t["url"], "title": t["title"], "active": bool(t["active"]), "tab_id": t["_target_id"]}
            for t in tabs
        ]

    # ------------------------------------------------------------------ URL policy

    async def _abort_to_blank(self) -> None:
        session = self._session
        if session is None:
            return
        try:
            cdp_session = await session.get_or_create_cdp_session(focus=False)
            try:
                await cdp_session.cdp_client.send.Page.stopLoading(session_id=cdp_session.session_id)
            except Exception:
                pass
            await cdp_session.cdp_client.send.Page.navigate(
                params={"url": "about:blank"}, session_id=cdp_session.session_id
            )
            await asyncio.sleep(0.1)
        except Exception as exc:
            logger.warning("failed to abort blocked navigation to about:blank: %s", exc)

    async def _validate_or_abort(self, url: str) -> None:
        if self._session is None or not url:
            return
        cleaned = url.strip()
        if not cleaned or cleaned.lower() == "about:blank":
            return
        try:
            scheme = urlparse(cleaned).scheme.lower()
        except ValueError as exc:
            await self._abort_to_blank()
            raise EngineError(f"Navigation blocked by URL policy: invalid URL ({exc})") from exc
        if scheme in ("chrome-error", "chrome", "devtools", "chrome-extension"):
            return  # browser-internal pages (e.g. error page after a failed load)
        try:
            await self._policy.validate_url(cleaned)
        except UrlBlockedError as exc:
            await self._abort_to_blank()
            raise EngineError(f"Navigation blocked by URL policy: {exc}") from exc

    async def _enforce_url_policy(self) -> None:
        """Post-navigation defense: if the focused page's URL violates policy, abort to about:blank."""
        if self._session is None:
            return
        fresh = await self._page_location()
        if fresh:
            await self._validate_or_abort(fresh.get("url") or "")

    async def verify_url_policy(self, url: str) -> None:
        """Validate a URL already reported in a fresh state capture (no extra CDP round-trip)."""
        await self._validate_or_abort(url)

    async def verify_target_url_policy(self, target_id: str | None, url: str) -> None:
        """Validate a specific owner tab URL; aborts that tab to about:blank on violation."""
        if self.scope is not None and target_id:
            try:
                await self.scope._check_target_url(target_id, url)
            except TabScopeError as exc:
                raise EngineError(str(exc)) from exc
            return
        await self._validate_or_abort(url)

    async def validate_target_url(self, url: Any) -> str:
        """Pre-navigation validation for navigate/new_tab/download URLs."""
        try:
            return await self._policy.validate_url(url, allow_about_blank=True)
        except UrlBlockedError as exc:
            raise EngineError(f"Navigation blocked by URL policy: {exc}") from exc

    # ------------------------------------------------------------------ state

    async def get_tabs(self) -> list[dict[str, Any]]:
        return self._public_tabs(await self._tabs_internal())

    async def get_location(self) -> dict[str, Any]:
        """Cheap url/title/tabs refresh (no DOM extraction)."""
        session = self._require_session()
        url = ""
        title = ""
        try:
            url = await session.get_current_page_url()
        except Exception:
            pass
        try:
            title = await session.get_current_page_title()
        except Exception:
            pass
        fresh = await self._page_location()
        if fresh:
            if fresh.get("url"):
                url = fresh["url"]
            if fresh.get("title"):
                title = fresh["title"]
        return {"url": url or "", "title": title or "", "tabs": await self.get_tabs()}

    async def get_state(
        self,
        include_text: bool = True,
        include_elements: bool = True,
        *,
        max_elements: int | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        try:
            summary = await asyncio.wait_for(
                session.get_browser_state_summary(include_screenshot=False), timeout=STATE_TIMEOUT
            )
        except asyncio.TimeoutError as exc:
            raise EngineError(f"timed out after {STATE_TIMEOUT:.0f}s capturing browser state") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc

        dom_state = summary.dom_state
        url = summary.url or ""
        title = summary.title or ""
        fresh = await self._page_location()
        if fresh:
            if fresh.get("url"):
                url = fresh["url"]
            if fresh.get("title"):
                title = fresh["title"]
        # Never return DOM state for a page whose URL violates the policy (aborts to about:blank).
        await self._validate_or_abort(url)
        tabs = await self.get_tabs()

        result: dict[str, Any] = {"url": url, "title": title, "tabs": tabs}
        if include_text:
            try:
                result["state_text"] = compact_state_text(dom_state.llm_representation() or "")
            except Exception as exc:
                raise EngineError(f"failed to serialize DOM state: {_clean_error(exc)}") from exc
        if include_elements:
            elements: list[dict[str, Any]] = []
            selector_map = getattr(dom_state, "selector_map", None) or {}
            for idx, node in sorted(selector_map.items(), key=lambda kv: kv[0]):
                try:
                    elements.append(_element_dict(int(idx), node))
                except Exception as exc:
                    logger.debug("failed to describe element %s: %s", idx, exc)
            kept, total, truncated = compact_elements(elements, max_elements=max_elements)
            result["elements"] = kept
            if truncated:
                result["elements_total"] = total
                result["elements_truncated"] = True
        return result

    async def find_elements(
        self,
        *,
        text: str | None = None,
        tag: str | None = None,
        limit: Any = None,
    ) -> dict[str, Any]:
        """Targeted selector-map lookup by text/tag without dumping full state_text."""
        try:
            text_q, tag_q, lim = parse_find_query(text=text, tag=tag, limit=limit)
        except ValueError as exc:
            raise EngineError(str(exc)) from exc
        # max_elements=0 returns the full selector-map element list for filtering.
        state = await self.get_state(include_text=False, include_elements=True, max_elements=0)
        matches, total, truncated = find_matching_elements(
            state.get("elements"), text=text_q, tag=tag_q, limit=lim
        )
        message = f"Found {total} matching element(s)"
        if truncated:
            message += f" (showing {len(matches)}; narrow text/tag or raise limit up to {MAX_FIND_LIMIT})"
        return {
            "ok": True,
            "message": message,
            "url": state.get("url") or "",
            "title": state.get("title") or "",
            "tabs": state.get("tabs") or [],
            "elements": matches,
            "total_matches": total,
            "truncated": truncated,
        }

    # ------------------------------------------------------------------ actions

    async def navigate(self, url: str) -> str:
        session = self._require_session()
        raw = (url or "").strip() if isinstance(url, str) else ""
        if not raw:
            raise EngineError("navigate requires a non-empty 'url'")
        url = await self.validate_target_url(raw)
        # Drop any stale blocked-navigation record left by a previous failed navigation so it
        # cannot abort this (allowed) navigation to about:blank.
        self._take_blocked_focus_navigation()
        try:
            await asyncio.wait_for(session.navigate_to(url), timeout=DEFAULT_ACTION_TIMEOUT)
        except asyncio.TimeoutError as exc:
            raise EngineError(f"navigation to {url} timed out after {DEFAULT_ACTION_TIMEOUT:.0f}s") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        await self._enforce_url_policy()
        return f"Navigated to {url}"

    def _take_blocked_focus_navigation(self) -> dict[str, Any] | None:
        """Consume a pending CDP-Fetch-blocked Document record for the focused target."""
        scope = self.scope
        if scope is None:
            return None
        try:
            target_id = self.focus_target_id()
        except Exception:
            target_id = None
        return scope.take_blocked_navigation(target_id)

    async def click(self, index: int) -> str:
        await self._require_element(index)
        result = await self._exec("click", {"index": index})
        message = _result_text(result, f"Clicked element {index}")
        await self._enforce_url_policy()
        return message

    async def type_text(
        self,
        index: int,
        text: str = "",
        submit: bool = False,
        *,
        secret_name: str | None = None,
        secret_value: str | None = None,
    ) -> str:
        session = self._require_session()
        # browser-use convention: index 0 types into whatever has focus; any other index must exist.
        if index != 0:
            await self._require_element(index)
        if secret_value is not None:
            # Pass through browser-use's sensitive path (has_sensitive_data=True) so its logs
            # only ever show "<name>" instead of the value.
            label = secret_name or "secret"
            try:
                result = await asyncio.wait_for(
                    self._tools.registry.execute_action(
                        action_name="input",
                        params={"index": index, "text": secret_value, "clear": True},
                        browser_session=session,
                        sensitive_data={label: secret_value},
                    ),
                    timeout=DEFAULT_ACTION_TIMEOUT,
                )
            except asyncio.TimeoutError as exc:
                raise EngineError("action 'input' timed out") from exc
            except Exception as exc:
                raise EngineError(_clean_error(exc)) from exc
            error = getattr(result, "error", None)
            if error:
                raise EngineError(_clean_error(error))
            message = f"已填入密钥 {label}"
        else:
            result = await self._exec("input", {"index": index, "text": text, "clear": True})
            message = _result_text(result, f"Typed into element {index}")
        if submit:
            await self._exec("send_keys", {"keys": "Enter"})
            message += "; pressed Enter"
            await self._wait_after_submit()
        await self._enforce_url_policy()
        return message

    async def _wait_after_submit(self) -> None:
        """Enter may trigger a form submission / navigation: give it a moment to commit."""
        if self._session is None:
            return
        before = (await self._page_location() or {}).get("url")
        changed = False
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            await asyncio.sleep(0.08)
            cur = (await self._page_location() or {}).get("url")
            if before is not None and cur is not None and cur != before:
                changed = True
                break
        if changed:
            await self._wait_document_ready(timeout=5.0)

    async def _wait_document_ready(self, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = await self._eval_value("document.readyState")
            if state == "complete":
                return
            await asyncio.sleep(0.1)

    async def scroll(self, direction: str, amount: Any) -> str:
        session = self._require_session()
        direction = str(direction or "down").strip().lower()
        if direction not in ("up", "down"):
            raise EngineError(f"scroll direction must be 'up' or 'down', got {direction!r}")
        try:
            pixels = float(600 if amount is None else amount)
        except (TypeError, ValueError) as exc:
            raise EngineError(f"scroll amount must be a number, got {amount!r}") from exc
        if pixels <= 0:
            raise EngineError("scroll amount must be > 0")
        pixels_int = max(1, int(round(pixels)))

        from browser_use.browser.events import ScrollEvent

        try:
            event = session.event_bus.dispatch(ScrollEvent(direction=direction, amount=pixels_int))
            await asyncio.wait_for(event, timeout=DEFAULT_ACTION_TIMEOUT)
            await asyncio.wait_for(
                event.event_result(raise_if_any=True, raise_if_none=False), timeout=DEFAULT_ACTION_TIMEOUT
            )
        except asyncio.TimeoutError as exc:
            raise EngineError("scroll timed out") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        return f"Scrolled {direction} {pixels_int}px"

    async def _history(self, event_name: str, label: str) -> str:
        session = self._require_session()
        from browser_use.browser import events as bu_events

        event_cls = getattr(bu_events, event_name)
        try:
            event = session.event_bus.dispatch(event_cls())
            await asyncio.wait_for(event, timeout=DEFAULT_ACTION_TIMEOUT)
            await asyncio.wait_for(
                event.event_result(raise_if_any=True, raise_if_none=False), timeout=DEFAULT_ACTION_TIMEOUT
            )
        except asyncio.TimeoutError as exc:
            raise EngineError(f"{label} timed out") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        await self._wait_document_ready(timeout=5.0)
        await self._enforce_url_policy()
        return f"Navigated {label}"

    async def go_back(self) -> str:
        return await self._history("GoBackEvent", "back")

    async def go_forward(self) -> str:
        return await self._history("GoForwardEvent", "forward")

    async def screenshot(self, full_page: bool = False) -> str:
        session = self._require_session()
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        while True:
            self._shot_seq += 1
            path = self.screenshot_dir / f"shot-{int(time.time() * 1000)}-{self._shot_seq}.png"
            if not path.exists():
                break
        try:
            data = await asyncio.wait_for(
                session.take_screenshot(path=str(path), full_page=bool(full_page), format="png"),
                timeout=SCREENSHOT_TIMEOUT,
            )
        except asyncio.TimeoutError as exc:
            raise EngineError(f"screenshot timed out after {SCREENSHOT_TIMEOUT:.0f}s") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        if not path.exists() or path.stat().st_size == 0:
            if isinstance(data, (bytes, bytearray)) and data:
                path.write_bytes(bytes(data))
            else:
                raise EngineError("screenshot failed: no image data returned")
        return str(path.resolve())

    async def switch_tab(self, index: int) -> str:
        session = self._require_session()
        tabs = await self._tabs_internal()
        if not tabs:
            raise EngineError("no tabs available")
        if index < 0 or index >= len(tabs):
            raise EngineError(f"tab index {index} out of range (0..{len(tabs) - 1})")
        target_id = tabs[index]["_target_id"]
        if target_id != session.agent_focus_target_id:
            await self._focus_target(target_id, "switch_tab")
        await self._enforce_url_policy()
        return f"Switched to tab {index}"

    async def _focus_target(self, target_id: str, label: str) -> None:
        session = self._require_session()
        from browser_use.browser.events import SwitchTabEvent

        try:
            event = session.event_bus.dispatch(SwitchTabEvent(target_id=target_id))
            await asyncio.wait_for(event, timeout=DEFAULT_ACTION_TIMEOUT)
            await asyncio.wait_for(
                event.event_result(raise_if_any=True, raise_if_none=False), timeout=DEFAULT_ACTION_TIMEOUT
            )
        except asyncio.TimeoutError as exc:
            raise EngineError(f"{label} timed out") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        await asyncio.sleep(0.2)  # let focus change / target info propagate

    async def _wait_focus_settled(self, timeout: float = 4.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                tabs = await self._tabs_internal()
            except Exception:
                return
            if tabs and sum(1 for t in tabs if t["active"]) == 1:
                return
            await asyncio.sleep(0.1)

    # ------------------------------------------------------------------ E3: extended actions

    async def new_tab(self, url: str | None = None) -> str:
        session = self._require_session()
        self._take_blocked_focus_navigation()
        target_url = "about:blank"
        if url is not None and str(url).strip():
            raw = str(url).strip()
            if raw.lower() == "about:blank":
                target_url = "about:blank"
            else:
                target_url = await self.validate_target_url(raw)
        from browser_use.browser.events import TabCreatedEvent

        try:
            target_id = await asyncio.wait_for(session._cdp_create_new_page("about:blank"), timeout=15.0)
            await session.event_bus.dispatch(TabCreatedEvent(target_id=target_id, url="about:blank"))
            await self._focus_target(target_id, "new_tab")
            if target_url != "about:blank":
                await asyncio.wait_for(session.navigate_to(target_url), timeout=DEFAULT_ACTION_TIMEOUT)
        except EngineError:
            raise
        except asyncio.TimeoutError as exc:
            raise EngineError("new_tab timed out") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        await self._enforce_url_policy()
        return f"Opened new tab: {target_url}"

    async def close_tab(self, tab_index: int | None = None) -> str:
        session = self._require_session()
        tabs = await self._tabs_internal()
        if not tabs:
            raise EngineError("no tabs available")
        if tab_index is None:
            tab_index = next((i for i, t in enumerate(tabs) if t["active"]), 0)
        if tab_index < 0 or tab_index >= len(tabs):
            raise EngineError(f"tab index {tab_index} out of range (0..{len(tabs) - 1})")
        target_id = tabs[tab_index]["_target_id"]
        from browser_use.browser.events import CloseTabEvent, TabCreatedEvent

        try:
            if len(tabs) <= 1:
                # Never leave zero tabs: open about:blank, focus it, then close the old tab.
                new_target = await asyncio.wait_for(session._cdp_create_new_page("about:blank"), timeout=15.0)
                await session.event_bus.dispatch(TabCreatedEvent(target_id=new_target, url="about:blank"))
                await self._focus_target(new_target, "close_tab")
            close_event = session.event_bus.dispatch(CloseTabEvent(target_id=target_id))
            await asyncio.wait_for(close_event, timeout=DEFAULT_ACTION_TIMEOUT)
            await asyncio.wait_for(
                close_event.event_result(raise_if_any=True, raise_if_none=False), timeout=DEFAULT_ACTION_TIMEOUT
            )
            await self._wait_focus_settled()
        except EngineError:
            raise
        except asyncio.TimeoutError as exc:
            raise EngineError("close_tab timed out") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        await self._enforce_url_policy()
        return f"Closed tab {tab_index}"

    async def select_option(self, index: int, values: list[str]) -> str:
        session = self._require_session()
        if not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values):
            raise EngineError("select_option requires a non-empty list of string 'values'")
        node = await self._require_element(index)
        cdp_session, object_id = await self._resolve_object_id(node)
        try:
            result = await asyncio.wait_for(
                cdp_session.cdp_client.send.Runtime.callFunctionOn(
                    params={
                        "objectId": object_id,
                        "functionDeclaration": _SELECT_OPTION_JS,
                        "arguments": [{"value": list(values)}],
                        "returnByValue": True,
                    },
                    session_id=cdp_session.session_id,
                ),
                timeout=15.0,
            )
        except asyncio.TimeoutError as exc:
            raise EngineError("select_option timed out") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        if result.get("exceptionDetails"):
            details = result["exceptionDetails"]
            exc_info = details.get("exception") or {}
            text = exc_info.get("description") or details.get("text") or "select failed"
            raise EngineError(f"select_option failed: {_clean_error(text)}")
        value = (result.get("result") or {}).get("value")
        if not isinstance(value, dict) or not value.get("ok"):
            error = value.get("error") if isinstance(value, dict) else None
            raise EngineError(str(error or "select_option failed"))
        selected = value.get("selected") or []
        labels = value.get("labels") or selected
        return f"Selected option(s): {', '.join(str(x) for x in labels)}"

    async def _element_center(self, index: int) -> tuple[float, float]:
        node = await self._require_element(index)
        cdp_session, object_id = await self._resolve_object_id(node)
        try:
            result = await asyncio.wait_for(
                cdp_session.cdp_client.send.Runtime.callFunctionOn(
                    params={
                        "objectId": object_id,
                        "functionDeclaration": _CENTER_JS,
                        "returnByValue": True,
                    },
                    session_id=cdp_session.session_id,
                ),
                timeout=10.0,
            )
        except asyncio.TimeoutError as exc:
            raise EngineError(f"element {index} center lookup timed out") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        if result.get("exceptionDetails"):
            details = result["exceptionDetails"]
            exc_info = details.get("exception") or {}
            text = exc_info.get("description") or details.get("text") or "failed"
            raise EngineError(f"element {index} center lookup failed: {_clean_error(text)}")
        value = (result.get("result") or {}).get("value")
        if not isinstance(value, dict) or "x" not in value or "y" not in value:
            raise EngineError(f"element {index} has no layout box")
        return float(value["x"]), float(value["y"])

    async def _dispatch_mouse(self, event_type: str, x: float, y: float, **extra: Any) -> None:
        control = self._require_control()
        params: dict[str, Any] = {"kind": "mouse", "type": event_type, "x": float(x), "y": float(y)}
        for key, value in extra.items():
            if value is not None:
                params[key] = value
        try:
            await control.dispatch_input(params, self.focus_target_id())
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc

    async def hover(self, index: int | None = None, x: Any = None, y: Any = None) -> str:
        self._require_session()
        if index is not None:
            cx, cy = await self._element_center(index)
            await self._dispatch_mouse("mouseMoved", cx, cy)
            return f"Hovered over element {index} at ({cx:.0f}, {cy:.0f})"
        if x is None or y is None:
            raise EngineError("hover requires either 'index' or both 'x' and 'y'")
        try:
            fx, fy = float(x), float(y)
        except (TypeError, ValueError) as exc:
            raise EngineError(f"hover requires numeric 'x' and 'y', got {x!r}, {y!r}") from exc
        await self._dispatch_mouse("mouseMoved", fx, fy)
        return f"Hovered at ({fx:.0f}, {fy:.0f})"

    async def press_key(self, key: str) -> str:
        self._require_session()
        if not isinstance(key, str) or not key.strip():
            raise EngineError("press_key requires a non-empty 'key'")
        result = await self._exec("send_keys", {"keys": key.strip()})
        message = _result_text(result, f"Pressed key {key.strip()}")
        await asyncio.sleep(0.05)
        await self._enforce_url_policy()
        return message

    async def upload_file(self, index: int, file_paths: Any) -> str:
        session = self._require_session()
        try:
            resolved = validate_upload_paths(file_paths, self.upload_root)
        except ValueError as exc:
            raise EngineError(str(exc)) from exc
        node = await self._require_element(index)
        try:
            cdp_session = await session.cdp_client_for_node(node)
            await asyncio.wait_for(
                cdp_session.cdp_client.send.DOM.setFileInputFiles(
                    params={"files": resolved, "backendNodeId": node.backend_node_id},
                    session_id=cdp_session.session_id,
                ),
                timeout=15.0,
            )
        except asyncio.TimeoutError as exc:
            raise EngineError("upload_file timed out") from exc
        except Exception as exc:
            raise EngineError(_clean_error(exc)) from exc
        self._record_uploaded_files(resolved)
        names = ", ".join(Path(p).name for p in resolved)
        return f"Uploaded {len(resolved)} file(s) to element {index}: {names}"

    def _record_uploaded_files(self, paths: list[str]) -> None:
        registry = self._upload_registry
        if registry is None:
            return
        for path in paths:
            try:
                registry.record_path(path)
            except Exception as exc:  # registry read errors must never fail the action
                logger.debug("upload registry could not record %s: %s", path, exc)

    async def evaluate_js(self, script: str) -> str:
        self._require_session()
        if not isinstance(script, str) or not script.strip():
            raise EngineError("evaluate_js requires a non-empty 'script'")
        value = await self._runtime_evaluate(script, await_promise=True)
        try:
            text = json.dumps(value, ensure_ascii=False)
        except (TypeError, ValueError):
            text = json.dumps(str(value), ensure_ascii=False)
        if len(text) > MAX_EVAL_CHARS:
            text = text[:MAX_EVAL_CHARS]
        await self._enforce_url_policy()
        return text

    async def evaluate_js_raw(
        self,
        script: str,
        *,
        max_chars: int | None = None,
        timeout_ms: float | None = None,
    ) -> str:
        """Dedicated replay RPC: evaluate JS without the 10k evaluate_js truncation.

        The caller supplies a byte cap (``max_chars``) and the browser replay script itself
        truncates large response bodies to ``max_body_bytes`` (marking ``body_truncated``), so
        the returned text stays bounded and valid JSON.
        """
        self._require_session()
        if not isinstance(script, str) or not script.strip():
            raise EngineError("evaluate_js_raw requires a non-empty 'script'")
        cap = 8 * 1024 * 1024 if max_chars is None else int(max_chars)
        cap = max(1, min(cap, 32 * 1024 * 1024))
        timeout = 30.0
        if timeout_ms is not None:
            try:
                timeout = max(0.05, min(float(timeout_ms) / 1000.0, 300.0))
            except (TypeError, ValueError) as exc:
                raise EngineError(f"evaluate_js_raw 'timeout_ms' must be a number, got {timeout_ms!r}") from exc
        value = await self._runtime_evaluate(script, await_promise=True, timeout=timeout)
        if isinstance(value, str):
            text = value
        else:
            try:
                text = json.dumps(value, ensure_ascii=False)
            except (TypeError, ValueError):
                text = json.dumps(str(value), ensure_ascii=False)
        truncated = len(text) > cap
        if truncated:
            text = text[:cap]
        await self._enforce_url_policy()
        if truncated:
            return text
        return text

    async def extract(self, selector: str, attribute: str | None = None, limit: Any = 50) -> str:
        self._require_session()
        if not isinstance(selector, str) or not selector.strip():
            raise EngineError("extract requires a non-empty CSS 'selector'")
        if attribute is not None and not isinstance(attribute, str):
            raise EngineError("extract 'attribute' must be a string")
        try:
            lim = int(50 if limit is None else limit)
        except (TypeError, ValueError) as exc:
            raise EngineError(f"extract 'limit' must be an integer, got {limit!r}") from exc
        lim = max(1, min(lim, 500))
        script = (
            "(() => { const sel = %s; const attr = %s; const limit = %d;"
            " let nodes; try { nodes = document.querySelectorAll(sel); }"
            " catch (e) { throw new Error('invalid selector: ' + e.message); }"
            " const out = []; for (const el of nodes) { if (out.length >= limit) break;"
            "   if (attr) { out.push(el.getAttribute(attr)); }"
            "   else { out.push(((el.innerText !== undefined ? el.innerText : el.textContent) || '').trim()); }"
            " } return out; })()"
            % (json.dumps(selector), json.dumps(attribute) if attribute else "null", lim)
        )
        value = await self._runtime_evaluate(script, await_promise=False)
        items = value if isinstance(value, list) else []
        text = json.dumps(items, ensure_ascii=False)
        while len(text) > EXTRACT_MAX_CHARS and len(items) > 1:
            items = items[:-1]
            text = json.dumps(items, ensure_ascii=False)
        if len(text) > EXTRACT_MAX_CHARS:
            item = items[0] if items else ""
            if isinstance(item, str):
                overflow = len(text) - EXTRACT_MAX_CHARS
                items = [item[: max(0, len(item) - overflow - 16)] + "…"]
            else:
                items = []
            text = json.dumps(items, ensure_ascii=False)
            if len(text) > EXTRACT_MAX_CHARS:
                text = text[:EXTRACT_MAX_CHARS]
        return text

    async def click_xy(self, x: Any, y: Any) -> str:
        self._require_session()
        if isinstance(x, bool) or isinstance(y, bool):
            raise EngineError("click_xy requires numeric 'x' and 'y'")
        try:
            fx, fy = float(x), float(y)
        except (TypeError, ValueError) as exc:
            raise EngineError(f"click_xy requires numeric 'x' and 'y', got {x!r}, {y!r}") from exc
        await self._dispatch_mouse("mouseMoved", fx, fy)
        await self._dispatch_mouse("mousePressed", fx, fy, button="left", buttons=1, clickCount=1)
        await self._dispatch_mouse("mouseReleased", fx, fy, button="left", buttons=0, clickCount=1)
        await asyncio.sleep(0.05)
        await self._enforce_url_policy()
        return f"Clicked at ({fx:.0f}, {fy:.0f})"

    async def download(self, url: str | None = None, index: int | None = None) -> tuple[str, str]:
        """Trigger a download (by URL or element index) and wait for it to finish.

        Returns ``(absolute_file_path, message)``.
        """
        self._require_session()
        control = self._require_control()
        if url is None and index is None:
            raise EngineError("download requires either 'url' or 'index'")
        target_url: str | None = None
        if url is not None:
            target_url = await self.validate_target_url(url)
            if target_url == "about:blank":
                raise EngineError("download 'url' must be an http/https URL")
        self.download_dir.mkdir(parents=True, exist_ok=True)
        try:
            await control.configure_downloads(str(self.download_dir))
        except Exception as exc:
            raise EngineError(f"failed to configure downloads: {_clean_error(exc)}") from exc

        before_guids = control.download_guids()
        before_url = (await self._page_location() or {}).get("url") if target_url is not None else None
        started_at = time.time()

        if target_url is not None:
            try:
                await asyncio.wait_for(
                    control.page_navigate(self.focus_target_id(), target_url), timeout=15.0
                )
            except asyncio.TimeoutError as exc:
                raise EngineError("download trigger navigation timed out after 15s") from exc
            except Exception as exc:
                # A navigation turned into a download commonly reports net::ERR_ABORTED here;
                # any other failure (dead target, disconnected control channel) must surface
                # immediately instead of waiting for the full download timeout.
                text = str(exc)
                if "ERR_ABORTED" not in text.upper() and "aborted" not in text.lower():
                    raise EngineError(
                        f"download trigger navigation failed: {_clean_error(text)}"
                    ) from exc
                logger.debug("download trigger navigate aborted (likely a download): %s", text)
        else:
            try:
                idx = int(index)  # type: ignore[arg-type]
            except (TypeError, ValueError) as exc:
                raise EngineError(f"download 'index' must be an integer, got {index!r}") from exc
            await self._require_element(idx)
            await self.click(idx)

        trigger_time = time.monotonic()
        record: dict[str, Any] | None = None
        deadline = trigger_time + DOWNLOAD_TIMEOUT
        while True:
            new_guids = control.download_guids() - before_guids
            for guid in new_guids:
                rec = control.download_record(guid)
                if not rec:
                    continue
                state = rec.get("state")
                if state == "completed":
                    record = rec
                    break
                if state == "canceled":
                    raise EngineError("download was canceled")
            if record is not None:
                break
            if (
                target_url is not None
                and not new_guids
                and time.monotonic() > trigger_time + 3.0
                and control.download_guids() == before_guids
            ):
                current_url = (await self._page_location() or {}).get("url")
                if current_url and current_url != before_url:
                    raise EngineError(
                        "no download started: the URL returned a normal page instead of a file"
                    )
            if time.monotonic() >= deadline:
                raise EngineError(f"download timed out after {DOWNLOAD_TIMEOUT:.0f}s")
            await asyncio.sleep(0.05)

        path = await self._resolve_download_path(record, self.download_dir, started_at)
        await self._enforce_url_policy()
        return path, f"下载完成: {path}"

    async def _resolve_download_path(self, record: dict[str, Any], download_dir: Path, started_at: float) -> str:
        file_path = record.get("file_path")
        if isinstance(file_path, str) and file_path and Path(file_path).is_file():
            return str(Path(file_path).resolve())
        suggested = Path(str(record.get("suggested_filename") or "")).name
        if suggested in ("", ".", ".."):
            suggested = ""
        candidate = (download_dir / suggested) if suggested else None
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if candidate is not None and candidate.is_file():
                return str(candidate.resolve())
            newest: tuple[Path, float] | None = None
            try:
                for entry in download_dir.iterdir():
                    if not entry.is_file() or entry.name.endswith(".crdownload"):
                        continue
                    mtime = entry.stat().st_mtime
                    if mtime >= started_at - 2.0 and (newest is None or mtime > newest[1]):
                        newest = (entry, mtime)
            except Exception:
                pass
            if newest is not None:
                return str(newest[0].resolve())
            await asyncio.sleep(0.1)
        raise EngineError("download completed but the downloaded file could not be located")
