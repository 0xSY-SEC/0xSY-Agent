"""Per-owner tab affinity and isolation for multi-agent browser use.

Each binding key (``owner:<owner>`` or ``handle:<tab_handle>``) maps to its own
Chrome page target (tab). State extraction and every action run directly on the
bound target's CDP session (browser-use's ``DomService`` with ``focus=False``
sessions / raw CDP), never switching browser-use's global focus target, never
touching its global selector_map cache, and never activating another tab.

The per-tab snapshot cache stores the selector_map, ``state_text`` and a
``state_version``. Index-based actions resolve their element from that tab's own
cached map; if the caller passes ``state_version`` and the version or live
document identity changed, the action is rejected with a ``stale state`` error.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .control import CdpControl
from .security import DomainPolicy, UrlBlockedError, validate_upload_paths
from .state_summary import (
    MAX_FIND_LIMIT,
    compact_elements,
    compact_state_text,
    find_matching_elements,
    parse_find_query,
)

logger = logging.getLogger("oxsy_browser.tabscope")

MAX_EVAL_CHARS = 10000
MAX_RAW_EVAL_CHARS = 8 * 1024 * 1024
EXTRACT_MAX_CHARS = 10000
DOWNLOAD_TIMEOUT = 60.0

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

_FOCUS_SELECT_JS = r"""
function() {
  const el = this.nodeType === 1 ? this : this.parentElement;
  if (!el) throw new Error('element not found');
  el.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
  el.focus();
  const tag = el.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA') {
    try { el.select(); } catch (e) {}
  } else if (el.isContentEditable) {
    const r = document.createRange();
    r.selectNodeContents(el);
    const s = window.getSelection();
    s.removeAllRanges();
    s.addRange(r);
  }
  return {tag: tag};
}
"""

_KEY_ALIASES = {
    "ctrl": "Control",
    "control": "Control",
    "alt": "Alt",
    "option": "Alt",
    "meta": "Meta",
    "cmd": "Meta",
    "command": "Meta",
    "shift": "Shift",
    "enter": "Enter",
    "return": "Enter",
    "tab": "Tab",
    "delete": "Delete",
    "backspace": "Backspace",
    "escape": "Escape",
    "esc": "Escape",
    "space": " ",
    "up": "ArrowUp",
    "down": "ArrowDown",
    "left": "ArrowLeft",
    "right": "ArrowRight",
    "pageup": "PageUp",
    "pagedown": "PageDown",
    "home": "Home",
    "end": "End",
}
_MODIFIER_MAP = {"Alt": 1, "Control": 2, "Meta": 4, "Shift": 8}
_SPECIAL_KEYS = {
    "Enter",
    "Tab",
    "Delete",
    "Backspace",
    "Escape",
    "ArrowUp",
    "ArrowDown",
    "ArrowLeft",
    "ArrowRight",
    "PageUp",
    "PageDown",
    "Home",
    "End",
    "Insert",
    "Control",
    "Alt",
    "Meta",
    "Shift",
    "F1",
    "F2",
    "F3",
    "F4",
    "F5",
    "F6",
    "F7",
    "F8",
    "F9",
    "F10",
    "F11",
    "F12",
}


class TabScopeError(RuntimeError):
    """Owner-scoped operation failure (surfaced as JSON-RPC error)."""


@dataclass
class Binding:
    key: str
    owner: str | None
    tab_handle: str | None
    target_id: str
    # Additional owners explicitly granted access through a shared ``tab_handle``.
    shared_owners: set[str] = field(default_factory=set)


@dataclass
class TabSnapshot:
    target_id: str
    version: int
    url: str
    title: str
    state_text: str
    elements: list[dict]
    selector_map: dict[int, Any]
    doc_url: str
    doc_time_origin: float | None


def element_dict(index: int, node: Any) -> dict[str, Any]:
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
    return {"index": int(index), "tag": tag, "text": text[:2000], "attributes": attributes}


def _parse_key_combo(keys: str) -> tuple[list[str], str]:
    if "+" in keys and keys != "+":
        if keys.endswith("++"):
            prefix = keys[:-2]
            raw = prefix.split("+")
            mods = [_KEY_ALIASES.get(p.strip().lower(), p.strip()) for p in raw]
            if raw and all(p.strip() for p in raw) and all(m in _MODIFIER_MAP for m in mods):
                return mods, "+"
        prefix, suffix = keys.rsplit("+", 1)
        raw = prefix.split("+")
        mods = [_KEY_ALIASES.get(p.strip().lower(), p.strip()) for p in raw]
        if suffix.strip() and all(p.strip() for p in raw) and all(m in _MODIFIER_MAP for m in mods):
            return mods, _KEY_ALIASES.get(suffix.strip().lower(), suffix.strip())
    return [], keys


class TabScope:
    """Owner <-> tab bindings, per-tab DOM snapshots and target-scoped actions."""

    def __init__(
        self,
        session: Any,
        policy: DomainPolicy,
        control: CdpControl | None,
        screenshot_dir: Path,
        download_dir: Path,
        max_tabs: int = 16,
        upload_registry: Any | None = None,
        upload_root: str | Path | None = None,
    ):
        self.session = session
        self._policy = policy
        self._control = control
        self.screenshot_dir = Path(screenshot_dir)
        self.download_dir = Path(download_dir)
        self.max_tabs = max(1, int(max_tabs))
        self._upload_registry = upload_registry
        self.upload_root = upload_root
        self._bindings: dict[str, Binding] = {}
        # Owner -> target ids the owner explicitly owns or shares via a tab_handle (including
        # previously bound tabs, so `switch_tab` can move back to an owner's own old tab).
        self._owner_targets: dict[str, set[str]] = {}
        self._snapshots: dict[str, TabSnapshot] = {}
        self._versions: dict[str, int] = {}
        self._shot_seq = 0
        # Tabs whose main-frame navigation was blocked at the CDP Fetch layer (document
        # requests failed before leaving Chrome); consumed by navigation callers to surface a
        # policy error and abort the tab to about:blank.
        self._blocked_navigations: dict[str, dict[str, Any]] = {}
        # Optional callback set by the sidecar: waits until traffic capture enabled Network on a new tab.
        self.network_ready: Any = None
        # Serializes binding lookup/create so concurrent RPCs for the same (or different) owners
        # cannot create duplicate tabs, overwrite a binding with a loser, or exceed max_tabs.
        self._binding_lock = asyncio.Lock()

    def record_blocked_navigation(self, target_id: str, url: str, reason: str) -> None:
        if target_id:
            self._blocked_navigations[target_id] = {
                "url": url,
                "reason": reason,
                "at": time.monotonic(),
            }

    def take_blocked_navigation(self, target_id: str | None) -> dict[str, Any] | None:
        if not target_id:
            return None
        rec = self._blocked_navigations.pop(target_id, None)
        if rec is None:
            return None
        if time.monotonic() - float(rec.get("at") or 0.0) > 10.0:
            return None
        return rec

    # ------------------------------------------------------------------ bindings

    @staticmethod
    def binding_key(owner: str, tab_handle: str | None) -> str:
        return f"handle:{tab_handle}" if tab_handle else f"owner:{owner}"

    def owner_for_target(self, target_id: str | None) -> str | None:
        """Traffic attribution: the owner bound to ``target_id``.

        ``owner:`` bindings report their owner; ``handle:`` bindings report the owner
        that created the binding (the agent the shared tab belongs to). Unbound tabs → None.
        """
        if not target_id:
            return None
        handle_owner: str | None = None
        for binding in self._bindings.values():
            if binding.target_id != target_id:
                continue
            if binding.key.startswith("owner:"):
                return binding.owner or binding.key[len("owner:") :]
            if handle_owner is None:
                handle_owner = binding.owner
        return handle_owner

    def _record_uploaded_files(self, paths: list[str]) -> None:
        registry = self._upload_registry
        if registry is None:
            return
        for path in paths:
            try:
                registry.record_path(path)
            except Exception as exc:  # registry read errors must never fail the action
                logger.debug("upload registry could not record %s: %s", path, exc)

    async def _page_target_infos(self) -> dict[str, dict]:
        try:
            res = await asyncio.wait_for(self.session.cdp_client.send.Target.getTargets(), timeout=8.0)
        except Exception as exc:
            raise TabScopeError(f"cannot list browser targets: {exc}") from exc
        out: dict[str, dict] = {}
        for info in res.get("targetInfos", []) or []:
            if isinstance(info, dict) and info.get("type") == "page" and info.get("targetId"):
                out[str(info["targetId"])] = info
        return out

    def _drop_binding(self, key: str) -> None:
        binding = self._bindings.pop(key, None)
        if binding is not None and not any(b.target_id == binding.target_id for b in self._bindings.values()):
            self._snapshots.pop(binding.target_id, None)

    def _remove_bindings_for_target(self, target_id: str) -> None:
        for key in [k for k, b in self._bindings.items() if b.target_id == target_id]:
            self._bindings.pop(key, None)
        self._snapshots.pop(target_id, None)

    def _record_owner_target(self, owner: str | None, target_id: str | None) -> None:
        if owner and target_id:
            self._owner_targets.setdefault(owner, set()).add(target_id)

    def _startup_owners(self, owner: str, target_id: str, tab_handle: str | None) -> None:
        # Track the target as visible to this owner. Shared access to a ``handle:*`` binding is
        # NEVER granted implicitly here: the creator must call ``share_tab`` explicitly.
        self._record_owner_target(owner, target_id)

    def _visible_target_ids(self, owner: str | None, tab_handle: str | None = None) -> set[str]:
        """Targets an owner may see: its own bindings/history plus explicitly shared handles."""
        if not owner:
            return set()
        allowed = set(self._owner_targets.get(owner, set()))
        if tab_handle:
            binding = self._bindings.get(f"handle:{tab_handle}")
            if (
                binding is not None
                and binding.target_id
                and (binding.owner == owner or owner in binding.shared_owners)
            ):
                allowed.add(binding.target_id)
        for binding in self._bindings.values():
            if binding.owner == owner or owner in binding.shared_owners:
                allowed.add(binding.target_id)
        return allowed

    def _target_accessible(
        self, owner: str | None, target_id: str, tab_handle: str | None = None
    ) -> bool:
        if not owner:
            return True
        return target_id in self._visible_target_ids(owner, tab_handle)

    async def bindings(
        self, owner: str | None = None, tab_handle: str | None = None
    ) -> list[dict]:
        infos = await self._page_target_infos()
        visible = self._visible_target_ids(owner, tab_handle) if owner else None
        out: list[dict] = []
        for key in list(self._bindings.keys()):
            binding = self._bindings.get(key)
            if binding is None:
                continue
            info = infos.get(binding.target_id)
            if info is None:
                self._drop_binding(key)
                continue
            if visible is not None:
                owner_match = (
                    binding.key == f"owner:{owner}"
                    or binding.owner == owner
                    or owner in binding.shared_owners
                    or binding.target_id in visible
                )
                if not owner_match:
                    continue
            out.append(
                {
                    "key": binding.key,
                    "owner": binding.owner,
                    "tab_handle": binding.tab_handle,
                    "target_id": binding.target_id,
                    "url": info.get("url") or "",
                    "title": info.get("title") or "",
                }
            )
        return out

    async def find_binding(self, owner: str, tab_handle: str | None = None) -> Binding | None:
        """Return the live binding for this owner/handle without creating one."""
        key = self.binding_key(owner, tab_handle or None)
        infos = await self._page_target_infos()
        for k in [k for k, b in self._bindings.items() if b.target_id not in infos]:
            self._drop_binding(k)
        binding = self._bindings.get(key)
        if binding is not None:
            if tab_handle and binding.key.startswith("handle:"):
                # Explicit sharing only: the creator authorizes other owners via `share_tab`.
                if binding.owner != owner and owner not in binding.shared_owners:
                    return None
                self._record_owner_target(owner, binding.target_id)
            elif binding.key == f"owner:{owner}" or binding.owner == owner or owner in binding.shared_owners:
                self._record_owner_target(owner, binding.target_id)
        return binding

    async def ensure_binding(
        self,
        owner: str,
        tab_handle: str | None = None,
        *,
        create_url: str | None = None,
    ) -> tuple[Binding, bool]:
        """Resolve (or create) the tab bound to ``owner``/``tab_handle``.

        Returns ``(binding, newly_created)``. The very first binding reuses the
        initial (focused) tab; later new bindings create a background tab.
        """
        if not isinstance(owner, str) or not owner:
            raise TabScopeError("'owner' must be a non-empty string")
        if tab_handle is not None and not isinstance(tab_handle, str):
            raise TabScopeError("'tab_handle' must be a string")
        tab_handle = tab_handle or None
        key = self.binding_key(owner, tab_handle)
        async with self._binding_lock:
            return await self._ensure_binding_locked(owner, tab_handle, key, create_url)

    async def _ensure_binding_locked(
        self,
        owner: str,
        tab_handle: str | None,
        key: str,
        create_url: str | None,
    ) -> tuple[Binding, bool]:
        infos = await self._page_target_infos()
        binding = self._bindings.get(key)
        if binding is not None:
            if binding.target_id in infos:
                if (
                    tab_handle
                    and binding.key.startswith("handle:")
                    and binding.owner is not None
                    and binding.owner != owner
                    and owner not in binding.shared_owners
                ):
                    raise TabScopeError(
                        f"tab_handle '{tab_handle}' is owned by '{binding.owner}' and has not been "
                        f"shared with '{owner}' (the creator must call share_tab first)"
                    )
                self._startup_owners(owner, binding.target_id, tab_handle)
                return binding, False
            self._drop_binding(key)
        for k in [k for k, b in self._bindings.items() if b.target_id not in infos]:
            self._drop_binding(k)
        # First binding ever: reuse the initial tab browser-use is focused on.
        if not self._bindings:
            active = self.session.agent_focus_target_id
            if active and active in infos:
                binding = Binding(key=key, owner=owner, tab_handle=tab_handle, target_id=active)
                self._bindings[key] = binding
                self._record_owner_target(owner, active)
                return binding, False
        if len(infos) >= self.max_tabs:
            raise TabScopeError(
                f"max_tabs limit reached ({self.max_tabs}); cannot open another tab for {key}"
            )
        target_id = await self._create_target_only("about:blank")
        # Register the binding immediately so the new tab's traffic (Document request, fetches,
        # WebSocket frames) is attributed to this owner as soon as it starts loading.
        binding = Binding(key=key, owner=owner, tab_handle=tab_handle, target_id=target_id)
        self._bindings[key] = binding
        self._record_owner_target(owner, target_id)
        try:
            await self._prepare_new_target(target_id, create_url or "about:blank")
        except Exception:
            self._drop_binding(key)
            try:
                await self.session.cdp_client.send.Target.closeTarget(params={"targetId": target_id})
            except Exception:
                pass
            raise
        return binding, True

    # ------------------------------------------------------------------ CDP helpers

    async def _cdp(self, target_id: str) -> Any:
        try:
            return await asyncio.wait_for(self.session.get_or_create_cdp_session(target_id, focus=False), timeout=5.0)
        except Exception as exc:
            raise TabScopeError(f"tab ...{target_id[-6:]} is not available: {exc}") from exc

    async def _doc_info(self, target_id: str) -> dict:
        cdp = await self._cdp(target_id)
        # Return an object literal via returnByValue instead of `JSON.stringify(...)`: the page
        # can overwrite the writable `JSON.stringify` global to forge the URL/timeOrigin used by
        # the post-navigation policy check.
        expression = (
            "(() => ({url: location.href, title: document.title, "
            "ready: document.readyState, timeOrigin: performance.timeOrigin}))()"
        )
        try:
            res = await asyncio.wait_for(
                cdp.cdp_client.send.Runtime.evaluate(
                    params={"expression": expression, "returnByValue": True}, session_id=cdp.session_id
                ),
                timeout=8.0,
            )
        except Exception as exc:
            raise TabScopeError(f"cannot read tab document: {exc}") from exc
        value = (res.get("result") or {}).get("value")
        if res.get("exceptionDetails"):
            raise TabScopeError("cannot read tab document")
        # Older callers/mocks may still return the serialized JSON string; accept both shapes,
        # but reject anything that is not a mapping (fail closed, never AttributeError).
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except Exception as exc:
                raise TabScopeError("cannot read tab document") from exc
        if not isinstance(value, dict):
            raise TabScopeError("cannot read tab document")
        return {
            "url": value.get("url") if isinstance(value.get("url"), str) else "",
            "title": value.get("title") if isinstance(value.get("title"), str) else "",
            "ready": value.get("ready") if isinstance(value.get("ready"), str) else "",
            "timeOrigin": value.get("timeOrigin"),
        }

    async def _eval_cdp(self, cdp: Any, expression: str, await_promise: bool = True, timeout: float = 30.0) -> Any:
        try:
            res = await asyncio.wait_for(
                cdp.cdp_client.send.Runtime.evaluate(
                    params={"expression": expression, "returnByValue": True, "awaitPromise": await_promise},
                    session_id=cdp.session_id,
                ),
                timeout=timeout,
            )
        except asyncio.TimeoutError as exc:
            raise TabScopeError("JavaScript evaluation timed out") from exc
        except Exception as exc:
            raise TabScopeError(str(exc) or type(exc).__name__) from exc
        details = res.get("exceptionDetails")
        if details:
            exc_info = details.get("exception") or {}
            text = exc_info.get("description") or details.get("text") or "JavaScript exception"
            raise TabScopeError(f"JavaScript error: {text}")
        result = res.get("result") or {}
        if "value" in result:
            return result["value"]
        kind = result.get("type")
        if kind in ("undefined", None):
            return None
        if kind == "object" and result.get("subtype") == "null":
            return None
        return str(result.get("unserializableValue") or result.get("description") or kind)

    async def _create_target_only(self, url: str) -> str:
        """Create a background tab navigating to ``url`` and return its targetId immediately."""
        try:
            res = await asyncio.wait_for(
                self.session.cdp_client.send.Target.createTarget(params={"url": url, "background": True}),
                timeout=15.0,
            )
        except Exception as exc:
            raise TabScopeError(f"failed to create tab: {exc}") from exc
        target_id = res.get("targetId") if isinstance(res, dict) else None
        if not target_id:
            raise TabScopeError("Target.createTarget returned no targetId")
        return str(target_id)

    async def _wait_target_attached(self, target_id: str) -> None:
        try:
            await asyncio.wait_for(self.session.get_or_create_cdp_session(target_id, focus=False), timeout=5.0)
        except Exception as exc:
            raise TabScopeError(f"new tab did not attach: {exc}") from exc

    async def _prepare_new_target(self, target_id: str, target_url: str) -> None:
        """Finish setting up a freshly created (about:blank) owner tab.

        Tabs are always created blank first: we wait for browser-use's CDP session attach and for the
        traffic capture to have enabled Network on the new page session, and only then navigate to
        ``target_url`` — otherwise the very first Document request races Network.enable and is lost.
        """
        await self._wait_target_attached(target_id)
        if self.network_ready is not None:
            try:
                await self.network_ready(target_id)
            except Exception as exc:
                logger.debug("waiting for traffic capture on new tab failed: %s", exc)
        if target_url and target_url.lower() != "about:blank":
            await self._navigate_target(target_id, target_url)
            await self._enforce_target_policy(target_id)

    async def _create_background_target(self, url: str) -> str:
        target_id = await self._create_target_only(url)
        await self._wait_target_attached(target_id)
        return target_id

    async def _wait_created_target_ready(self, target_id: str, requested_url: str, timeout: float = 15.0) -> dict:
        deadline = time.monotonic() + timeout
        last: dict = {"url": "", "ready": ""}
        while time.monotonic() < deadline:
            try:
                info = await self._doc_info(target_id)
            except TabScopeError:
                await asyncio.sleep(0.04)
                continue
            last = info
            url = info.get("url") or ""
            if requested_url.lower() != "about:blank" and url == "about:blank":
                await asyncio.sleep(0.04)
                continue
            if info.get("ready") == "complete":
                return info
            await asyncio.sleep(0.04)
        return last

    async def _wait_ready_target(self, target_id: str, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                info = await self._doc_info(target_id)
            except TabScopeError:
                await asyncio.sleep(0.08)
                continue
            if info.get("ready") == "complete":
                return
            await asyncio.sleep(0.08)

    # ------------------------------------------------------------------ URL policy

    async def _validate_url(self, url: Any, *, allow_about_blank: bool = True) -> str:
        try:
            return await self._policy.validate_url(url, allow_about_blank=allow_about_blank)
        except UrlBlockedError as exc:
            raise TabScopeError(f"Navigation blocked by URL policy: {exc}") from exc

    async def _abort_target_to_blank(self, target_id: str) -> None:
        try:
            cdp = await self._cdp(target_id)
            try:
                await cdp.cdp_client.send.Page.stopLoading(session_id=cdp.session_id)
            except Exception:
                pass
            await cdp.cdp_client.send.Page.navigate(params={"url": "about:blank"}, session_id=cdp.session_id)
            await asyncio.sleep(0.08)
        except Exception as exc:
            logger.warning("failed to abort blocked tab navigation to about:blank: %s", exc)

    async def _check_target_url(self, target_id: str, url: str | None) -> None:
        """Validate a tab's URL against the navigation policy; abort the tab to about:blank."""
        cleaned = (url or "").strip()
        if not cleaned or cleaned.lower() == "about:blank":
            return
        try:
            scheme = urlparse(cleaned).scheme.lower()
        except ValueError as exc:
            await self._abort_target_to_blank(target_id)
            raise TabScopeError(f"Navigation blocked by URL policy: invalid URL ({exc})") from exc
        if scheme in ("chrome-error", "chrome", "devtools", "chrome-extension"):
            return
        try:
            await self._policy.validate_url(cleaned)
        except UrlBlockedError as exc:
            await self._abort_target_to_blank(target_id)
            raise TabScopeError(f"Navigation blocked by URL policy: {exc}") from exc

    async def _enforce_target_policy(self, target_id: str) -> None:
        try:
            info = await self._doc_info(target_id)
        except TabScopeError as exc:
            # Fail closed: if the document URL cannot be verified, do not serve DOM state/actions.
            await self._abort_target_to_blank(target_id)
            raise TabScopeError(f"cannot verify tab URL policy: {exc}") from exc
        await self._check_target_url(target_id, info.get("url") or "")

    async def _enforce_target_policy_now(self, target_id: str) -> None:
        """Immediately after ``Page.navigate`` returns: check the frame URL via
        ``Page.getFrameTree`` (safe mid-navigation, no JS context required) and abort to
        about:blank if the committed/redirected URL violates the policy. Falls back to the
        regular DOM-based check if the frame tree is unavailable."""
        try:
            cdp = await self._cdp(target_id)
            res = await asyncio.wait_for(
                cdp.cdp_client.send.Page.getFrameTree(session_id=cdp.session_id),
                timeout=5.0,
            )
        except Exception:
            await self._enforce_target_policy(target_id)
            return
        tree = res.get("frameTree") if isinstance(res, dict) else None
        frame = tree.get("frame") if isinstance(tree, dict) else None
        url = frame.get("url") if isinstance(frame, dict) and isinstance(frame.get("url"), str) else ""
        await self._check_target_url(target_id, url)

    async def _navigate_target(self, target_id: str, url: str, timeout: float = 20.0) -> None:
        cdp = await self._cdp(target_id)
        self._blocked_navigations.pop(target_id, None)
        try:
            before = await self._doc_info(target_id)
        except TabScopeError:
            before = {"url": None, "timeOrigin": None, "ready": ""}
        try:
            res = await asyncio.wait_for(
                cdp.cdp_client.send.Page.navigate(params={"url": url}, session_id=cdp.session_id),
                timeout=timeout,
            )
        except asyncio.TimeoutError as exc:
            raise TabScopeError(f"navigation to {url} timed out") from exc
        except Exception as exc:
            raise TabScopeError(f"Navigation failed: {exc}") from exc
        if isinstance(res, dict) and res.get("errorText"):
            raise TabScopeError(f"Navigation failed: {res['errorText']}")
        blocked = self.take_blocked_navigation(target_id)
        if blocked is not None:
            await self._abort_target_to_blank(target_id)
            raise TabScopeError(
                f"Navigation blocked by URL policy: {blocked.get('reason')} (blocked request {blocked.get('url')})"
            )
        # Enforce the URL policy immediately after Page.navigate returns (before waiting for
        # load completion): a redirect to metadata/private space is aborted right away instead
        # of only at the next capture/get_state.
        await self._enforce_target_policy_now(target_id)
        loader_id = res.get("loaderId") if isinstance(res, dict) else None
        if not loader_id:
            # Same-document navigation (fragment/history API): already committed.
            await asyncio.sleep(0.05)
            return
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            blocked = self.take_blocked_navigation(target_id)
            if blocked is not None:
                await self._abort_target_to_blank(target_id)
                raise TabScopeError(
                    f"Navigation blocked by URL policy: {blocked.get('reason')} (blocked request {blocked.get('url')})"
                )
            try:
                info = await self._doc_info(target_id)
            except TabScopeError:
                await asyncio.sleep(0.05)
                continue
            changed = (info.get("timeOrigin") != before.get("timeOrigin")) or (info.get("url") != before.get("url"))
            blank_ok = url.lower() == "about:blank" and info.get("url") == "about:blank"
            if (changed or blank_ok) and info.get("ready") == "complete":
                blocked = self.take_blocked_navigation(target_id)
                if blocked is not None:
                    await self._abort_target_to_blank(target_id)
                    raise TabScopeError(
                        f"Navigation blocked by URL policy: {blocked.get('reason')} (blocked request {blocked.get('url')})"
                    )
                await asyncio.sleep(0.05)
                return
            await asyncio.sleep(0.05)
        blocked = self.take_blocked_navigation(target_id)
        if blocked is not None:
            await self._abort_target_to_blank(target_id)
            raise TabScopeError(
                f"Navigation blocked by URL policy: {blocked.get('reason')} (blocked request {blocked.get('url')})"
            )
        logger.debug("navigate ready wait timed out for %s (%s)", url, target_id[-6:])

    async def _wait_after_submit_target(self, target_id: str, before_url: str | None) -> None:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            await asyncio.sleep(0.08)
            try:
                info = await self._doc_info(target_id)
            except TabScopeError:
                continue
            if before_url is not None and info.get("url") != before_url:
                await self._wait_ready_target(target_id, timeout=5.0)
                return

    # ------------------------------------------------------------------ snapshots

    def _bump_version(self, target_id: str) -> int:
        version = self._versions.get(target_id, 0) + 1
        self._versions[target_id] = version
        return version

    def _invalidate_snapshot(self, target_id: str) -> None:
        if self._snapshots.pop(target_id, None) is not None:
            self._bump_version(target_id)

    async def capture(self, target_id: str) -> TabSnapshot:
        """Extract DOM state for a specific tab without changing focus or global caches."""
        info = await self._doc_info(target_id)
        url = info.get("url") or ""
        title = info.get("title") or ""
        # Enforce URL policy before extracting/returning any DOM for this tab.
        await self._check_target_url(target_id, url)
        selector_map: dict[int, Any] = {}
        elements: list[dict] = []
        state_text = ""
        if url and urlparse(url).scheme.lower() in ("http", "https"):
            from browser_use.dom.serializer.serializer import DOMTreeSerializer
            from browser_use.dom.service import DomService

            try:
                dom_service = DomService(
                    self.session,
                    logger=self.session.logger,
                    cross_origin_iframes=False,
                    paint_order_filtering=True,
                    max_iframes=100,
                    max_iframe_depth=5,
                )
                tree, _timing = await asyncio.wait_for(
                    dom_service.get_dom_tree(target_id=target_id), timeout=60.0
                )
                serialized, _ser_timing = DOMTreeSerializer(
                    tree, None, paint_order_filtering=True, session_id=str(self.session.id)
                ).serialize_accessible_elements()
                state_text = compact_state_text(serialized.llm_representation() or "")
                selector_map = dict(serialized.selector_map or {})
            except asyncio.TimeoutError as exc:
                raise TabScopeError("timed out capturing tab DOM state") from exc
            except Exception as exc:
                raise TabScopeError(f"failed to capture tab DOM state: {exc}") from exc
            for idx, node in sorted(selector_map.items(), key=lambda kv: kv[0]):
                try:
                    elements.append(element_dict(int(idx), node))
                except Exception:
                    pass
        if not state_text.strip():
            state_text = "Empty DOM tree (you might have to wait for the page to load)"
        version = self._bump_version(target_id)
        snap = TabSnapshot(
            target_id=target_id,
            version=version,
            url=url,
            title=title,
            state_text=state_text,
            elements=elements,
            selector_map=selector_map,
            doc_url=url,
            doc_time_origin=info.get("timeOrigin"),
        )
        self._snapshots[target_id] = snap
        return snap

    async def _prepare_index(self, target_id: str, index: int, state_version: int | None) -> tuple[TabSnapshot, Any]:
        snap = self._snapshots.get(target_id)
        if state_version is not None:
            if snap is None:
                raise TabScopeError(
                    f"stale state: no cached state for this tab (state_version {state_version}); "
                    "call get_state to refresh"
                )
            if snap.version != state_version:
                raise TabScopeError(
                    f"stale state: state_version {state_version} does not match current state_version "
                    f"{snap.version}; call get_state to refresh"
                )
            try:
                info = await self._doc_info(target_id)
            except TabScopeError as exc:
                self._invalidate_snapshot(target_id)
                raise TabScopeError(f"stale state: {exc}; call get_state to refresh") from exc
            if (info.get("url") or "") != snap.doc_url or info.get("timeOrigin") != snap.doc_time_origin:
                self._invalidate_snapshot(target_id)
                raise TabScopeError(
                    f"stale state: page changed since state_version {state_version} "
                    f"(now at {info.get('url') or 'about:blank'}); call get_state to refresh"
                )
            await self._check_target_url(target_id, info.get("url") or "")
        else:
            valid = False
            if snap is not None:
                try:
                    info = await self._doc_info(target_id)
                    valid = (info.get("url") or "") == snap.doc_url and info.get("timeOrigin") == snap.doc_time_origin
                    if valid:
                        await self._check_target_url(target_id, info.get("url") or "")
                except TabScopeError as exc:
                    if "URL policy" in str(exc):
                        raise
                    valid = False
            if not valid:
                if snap is not None:
                    self._invalidate_snapshot(target_id)
                snap = await self.capture(target_id)
        node = snap.selector_map.get(index)
        if node is None:
            raise TabScopeError(
                f"element index {index} not found in this tab's state "
                f"(available: {sorted(snap.selector_map)[:25]}); call get_state first"
            )
        return snap, node

    # ------------------------------------------------------------------ node helpers

    async def _node_session(self, node: Any) -> Any:
        try:
            return await asyncio.wait_for(self.session.cdp_client_for_node(node), timeout=8.0)
        except Exception as exc:
            raise TabScopeError(f"could not resolve element session: {exc}") from exc

    async def _node_object(self, node: Any) -> tuple[Any, str]:
        cdp = await self._node_session(node)
        try:
            res = await asyncio.wait_for(
                cdp.cdp_client.send.DOM.resolveNode(
                    params={"backendNodeId": node.backend_node_id}, session_id=cdp.session_id
                ),
                timeout=10.0,
            )
        except Exception as exc:
            raise TabScopeError(f"element is no longer available (page changed?); call get_state: {exc}") from exc
        object_id = (res.get("object") or {}).get("objectId")
        if not object_id:
            raise TabScopeError("element is no longer available (page changed?); call get_state")
        return cdp, object_id

    async def _call_on_node(
        self, node: Any, function_declaration: str, arguments: list | None = None, timeout: float = 15.0
    ) -> tuple[Any, Any]:
        cdp, object_id = await self._node_object(node)
        params: dict[str, Any] = {
            "objectId": object_id,
            "functionDeclaration": function_declaration,
            "returnByValue": True,
        }
        if arguments:
            params["arguments"] = arguments
        try:
            res = await asyncio.wait_for(
                cdp.cdp_client.send.Runtime.callFunctionOn(params=params, session_id=cdp.session_id),
                timeout=timeout,
            )
        except asyncio.TimeoutError as exc:
            raise TabScopeError("element operation timed out") from exc
        except Exception as exc:
            raise TabScopeError(str(exc) or type(exc).__name__) from exc
        if res.get("exceptionDetails"):
            details = res["exceptionDetails"]
            exc_info = details.get("exception") or {}
            text = exc_info.get("description") or details.get("text") or "element operation failed"
            raise TabScopeError(f"JavaScript error: {text}")
        return cdp, (res.get("result") or {}).get("value")

    async def _node_center(self, node: Any) -> tuple[Any, float, float]:
        cdp, value = await self._call_on_node(node, _CENTER_JS)
        if not isinstance(value, dict) or "x" not in value or "y" not in value:
            raise TabScopeError("element has no layout box")
        return cdp, float(value["x"]), float(value["y"])

    async def _mouse_click(self, cdp: Any, x: float, y: float) -> None:
        send = cdp.cdp_client.send.Input.dispatchMouseEvent
        sid = cdp.session_id
        try:
            await send(params={"type": "mouseMoved", "x": x, "y": y}, session_id=sid)
            await send(
                params={"type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1},
                session_id=sid,
            )
            await send(
                params={"type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1},
                session_id=sid,
            )
        except Exception as exc:
            raise TabScopeError(f"click failed: {exc}") from exc

    async def _key_event(
        self, cdp: Any, event_type: str, key: str, modifiers: int = 0, text: str | None = None
    ) -> None:
        from browser_use.actor.utils import get_key_info

        code, vk = get_key_info(key)
        params: dict[str, Any] = {"type": event_type, "key": key, "code": code}
        if modifiers:
            params["modifiers"] = modifiers
        if vk is not None:
            params["windowsVirtualKeyCode"] = vk
        if text is not None:
            params["text"] = text
        try:
            await cdp.cdp_client.send.Input.dispatchKeyEvent(params=params, session_id=cdp.session_id)
        except Exception as exc:
            raise TabScopeError(f"key dispatch failed: {exc}") from exc

    async def _press_keys(self, cdp: Any, keys: str) -> None:
        mods, main_key = _parse_key_combo(keys.strip())
        if mods:
            mask = 0
            for mod in mods:
                mask |= _MODIFIER_MAP.get(mod, 0)
            for mod in mods:
                await self._key_event(cdp, "keyDown", mod)
            await self._key_event(cdp, "keyDown", main_key, mask)
            await self._key_event(cdp, "keyUp", main_key, mask)
            for mod in reversed(mods):
                await self._key_event(cdp, "keyUp", mod)
            return
        normalized = _KEY_ALIASES.get(main_key.strip().lower(), main_key)
        if normalized in _SPECIAL_KEYS:
            await self._key_event(cdp, "keyDown", normalized)
            if normalized == "Enter":
                try:
                    await cdp.cdp_client.send.Input.dispatchKeyEvent(
                        params={"type": "char", "text": "\r", "key": "Enter"}, session_id=cdp.session_id
                    )
                except Exception:
                    pass
            await self._key_event(cdp, "keyUp", normalized)
        else:
            for ch in normalized:
                await self._key_event(cdp, "keyDown", ch, text=ch)
                await self._key_event(cdp, "keyUp", ch)

    def _describe_node(self, node: Any, index: int) -> str:
        try:
            tag = (node.tag_name or "element").lower()
        except Exception:
            tag = "element"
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
        if text:
            return f'{tag} "{text[:40]}"'
        return f"{tag} (index {index})"

    # ------------------------------------------------------------------ tabs list

    async def tabs_list(
        self, owner: str | None = None, tab_handle: str | None = None
    ) -> list[dict]:
        try:
            cached = await self.session.get_tabs()
        except Exception as exc:
            logger.debug("get_tabs failed in tab scope: %s", exc)
            cached = []
        infos = await self._page_target_infos()
        focus = self.session.agent_focus_target_id
        out: list[dict] = []
        for tab in cached:
            if tab.target_id not in infos:
                continue
            info = infos.get(tab.target_id) or {}
            out.append(
                {
                    "url": info.get("url") or tab.url or "",
                    "title": info.get("title") or tab.title or "",
                    "active": tab.target_id == focus,
                    "tab_id": tab.target_id,
                }
            )
        seen = {t["tab_id"] for t in out}
        for target_id, info in infos.items():
            if target_id in seen:
                continue
            out.append(
                {
                    "url": info.get("url") or "",
                    "title": info.get("title") or "",
                    "active": target_id == focus,
                    "tab_id": target_id,
                }
            )
        if owner:
            visible = self._visible_target_ids(owner, tab_handle)
            out = [t for t in out if t["tab_id"] in visible]
        return out

    # ------------------------------------------------------------------ public API: state

    @staticmethod
    def _public_elements(elements: list[dict]) -> tuple[list[dict], dict[str, Any]]:
        """Cap element list in responses; full list stays in the snapshot selector_map."""
        kept, total, truncated = compact_elements(elements)
        meta: dict[str, Any] = {"elements": kept}
        if truncated:
            meta["elements_total"] = total
            meta["elements_truncated"] = True
        return kept, meta

    async def _current_snapshot(self, target_id: str) -> TabSnapshot:
        """Reuse the cached snapshot while the live document is unchanged; else recapture."""
        snap = self._snapshots.get(target_id)
        if snap is not None:
            try:
                info = await self._doc_info(target_id)
            except TabScopeError:
                info = None
            if (
                info is not None
                and (info.get("url") or "") == snap.doc_url
                and info.get("timeOrigin") == snap.doc_time_origin
            ):
                return snap
            self._invalidate_snapshot(target_id)
        return await self.capture(target_id)

    async def state(self, owner: str, tab_handle: str | None = None) -> dict:
        binding, _created = await self.ensure_binding(owner, tab_handle or None)
        snap = await self.capture(binding.target_id)
        _kept, element_meta = self._public_elements(snap.elements)
        return {
            "url": snap.url,
            "title": snap.title,
            "tabs": await self.tabs_list(owner, binding.tab_handle),
            "state_text": snap.state_text,
            "state_version": snap.version,
            "tab_id": binding.target_id,
            "owner": owner,
            "tab_handle": binding.tab_handle,
            **element_meta,
        }

    async def resolve_screencast_target(self, params: dict) -> tuple[str, bool]:
        """Return ``(target_id, pinned)`` for screencast_start owner/tab_id params."""
        tab_id = params.get("tab_id")
        owner = params.get("owner")
        if tab_id not in (None, ""):
            if not isinstance(tab_id, str):
                raise TabScopeError("'tab_id' must be a string")
            infos = await self._page_target_infos()
            if tab_id not in infos:
                raise TabScopeError(f"tab_id {tab_id} not found")
            if owner not in (None, ""):
                if not isinstance(owner, str):
                    raise TabScopeError("'owner' must be a string")
                tab_handle = params.get("tab_handle") or None
                if tab_handle is not None and not isinstance(tab_handle, str):
                    raise TabScopeError("'tab_handle' must be a string")
                if not self._target_accessible(owner, tab_id, tab_handle):
                    raise TabScopeError("tab target is not owned by or shared with this owner")
            return tab_id, True
        if owner not in (None, ""):
            if not isinstance(owner, str):
                raise TabScopeError("'owner' must be a string")
            tab_handle = params.get("tab_handle") or None
            if tab_handle is not None and not isinstance(tab_handle, str):
                raise TabScopeError("'tab_handle' must be a string")
            binding, _created = await self.ensure_binding(owner, tab_handle)
            return binding.target_id, True
        active = self.session.agent_focus_target_id
        if not active:
            raise TabScopeError("no active page target for screencast")
        return active, False

    # ------------------------------------------------------------------ public API: act

    async def _with_state(
        self,
        binding: Binding,
        owner: str,
        message: str,
        *,
        with_state: bool = True,
        extra: dict[str, Any] | None = None,
    ) -> dict:
        result: dict[str, Any] = {
            "ok": True,
            "message": message,
            "owner": owner,
            "tab_handle": binding.tab_handle,
            "tab_id": binding.target_id,
        }
        if with_state:
            snap = await self.capture(binding.target_id)
            _kept, element_meta = self._public_elements(snap.elements)
            result.update(
                {
                    "url": snap.url,
                    "title": snap.title,
                    "tabs": await self.tabs_list(owner, binding.tab_handle),
                    "state_text": snap.state_text,
                    "state_version": snap.version,
                    **element_meta,
                }
            )
        else:
            # Fail closed: _doc_info errors or URL policy violations abort the tab and raise.
            info = await self._doc_info(binding.target_id)
            url, title = info.get("url") or "", info.get("title") or ""
            await self._check_target_url(binding.target_id, url)
            result.update(
                {"url": url, "title": title, "tabs": await self.tabs_list(owner, binding.tab_handle)}
            )
        if extra:
            result.update(extra)
        return result

    async def act(
        self,
        owner: str,
        params: dict,
        *,
        secret_name: str | None = None,
        secret_value: str | None = None,
    ) -> dict:
        action = params.get("action")
        if not isinstance(action, str) or not action:
            raise TabScopeError("act requires an 'action' string")
        if not isinstance(owner, str) or not owner:
            raise TabScopeError("'owner' must be a non-empty string")
        tab_handle = params.get("tab_handle")
        if tab_handle is not None and not isinstance(tab_handle, str):
            raise TabScopeError("'tab_handle' must be a string")
        tab_handle = tab_handle or None
        state_version = params.get("state_version")
        if state_version is not None:
            if isinstance(state_version, bool) or not isinstance(state_version, int):
                raise TabScopeError("'state_version' must be an integer")
        index: int | None = None
        if action in ("click", "type", "select_option", "hover", "upload_file", "download", "close_tab", "switch_tab"):
            raw_index_key = "tab_index" if action == "close_tab" else "index"
            raw_index = params.get(raw_index_key)
            if raw_index is not None and action not in ("hover",) and not (action == "download" and raw_index is None):
                if action == "download":
                    if isinstance(raw_index, bool) or not isinstance(raw_index, (int, float)):
                        raise TabScopeError("download 'index' must be an integer")
                    index = int(raw_index)
                elif action == "close_tab":
                    if isinstance(raw_index, bool) or not isinstance(raw_index, (int, float)) or (
                        isinstance(raw_index, float) and not raw_index.is_integer()
                    ):
                        raise TabScopeError("close_tab 'tab_index' must be an integer")
                    index = int(raw_index)
                else:
                    if isinstance(raw_index, bool) or not isinstance(raw_index, (int, float)) or (
                        isinstance(raw_index, float) and not raw_index.is_integer()
                    ):
                        raise TabScopeError(f"{action} 'index' must be an integer, got {raw_index!r}")
                    index = int(raw_index)

        # ---------------- actions that do not need a (new) binding ----------------

        if action == "tabs":
            binding = await self.find_binding(owner, tab_handle)
            tabs = await self.tabs_list(owner, tab_handle)
            result: dict[str, Any] = {
                "ok": True,
                "message": f"{len(tabs)} tab(s) open",
                "url": "",
                "title": "",
                "tabs": tabs,
                "bindings": await self.bindings(owner, tab_handle),
                "owner": owner,
                "tab_handle": tab_handle,
            }
            if binding is not None:
                result["tab_id"] = binding.target_id
                info = next((t for t in tabs if t["tab_id"] == binding.target_id), None)
                if info:
                    result["url"], result["title"] = info["url"], info["title"]
            else:
                result["tab_id"] = None
            return result

        if action == "close_tab":
            return await self._act_close_tab(owner, tab_handle, index)

        if action == "share_tab":
            return await self._act_share_tab(owner, tab_handle, params)

        # ---------------- actions bound to a tab ----------------

        if action == "navigate":
            raw_url = params.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                raise TabScopeError("navigate requires a non-empty 'url'")
            target_url = await self._validate_url(raw_url, allow_about_blank=True)
            binding, created = await self.ensure_binding(owner, tab_handle, create_url=target_url)
            if not created:
                await self._navigate_target(binding.target_id, target_url)
                await self._enforce_target_policy(binding.target_id)
            return await self._with_state(binding, owner, f"Navigated to {target_url}")

        if action == "new_tab":
            raw_url = params.get("url")
            if raw_url is not None and not isinstance(raw_url, str):
                raise TabScopeError("new_tab 'url' must be a string")
            target_url = (
                await self._validate_url(raw_url, allow_about_blank=True)
                if (isinstance(raw_url, str) and raw_url.strip())
                else "about:blank"
            )
            binding = await self.find_binding(owner, tab_handle)
            if binding is None:
                binding, _created = await self.ensure_binding(owner, tab_handle, create_url=target_url)
            else:
                await self._act_new_tab(binding, target_url)
            return await self._with_state(binding, owner, f"Opened new tab: {target_url}")

        binding, _created = await self.ensure_binding(owner, tab_handle)
        tid = binding.target_id

        if action == "get_state":
            return await self._with_state(binding, owner, "Got page state")

        if action == "find_elements":
            try:
                text_q, tag_q, limit = parse_find_query(params)
            except ValueError as exc:
                raise TabScopeError(str(exc)) from exc
            snap = await self._current_snapshot(tid)
            matches, total, truncated = find_matching_elements(
                snap.elements, text=text_q, tag=tag_q, limit=limit
            )
            message = f"Found {total} matching element(s)"
            if truncated:
                message += (
                    f" (showing {len(matches)}; narrow text/tag or raise limit up to {MAX_FIND_LIMIT})"
                )
            return {
                "ok": True,
                "message": message,
                "url": snap.url,
                "title": snap.title,
                "tabs": await self.tabs_list(owner, binding.tab_handle),
                "elements": matches,
                "total_matches": total,
                "truncated": truncated,
                "state_version": snap.version,
                "owner": owner,
                "tab_handle": binding.tab_handle,
                "tab_id": binding.target_id,
            }

        if action == "click":
            if index is None:
                raise TabScopeError("click requires integer 'index'")
            snap, node = await self._prepare_index(tid, index, state_version)
            cdp, cx, cy = await self._node_center(node)
            await self._mouse_click(cdp, cx, cy)
            await asyncio.sleep(0.06)
            await self._enforce_target_policy(tid)
            return await self._with_state(binding, owner, f"Clicked {self._describe_node(node, index)}")

        if action == "type":
            if index is None:
                raise TabScopeError("type requires integer 'index'")
            if index == 0:
                raise TabScopeError("type with owner requires an element index (index 0 is not supported in owner mode)")
            value = secret_value if secret_value is not None else params.get("text", "")
            if value is None:
                value = ""
            if not isinstance(value, str):
                raise TabScopeError("type 'text' must be a string")
            submit = bool(params.get("submit", False))
            snap, node = await self._prepare_index(tid, index, state_version)
            cdp = await self._node_session(node)
            try:
                before_url = (await self._doc_info(tid)).get("url")
            except TabScopeError:
                before_url = None
            await self._call_on_node(node, _FOCUS_SELECT_JS)
            try:
                if value:
                    await cdp.cdp_client.send.Input.insertText(params={"text": value}, session_id=cdp.session_id)
                else:
                    await self._press_keys(cdp, "Backspace")
            except TabScopeError:
                raise
            except Exception as exc:
                raise TabScopeError(f"typing failed: {exc}") from exc
            if secret_value is not None:
                message = f"已填入密钥 {secret_name}"
            elif value:
                message = f"Typed '{value}'"
            else:
                message = f"Cleared element {index}"
            if submit:
                await self._press_keys(cdp, "Enter")
                message += "; pressed Enter"
                await self._wait_after_submit_target(tid, before_url)
            await asyncio.sleep(0.04)
            await self._enforce_target_policy(tid)
            return await self._with_state(binding, owner, message)

        if action == "select_option":
            if index is None:
                raise TabScopeError("select_option requires integer 'index'")
            values = params.get("values")
            if values is None and "value" in params:
                values = params.get("value")
            if isinstance(values, str):
                values = [values]
            if not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values):
                raise TabScopeError("select_option requires 'values' (list of strings) or 'value' (string)")
            snap, node = await self._prepare_index(tid, index, state_version)
            _cdp, value = await self._call_on_node(node, _SELECT_OPTION_JS, arguments=[{"value": list(values)}])
            if not isinstance(value, dict) or not value.get("ok"):
                error = value.get("error") if isinstance(value, dict) else None
                raise TabScopeError(str(error or "select_option failed"))
            labels = value.get("labels") or value.get("selected") or []
            await self._enforce_target_policy(tid)
            return await self._with_state(binding, owner, f"Selected option(s): {', '.join(str(x) for x in labels)}")

        if action == "hover":
            if params.get("index") is not None:
                raw_index = params.get("index")
                if isinstance(raw_index, bool) or not isinstance(raw_index, (int, float)) or (
                    isinstance(raw_index, float) and not raw_index.is_integer()
                ):
                    raise TabScopeError(f"hover 'index' must be an integer, got {raw_index!r}")
                snap, node = await self._prepare_index(tid, int(raw_index), state_version)
                cdp, cx, cy = await self._node_center(node)
            else:
                if params.get("x") is None or params.get("y") is None:
                    raise TabScopeError("hover requires 'index' or both 'x' and 'y'")
                try:
                    cx, cy = float(params["x"]), float(params["y"])
                except (TypeError, ValueError) as exc:
                    raise TabScopeError("hover requires numeric 'x' and 'y'") from exc
                cdp = await self._cdp(tid)
            try:
                await cdp.cdp_client.send.Input.dispatchMouseEvent(
                    params={"type": "mouseMoved", "x": cx, "y": cy}, session_id=cdp.session_id
                )
            except Exception as exc:
                raise TabScopeError(f"hover failed: {exc}") from exc
            await self._enforce_target_policy(tid)
            return await self._with_state(binding, owner, f"Hovered at ({cx:.0f}, {cy:.0f})")

        if action == "press_key":
            key = params.get("key")
            if not isinstance(key, str) or not key.strip():
                raise TabScopeError("press_key requires a non-empty 'key'")
            cdp = await self._cdp(tid)
            try:
                before_url = (await self._doc_info(tid)).get("url")
            except TabScopeError:
                before_url = None
            await self._press_keys(cdp, key)
            if _KEY_ALIASES.get(key.strip().lower(), key.strip()) == "Enter":
                await self._wait_after_submit_target(tid, before_url)
            await asyncio.sleep(0.05)
            await self._enforce_target_policy(tid)
            return await self._with_state(binding, owner, f"Sent keys: {key.strip()}")

        if action == "upload_file":
            if index is None:
                raise TabScopeError("upload_file requires integer 'index'")
            file_paths = params.get("file_paths")
            if file_paths is None and isinstance(params.get("file_path"), str):
                file_paths = [params["file_path"]]
            if not isinstance(file_paths, list) or not file_paths:
                raise TabScopeError("upload_file requires a non-empty 'file_paths' list")
            try:
                resolved = validate_upload_paths(file_paths, self.upload_root)
            except ValueError as exc:
                raise TabScopeError(str(exc)) from exc
            snap, node = await self._prepare_index(tid, index, state_version)
            cdp = await self._node_session(node)
            try:
                await asyncio.wait_for(
                    cdp.cdp_client.send.DOM.setFileInputFiles(
                        params={"files": resolved, "backendNodeId": node.backend_node_id},
                        session_id=cdp.session_id,
                    ),
                    timeout=15.0,
                )
            except asyncio.TimeoutError as exc:
                raise TabScopeError("upload_file timed out") from exc
            except Exception as exc:
                raise TabScopeError(str(exc) or type(exc).__name__) from exc
            self._record_uploaded_files(resolved)
            names = ", ".join(Path(p).name for p in resolved)
            return await self._with_state(
                binding, owner, f"Uploaded {len(resolved)} file(s) to element {index}: {names}"
            )

        if action == "evaluate_js":
            script = params.get("script")
            if not isinstance(script, str) or not script.strip():
                raise TabScopeError("evaluate_js requires a non-empty 'script'")
            cdp = await self._cdp(tid)
            value = await self._eval_cdp(cdp, script, await_promise=True)
            try:
                text = json.dumps(value, ensure_ascii=False)
            except (TypeError, ValueError):
                text = json.dumps(str(value), ensure_ascii=False)
            if len(text) > MAX_EVAL_CHARS:
                text = text[:MAX_EVAL_CHARS]
            await self._enforce_target_policy(tid)
            return await self._with_state(binding, owner, text, extra={"sensitive": True})

        if action == "evaluate_js_raw":
            script = params.get("script")
            if not isinstance(script, str) or not script.strip():
                raise TabScopeError("evaluate_js_raw requires a non-empty 'script'")
            try:
                max_chars = int(params.get("max_chars", MAX_RAW_EVAL_CHARS))
            except (TypeError, ValueError) as exc:
                raise TabScopeError("evaluate_js_raw 'max_chars' must be an integer") from exc
            max_chars = max(1, min(max_chars, 32 * 1024 * 1024))
            timeout = 30.0
            if params.get("timeout_ms") is not None:
                try:
                    timeout = max(0.05, min(float(params["timeout_ms"]) / 1000.0, 300.0))
                except (TypeError, ValueError) as exc:
                    raise TabScopeError("evaluate_js_raw 'timeout_ms' must be a number") from exc
            cdp = await self._cdp(tid)
            value = await self._eval_cdp(cdp, script, await_promise=True, timeout=timeout)
            if isinstance(value, str):
                text = value
            else:
                try:
                    text = json.dumps(value, ensure_ascii=False)
                except (TypeError, ValueError):
                    text = json.dumps(str(value), ensure_ascii=False)
            if len(text) > max_chars:
                text = text[:max_chars]
            await self._enforce_target_policy(tid)
            return await self._with_state(
                binding,
                owner,
                text,
                with_state=False,
                extra={"sensitive": True, "evaluate_raw": True},
            )

        if action == "extract":
            selector = params.get("selector")
            if not isinstance(selector, str) or not selector.strip():
                raise TabScopeError("extract requires a non-empty CSS 'selector'")
            attribute = params.get("attribute")
            if attribute is not None and not isinstance(attribute, str):
                raise TabScopeError("extract 'attribute' must be a string")
            raw_limit = params.get("limit", 50)
            try:
                lim = int(50 if raw_limit is None else raw_limit)
            except (TypeError, ValueError) as exc:
                raise TabScopeError(f"extract 'limit' must be an integer, got {raw_limit!r}") from exc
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
            cdp = await self._cdp(tid)
            value = await self._eval_cdp(cdp, script, await_promise=False)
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
            return await self._with_state(binding, owner, text)

        if action == "click_xy":
            if params.get("x") is None or params.get("y") is None:
                raise TabScopeError("click_xy requires 'x' and 'y'")
            if isinstance(params.get("x"), bool) or isinstance(params.get("y"), bool):
                raise TabScopeError("click_xy requires numeric 'x' and 'y'")
            try:
                fx, fy = float(params["x"]), float(params["y"])
            except (TypeError, ValueError) as exc:
                raise TabScopeError("click_xy requires numeric 'x' and 'y'") from exc
            cdp = await self._cdp(tid)
            await self._mouse_click(cdp, fx, fy)
            await asyncio.sleep(0.05)
            await self._enforce_target_policy(tid)
            return await self._with_state(binding, owner, f"Clicked at ({fx:.0f}, {fy:.0f})")

        if action == "scroll":
            direction = str(params.get("direction", "down") or "down").strip().lower()
            if direction not in ("up", "down"):
                raise TabScopeError(f"scroll direction must be 'up' or 'down', got {direction!r}")
            try:
                pixels = float(600 if params.get("amount") is None else params.get("amount"))
            except (TypeError, ValueError) as exc:
                raise TabScopeError(f"scroll amount must be a number, got {params.get('amount')!r}") from exc
            if pixels <= 0:
                raise TabScopeError("scroll amount must be > 0")
            dy = int(round(pixels)) if direction == "down" else -int(round(pixels))
            cdp = await self._cdp(tid)
            await self._eval_cdp(
                cdp,
                "(() => { window.scrollBy({top: %d, left: 0, behavior: 'instant'}); return window.scrollY; })()" % dy,
                await_promise=False,
            )
            return await self._with_state(binding, owner, f"Scrolled {direction} {abs(dy)}px")

        if action == "back":
            message = await self._history(tid, "back")
            return await self._with_state(binding, owner, message)

        if action == "forward":
            message = await self._history(tid, "forward")
            return await self._with_state(binding, owner, message)

        if action == "wait":
            seconds = params.get("seconds", 1.0)
            if isinstance(seconds, bool):
                raise TabScopeError("wait 'seconds' must be a number")
            try:
                seconds = float(seconds)
            except (TypeError, ValueError) as exc:
                raise TabScopeError(f"wait 'seconds' must be a number, got {seconds!r}") from exc
            if seconds < 0:
                raise TabScopeError("wait 'seconds' must be >= 0")
            seconds = min(seconds, 300.0)
            await asyncio.sleep(seconds)
            return await self._with_state(binding, owner, f"Waited {seconds:g}s")

        if action == "screenshot":
            path = await self.screenshot(tid, full_page=bool(params.get("full_page", False)))
            return await self._with_state(
                binding, owner, f"Screenshot saved to {path}", extra={"screenshot_path": path}
            )

        if action == "switch_tab":
            if index is None:
                raise TabScopeError("switch_tab requires integer 'index'")
            # Index resolves only against the tabs visible to this owner (own bindings +
            # explicitly shared tab_handle), never the global tab list of every owner.
            tabs = await self.tabs_list(owner, tab_handle or binding.tab_handle)
            if not tabs:
                raise TabScopeError("no tabs available")
            if index < 0 or index >= len(tabs):
                raise TabScopeError(
                    f"tab index {index} out of range for this owner's tabs (0..{len(tabs) - 1})"
                )
            target_id = tabs[index]["tab_id"]
            if not self._target_accessible(owner, target_id, tab_handle or binding.tab_handle):
                raise TabScopeError("switch_tab target is not owned by or shared with this owner")
            if binding.key.startswith("handle:") and (
                binding.owner != owner or bool(binding.shared_owners)
            ):
                # Never rewrite the global target_id of a shared tab_handle: other shared owners
                # would silently be redirected to a different tab.
                raise TabScopeError(
                    "switch_tab cannot retarget a shared tab_handle binding; each owner keeps its own tab"
                )
            binding.target_id = target_id
            self._record_owner_target(binding.owner or owner, target_id)
            for extra_owner in binding.shared_owners:
                self._record_owner_target(extra_owner, target_id)
            await self._enforce_target_policy(binding.target_id)
            return await self._with_state(binding, owner, f"Switched to tab {index}")

        if action == "download":
            path, message = await self._act_download(binding, params, state_version)
            return await self._with_state(binding, owner, message, extra={"file_path": path})

        raise TabScopeError(f"unknown action: {action}")

    # ------------------------------------------------------------------ individual owner actions

    async def _act_share_tab(
        self, owner: str, tab_handle: str | None, params: dict
    ) -> dict:
        """Creator-only explicit grant of a ``tab_handle`` binding to other owners."""
        if not tab_handle:
            raise TabScopeError("share_tab requires 'tab_handle'")
        key = self.binding_key(owner, tab_handle)
        infos = await self._page_target_infos()
        binding = self._bindings.get(key)
        if binding is None or binding.target_id not in infos:
            if binding is not None:
                self._drop_binding(key)
            raise TabScopeError(
                f"tab_handle '{tab_handle}' is not bound to a live owner tab; navigate with it first"
            )
        if binding.owner != owner:
            raise TabScopeError("only the creator of a tab_handle may share it")
        raw = params.get("share_with")
        if isinstance(raw, str):
            raw = [raw]
        if (
            not isinstance(raw, list)
            or not raw
            or not all(isinstance(item, str) and item.strip() for item in raw)
        ):
            raise TabScopeError(
                "share_tab requires 'share_with' (owner id string or non-empty list of owner ids)"
            )
        granted: list[str] = []
        for item in raw:
            target_owner = item.strip()
            if not target_owner or target_owner == owner:
                continue
            if target_owner not in binding.shared_owners:
                binding.shared_owners.add(target_owner)
                granted.append(target_owner)
            self._record_owner_target(target_owner, binding.target_id)
        return {
            "ok": True,
            "message": (
                f"Shared tab_handle '{tab_handle}' with {', '.join(granted)}"
                if granted
                else f"tab_handle '{tab_handle}' shared_with unchanged"
            ),
            "owner": owner,
            "tab_handle": tab_handle,
            "tab_id": binding.target_id,
            "shared_with": sorted(binding.shared_owners),
            "tabs": await self.tabs_list(owner, tab_handle),
        }

    async def _act_new_tab(self, binding: Binding, target_url: str) -> None:
        infos = await self._page_target_infos()
        if len(infos) >= self.max_tabs:
            raise TabScopeError(f"max_tabs limit reached ({self.max_tabs}); cannot open another tab")
        old_target = binding.target_id
        target_id = await self._create_target_only("about:blank")
        binding.target_id = target_id  # rebind immediately so traffic from the new tab is attributed
        self._record_owner_target(binding.owner, target_id)
        for extra_owner in binding.shared_owners:
            self._record_owner_target(extra_owner, target_id)
        try:
            await self._prepare_new_target(target_id, target_url)
        except Exception:
            binding.target_id = old_target
            try:
                await self.session.cdp_client.send.Target.closeTarget(params={"targetId": target_id})
            except Exception:
                pass
            raise

    async def _act_close_tab(self, owner: str, tab_handle: str | None, tab_index: int | None) -> dict:
        binding = await self.find_binding(owner, tab_handle)
        infos = await self._page_target_infos()
        target_id: str | None = None
        if tab_index is not None:
            # Owner-scoped index: only tabs owned by / shared with this owner are addressable.
            tabs = await self.tabs_list(owner, tab_handle)
            if tab_index < 0 or tab_index >= len(tabs):
                raise TabScopeError(
                    f"tab index {tab_index} out of range for this owner's tabs (0..{len(tabs) - 1})"
                )
            target_id = tabs[tab_index]["tab_id"]
            if not self._target_accessible(owner, target_id, tab_handle):
                raise TabScopeError("close_tab target is not owned by or shared with this owner")
        elif binding is not None and binding.target_id in infos:
            target_id = binding.target_id
        if target_id is not None and target_id in infos and not self._target_accessible(
            owner, target_id, tab_handle
        ):
            raise TabScopeError("close_tab target is not owned by or shared with this owner")
        if target_id is None or target_id not in infos:
            if binding is not None:
                self._remove_bindings_for_target(binding.target_id)
            tabs = await self.tabs_list(owner, tab_handle)
            return {
                "ok": True,
                "message": "No bound tab to close" if target_id is None else "Tab was already closed",
                "url": "",
                "title": "",
                "tabs": tabs,
                "bindings": await self.bindings(owner, tab_handle),
                "tab_id": None,
                "owner": owner,
                "tab_handle": tab_handle,
            }
        if len(infos) <= 1:
            # never leave zero tabs
            await self._create_background_target("about:blank")
        try:
            res = await asyncio.wait_for(
                self.session.cdp_client.send.Target.closeTarget(params={"targetId": target_id}), timeout=10.0
            )
        except Exception as exc:
            raise TabScopeError(f"failed to close tab: {exc}") from exc
        if isinstance(res, dict) and res.get("success") is False:
            raise TabScopeError("failed to close tab")
        self._remove_bindings_for_target(target_id)
        await asyncio.sleep(0.2)
        tabs = await self.tabs_list(owner, tab_handle)
        return {
            "ok": True,
            "message": "Closed tab",
            "url": "",
            "title": "",
            "tabs": tabs,
            "bindings": await self.bindings(owner, tab_handle),
            "tab_id": None,
            "owner": owner,
            "tab_handle": tab_handle,
        }

    async def _history(self, target_id: str, direction: str) -> str:
        cdp = await self._cdp(target_id)
        try:
            hist = await cdp.cdp_client.send.Page.getNavigationHistory(session_id=cdp.session_id)
        except Exception as exc:
            raise TabScopeError(f"{direction} failed: {exc}") from exc
        idx = int(hist.get("currentIndex", 0))
        entries = hist.get("entries") or []
        new_idx = idx - 1 if direction == "back" else idx + 1
        if new_idx < 0 or new_idx >= len(entries):
            return f"Cannot go {direction}: no history entry"
        try:
            before = await self._doc_info(target_id)
        except TabScopeError:
            before = {"url": None, "timeOrigin": None, "ready": ""}
        try:
            await asyncio.wait_for(
                cdp.cdp_client.send.Page.navigateToHistoryEntry(
                    params={"entryId": entries[new_idx]["id"]}, session_id=cdp.session_id
                ),
                timeout=15.0,
            )
        except Exception as exc:
            raise TabScopeError(f"{direction} failed: {exc}") from exc
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            await asyncio.sleep(0.08)
            try:
                info = await self._doc_info(target_id)
            except TabScopeError:
                continue
            changed = (info.get("url") != before.get("url")) or (info.get("timeOrigin") != before.get("timeOrigin"))
            if changed and info.get("ready") == "complete":
                break
        await self._enforce_target_policy(target_id)
        return f"Navigated {direction}"

    async def screenshot(self, target_id: str, full_page: bool = False) -> str:
        cdp = await self._cdp(target_id)
        try:
            res = await asyncio.wait_for(
                cdp.cdp_client.send.Page.captureScreenshot(
                    params={"format": "png", "captureBeyondViewport": bool(full_page)},
                    session_id=cdp.session_id,
                ),
                timeout=60.0,
            )
        except asyncio.TimeoutError as exc:
            raise TabScopeError("screenshot timed out") from exc
        except Exception as exc:
            raise TabScopeError(f"screenshot failed: {exc}") from exc
        data_b64 = res.get("data") if isinstance(res, dict) else None
        if not isinstance(data_b64, str) or not data_b64:
            raise TabScopeError("screenshot failed: no image data returned")
        try:
            data = base64.b64decode(data_b64)
        except Exception as exc:
            raise TabScopeError("screenshot failed: invalid image data") from exc
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        while True:
            self._shot_seq += 1
            path = self.screenshot_dir / f"shot-{int(time.time() * 1000)}-{self._shot_seq}.png"
            if not path.exists():
                break
        path.write_bytes(data)
        return str(path.resolve())

    async def _act_download(self, binding: Binding, params: dict, state_version: int | None) -> tuple[str, str]:
        control = self._control
        if control is None:
            raise TabScopeError("CDP control channel is not available")
        tid = binding.target_id
        url = params.get("url")
        index = params.get("index")
        if url is None and index is None:
            raise TabScopeError("download requires either 'url' or 'index'")
        target_url: str | None = None
        if url is not None:
            if not isinstance(url, str):
                raise TabScopeError("download 'url' must be a string")
            target_url = await self._validate_url(url, allow_about_blank=False)
        self.download_dir.mkdir(parents=True, exist_ok=True)
        # Only accept downloads triggered by this tab's frames (Browser.downloadWillBegin.frameId
        # is checked against Page.getFrameTree of the bound target): concurrent downloads from
        # other owners' tabs share the same Chrome download directory and must never be returned
        # to this caller.
        try:
            own_frame_ids = await control.frame_ids_for_target(tid)
        except Exception as exc:
            raise TabScopeError(f"failed to resolve download frame ownership: {exc}") from exc
        if not own_frame_ids:
            raise TabScopeError("failed to resolve download frame ownership")
        try:
            await control.configure_downloads(str(self.download_dir))
        except Exception as exc:
            raise TabScopeError(f"failed to configure downloads: {exc}") from exc
        before_guids = control.download_guids()
        before_url: str | None = None
        if target_url is not None:
            try:
                before_url = (await self._doc_info(tid)).get("url")
            except TabScopeError:
                before_url = None
            try:
                await asyncio.wait_for(control.page_navigate(tid, target_url), timeout=15.0)
            except asyncio.TimeoutError as exc:
                raise TabScopeError("download trigger navigation timed out after 15s") from exc
            except Exception as exc:
                # Only a download-aborted navigation is tolerated; other failures surface now.
                text = str(exc)
                if "ERR_ABORTED" not in text.upper() and "aborted" not in text.lower():
                    raise TabScopeError(f"download trigger navigation failed: {text}") from exc
                logger.debug("owner download trigger navigate aborted (likely a download): %s", text)
            await self._enforce_target_policy_now(tid)
        else:
            if isinstance(index, bool) or not isinstance(index, (int, float)) or (
                isinstance(index, float) and not index.is_integer()
            ):
                raise TabScopeError(f"download 'index' must be an integer, got {index!r}")
            snap, node = await self._prepare_index(tid, int(index), state_version)
            cdp, cx, cy = await self._node_center(node)
            await self._mouse_click(cdp, cx, cy)
        started_at = time.time()
        trigger_time = time.monotonic()
        record: dict[str, Any] | None = None
        own_download_started = False
        deadline = trigger_time + DOWNLOAD_TIMEOUT
        while True:
            blocked = self.take_blocked_navigation(tid)
            if blocked is not None:
                await self._abort_target_to_blank(tid)
                raise TabScopeError(
                    f"Navigation blocked by URL policy: {blocked.get('reason')} (blocked request {blocked.get('url')})"
                )
            new_guids = control.download_guids() - before_guids
            for guid in new_guids:
                rec = control.download_record(guid)
                if not rec:
                    continue
                frame_id = rec.get("frame_id")
                if not isinstance(frame_id, str) or frame_id not in own_frame_ids:
                    continue  # download belongs to another owner's tab/frame
                own_download_started = True
                state = rec.get("state")
                if state == "completed":
                    record = rec
                    break
                if state == "canceled":
                    raise TabScopeError("download was canceled")
            if record is not None:
                break
            if (
                target_url is not None
                and not own_download_started
                and time.monotonic() > trigger_time + 3.0
                and control.download_guids() == before_guids
            ):
                try:
                    cur = (await self._doc_info(tid)).get("url")
                except TabScopeError:
                    cur = None
                if cur and cur != before_url:
                    raise TabScopeError("no download started: the URL returned a normal page instead of a file")
            if time.monotonic() >= deadline:
                raise TabScopeError(f"download timed out after {DOWNLOAD_TIMEOUT:.0f}s")
            await asyncio.sleep(0.05)
        raw_path = await self._resolve_download_path(record, self.download_dir, started_at)
        path = self._move_to_owner_download_dir(tid, raw_path)
        await self._enforce_target_policy(tid)
        return path, f"下载完成: {path}"

    def _move_to_owner_download_dir(self, target_id: str, src: str) -> str:
        """Move a completed download into a per-target subdirectory so files from different
        owners/tabs never collide or leak through a shared directory listing."""
        src_path = Path(src)
        safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in str(target_id))[:64]
        dest_dir = self.download_dir / f"tab-{safe or 'target'}"
        dest_dir.mkdir(parents=True, exist_ok=True)
        try:
            if src_path.resolve().parent == dest_dir.resolve():
                return str(src_path.resolve())
        except Exception:
            pass
        dest = dest_dir / src_path.name
        if dest.exists():
            stem, suffix = src_path.stem, src_path.suffix
            n = 1
            while dest.exists():
                dest = dest_dir / f"{stem}-{n}{suffix}"
                n += 1
        shutil.move(str(src_path), str(dest))
        return str(dest.resolve())

    async def _resolve_download_path(self, record: dict[str, Any], download_dir: Path, started_at: float) -> str:
        file_path = record.get("file_path")
        if isinstance(file_path, str) and file_path and Path(file_path).is_file():
            return str(Path(file_path).resolve())
        suggested_raw = record.get("suggested_filename") or ""
        suggested = Path(str(suggested_raw)).name if suggested_raw else ""
        candidate = (download_dir / suggested) if suggested else None
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if candidate is not None and candidate.is_file():
                return str(candidate.resolve())
            await asyncio.sleep(0.1)
        raise TabScopeError("download completed but the downloaded file could not be located")
