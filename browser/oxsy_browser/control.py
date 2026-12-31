"""Interactive CDP control channel: screencast, raw human input, downloads.

A browser-level websocket independent from browser-use and from the traffic
capture connection. Page targets are attached on demand with ``flatten: true``
so events carry the outer ``sessionId`` and commands are routed with it.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any, Callable

from websockets.asyncio.client import connect

logger = logging.getLogger("oxsy_browser.control")

_CMD_TIMEOUT = 20.0

_MOUSE_TYPES = ("mouseMoved", "mousePressed", "mouseReleased", "mouseWheel")
_MOUSE_FIELDS = ("x", "y", "button", "buttons", "clickCount", "deltaX", "deltaY", "modifiers", "pointerType")
_KEY_TYPES = ("keyDown", "keyUp")
_KEY_FIELDS = (
    "key",
    "code",
    "modifiers",
    "text",
    "windowsVirtualKeyCode",
    "nativeVirtualKeyCode",
    "autoRepeat",
    "isKeypad",
    "location",
)

_KEY_VK = {
    "Backspace": 8,
    "Tab": 9,
    "Enter": 13,
    "Shift": 16,
    "ShiftLeft": 16,
    "ShiftRight": 16,
    "Control": 17,
    "ControlLeft": 17,
    "ControlRight": 17,
    "Alt": 18,
    "AltLeft": 18,
    "AltRight": 18,
    "Meta": 91,
    "MetaLeft": 91,
    "MetaRight": 92,
    "Pause": 19,
    "CapsLock": 20,
    "Escape": 27,
    "Esc": 27,
    " ": 32,
    "Space": 32,
    "Spacebar": 32,
    "PageUp": 33,
    "PageDown": 34,
    "End": 35,
    "Home": 36,
    "ArrowLeft": 37,
    "ArrowUp": 38,
    "ArrowRight": 39,
    "ArrowDown": 40,
    "PrintScreen": 44,
    "Insert": 45,
    "Delete": 46,
    "ContextMenu": 93,
    "NumLock": 144,
    "ScrollLock": 145,
    "NumpadMultiply": 106,
    "NumpadAdd": 107,
    "NumpadSubtract": 109,
    "NumpadDecimal": 110,
    "NumpadDivide": 111,
    "Semicolon": 186,
    "Equal": 187,
    "Comma": 188,
    "Minus": 189,
    "Period": 190,
    "Slash": 191,
    "Backquote": 192,
    "BracketLeft": 219,
    "Backslash": 220,
    "BracketRight": 221,
    "Quote": 222,
}
for _f in range(1, 13):
    _KEY_VK[f"F{_f}"] = 111 + _f
del _f

# CDP modifier bitmask: Alt=1, Control=2, Meta=4, Shift=8.
_MOD_CMD_MASK = 1 | 2 | 4


def _virtual_key_code(key: str, code: str = "") -> int | None:
    """Best-effort Windows virtual key code for CDP Input.dispatchKeyEvent."""
    if key in _KEY_VK:
        return _KEY_VK[key]
    if len(key) == 1 and key.isascii() and key.isalnum():
        return ord(key.upper())
    if code in _KEY_VK:
        return _KEY_VK[code]
    if len(code) == 4 and code.startswith("Key") and code[3].isascii() and code[3].isalpha():
        return ord(code[3].upper())
    if len(code) == 6 and code.startswith("Digit") and code[5].isdigit():
        return ord(code[5])
    if len(code) == 7 and code.startswith("Numpad") and code[6].isdigit():
        return 96 + int(code[6])
    if code == "NumpadEnter":
        return 13
    return None


class ControlError(RuntimeError):
    """Raised for control-channel / input / download failures."""


def _is_stale_session_error(message: str) -> bool:
    """Whether a CDP error means the flattened session is gone and may be re-attached.

    CDP application errors (invalid parameters, method-not-found, ...) are NOT retried: retrying
    them used to drop and re-attach a fresh session on every bad call, leaking CDP sessions.
    """
    lower = message.lower()
    return any(
        needle in lower
        for needle in (
            "session with given id not found",
            "no session with given id",
            "invalid session id",
            "session id not found",
            "not attached to an active page",
            "target closed",
            "no target with given id",
            "inspected target navigated or closed",
        )
    )


class CdpControl:
    def __init__(self, ws_url: str, notify: Callable[[str, dict], None]):
        self._ws_url = ws_url
        self._notify = notify
        self._task: asyncio.Task | None = None
        self._stopping = False
        self._ws = None
        self._send_lock: asyncio.Lock | None = None
        self._next_id = 0
        self._pending: dict[int, asyncio.Future] = {}
        self._connected = asyncio.Event()
        self._sessions: dict[str, str] = {}  # target_id -> session_id
        self._session_targets: dict[str, str] = {}
        self._cast_session: str | None = None
        self._cast_target: str | None = None
        self._cast_params: dict[str, Any] | None = None
        self._cast_frames = 0
        self._downloads: dict[str, dict[str, Any]] = {}
        self._bg: set[asyncio.Task] = set()

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        if self._task is None:
            self._stopping = False
            self._send_lock = asyncio.Lock()
            self._connected = asyncio.Event()
            self._task = asyncio.create_task(self._run(), name="oxsy-control")

    async def wait_connected(self, timeout: float = 10.0) -> bool:
        try:
            await asyncio.wait_for(self._connected.wait(), timeout=timeout)
            return True
        except asyncio.TimeoutError:
            logger.warning("control channel did not connect within %.0fs", timeout)
            return False

    async def stop(self) -> None:
        if self._ws is not None and self._cast_session:
            try:
                await asyncio.wait_for(self._send("Page.stopScreencast", {}, self._cast_session), timeout=2.0)
            except Exception:
                pass
        self._stopping = True
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        for bg in list(self._bg):
            bg.cancel()
        self._bg.clear()
        self._fail_pending(ControlError("control channel stopped"))
        self._connected.clear()
        self._reset_state()

    def _reset_state(self) -> None:
        self._cast_session = None
        self._cast_target = None
        self._cast_params = None
        self._cast_frames = 0
        self._sessions.clear()
        self._session_targets.clear()
        self._downloads.clear()

    def _fail_pending(self, exc: Exception) -> None:
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(exc)
        self._pending.clear()

    async def _run(self) -> None:
        delay = 0.5
        while not self._stopping:
            try:
                async with connect(
                    self._ws_url,
                    max_size=None,
                    open_timeout=15,
                    ping_interval=20,
                    ping_timeout=20,
                ) as ws:
                    self._ws = ws
                    delay = 0.5
                    self._connected.set()
                    reader = asyncio.create_task(self._reader(ws), name="oxsy-control-reader")
                    try:
                        await reader
                    finally:
                        reader.cancel()
                        try:
                            await reader
                        except (asyncio.CancelledError, Exception):
                            pass
                if not self._stopping:
                    logger.warning("control channel websocket closed; reconnecting")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if not self._stopping:
                    logger.warning("control channel connection error: %s; retrying in %.1fs", exc, delay)
            finally:
                self._ws = None
                self._connected.clear()
                self._fail_pending(ControlError("CDP control connection closed"))
                self._reset_state()
            if self._stopping:
                break
            await asyncio.sleep(delay)
            delay = min(delay * 2, 5.0)

    async def _reader(self, ws) -> None:
        async for raw in ws:
            try:
                self._on_raw(raw)
            except Exception:
                logger.exception("failed to handle CDP control message")

    def _spawn(self, coro) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self._bg.add(task)

        def _done(t: asyncio.Task) -> None:
            self._bg.discard(t)
            if t.cancelled():
                return
            exc = t.exception()
            if exc is not None:
                logger.debug("control background task failed: %s", exc)

        task.add_done_callback(_done)
        return task

    async def _send(self, method: str, params: dict | None = None, session_id: str | None = None) -> dict:
        ws = self._ws
        if ws is None:
            raise ControlError("CDP control channel is not connected")
        self._next_id += 1
        msg_id = self._next_id
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[msg_id] = fut
        payload: dict[str, Any] = {"id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        if session_id is not None:
            payload["sessionId"] = session_id
        try:
            lock = self._send_lock
            if lock is None:
                await ws.send(json.dumps(payload))
            else:
                async with lock:
                    await ws.send(json.dumps(payload))
            return await asyncio.wait_for(fut, timeout=_CMD_TIMEOUT)
        finally:
            self._pending.pop(msg_id, None)

    # ------------------------------------------------------------------ events

    def _on_raw(self, raw: str | bytes) -> None:
        try:
            msg = json.loads(raw)
        except Exception:
            return
        if not isinstance(msg, dict):
            return
        if "id" in msg:
            fut = self._pending.pop(msg["id"], None)
            if fut is not None and not fut.done():
                if "error" in msg:
                    err = msg.get("error") or {}
                    fut.set_exception(ControlError(f"CDP error {err.get('code')}: {err.get('message')}"))
                else:
                    fut.set_result(msg.get("result") or {})
            return
        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return
        params = msg.get("params") or {}
        session_id = msg.get("sessionId")
        if method == "Page.screencastFrame":
            self._on_screencast_frame(session_id, params)
        elif method == "Browser.downloadWillBegin":
            self._on_download_will_begin(params)
        elif method == "Browser.downloadProgress":
            self._on_download_progress(params)
        elif method == "Target.detachedFromTarget":
            sid = params.get("sessionId")
            if isinstance(sid, str):
                target_id = self._session_targets.pop(sid, None)
                if target_id is not None and self._sessions.get(target_id) == sid:
                    self._sessions.pop(target_id, None)
                if self._cast_session == sid:
                    self._cast_session = None
                    self._cast_target = None

    def _on_screencast_frame(self, session_id: str | None, params: dict) -> None:
        # Ack immediately (flatten routing: outer ws session + frame's own sessionId parameter).
        frame_session = params.get("sessionId")
        if session_id is not None and frame_session is not None:
            self._spawn(self._ack_frame(session_id, frame_session))
        # Drop frames that do not belong to the active cast session (including late frames
        # after stop/detach when `_cast_session` is None).
        if self._cast_session is None or session_id != self._cast_session:
            return
        data = params.get("data")
        if not isinstance(data, str) or not data:
            return
        metadata = params.get("metadata") or {}
        try:
            width = int(metadata.get("deviceWidth") or 0)
        except (TypeError, ValueError):
            width = 0
        try:
            height = int(metadata.get("deviceHeight") or 0)
        except (TypeError, ValueError):
            height = 0
        self._cast_frames += 1
        self._notify(
            "screencast",
            {
                "data": data,
                "width": width,
                "height": height,
                "target_id": self._cast_target or "",
            },
        )

    async def _ack_frame(self, outer_session_id: str, frame_session_id: Any) -> None:
        try:
            await self._send("Page.screencastFrameAck", {"sessionId": frame_session_id}, outer_session_id)
        except Exception as exc:
            logger.debug("screencastFrameAck failed: %s", exc)

    # ------------------------------------------------------------------ sessions

    @property
    def connected(self) -> bool:
        return self._ws is not None

    async def ensure_session(self, target_id: str) -> str:
        if not target_id:
            raise ControlError("no active page target")
        session = self._sessions.get(target_id)
        if session:
            return session
        try:
            result = await self._send("Target.attachToTarget", {"targetId": target_id, "flatten": True})
        except Exception as exc:
            raise ControlError(f"failed to attach to target ...{target_id[-4:]}: {exc}") from exc
        session_id = result.get("sessionId")
        if not isinstance(session_id, str) or not session_id:
            raise ControlError("Target.attachToTarget returned no sessionId")
        self._sessions[target_id] = session_id
        self._session_targets[session_id] = target_id
        return session_id

    async def _send_on_target(self, target_id: str, method: str, params: dict) -> dict:
        session_id = await self.ensure_session(target_id)
        try:
            return await self._send(method, params, session_id)
        except ControlError as exc:
            # Only a stale/unknown CDP session is worth retrying with a fresh attach; CDP
            # application errors (invalid params, ...) must surface without leaking sessions.
            if self._ws is None or not _is_stale_session_error(str(exc)):
                raise
            self._sessions.pop(target_id, None)
            if self._session_targets.pop(session_id, None) is not None:
                try:
                    await self._send("Target.detachFromTarget", {"sessionId": session_id})
                except Exception:
                    pass
            session_id = await self.ensure_session(target_id)
            return await self._send(method, params, session_id)

    async def frame_ids_for_target(self, target_id: str) -> set[str]:
        """All frame ids (main frame + descendants) belonging to a page target.

        Used to attribute downloads (``Browser.downloadWillBegin.frameId``) to the owner tab
        that triggered them instead of handing another owner's file to the caller.
        """
        res = await self._send_on_target(target_id, "Page.getFrameTree", {})
        tree = res.get("frameTree") if isinstance(res, dict) else None
        ids: set[str] = set()

        def collect(node: Any) -> None:
            if not isinstance(node, dict):
                return
            frame = node.get("frame")
            if isinstance(frame, dict):
                fid = frame.get("id")
                if isinstance(fid, str) and fid:
                    ids.add(fid)
            for child in node.get("childFrames") or []:
                collect(child)

        collect(tree)
        return ids

    # ------------------------------------------------------------------ screencast

    @property
    def screencast_active(self) -> bool:
        return self._cast_session is not None

    @property
    def screencast_target(self) -> str | None:
        return self._cast_target

    async def screencast_start(
        self, target_id: str, quality: int = 70, max_width: int = 1280, max_height: int = 800
    ) -> None:
        current_session = self._sessions.get(target_id)
        if (
            self._cast_session is not None
            and self._cast_target == target_id
            and current_session is not None
            and self._cast_session == current_session
        ):
            return  # idempotent: already streaming this target
        await self._stop_cast_internal()
        session_id = await self.ensure_session(target_id)
        params = {
            "format": "jpeg",
            "quality": int(quality),
            "maxWidth": int(max_width),
            "maxHeight": int(max_height),
            "everyNthFrame": 1,
        }
        await self._send("Page.startScreencast", params, session_id)
        self._cast_session = session_id
        self._cast_target = target_id
        self._cast_params = params
        self._cast_frames = 0

    async def _stop_cast_internal(self) -> None:
        session_id, self._cast_session = self._cast_session, None
        self._cast_target = None
        self._cast_params = None
        if session_id:
            try:
                await self._send("Page.stopScreencast", {}, session_id)
            except Exception as exc:
                logger.debug("Page.stopScreencast failed: %s", exc)

    async def screencast_stop(self) -> None:
        await self._stop_cast_internal()

    async def screencast_retarget(self, target_id: str) -> None:
        """Move an active screencast to a newly focused target (e.g. after new_tab)."""
        if not self.screencast_active or not target_id or target_id == self._cast_target:
            return
        params = dict(self._cast_params or {})
        await self.screencast_start(
            target_id,
            quality=int(params.get("quality", 70)),
            max_width=int(params.get("maxWidth", 1280)),
            max_height=int(params.get("maxHeight", 800)),
        )

    # ------------------------------------------------------------------ raw input

    async def dispatch_input(self, params: dict, target_id: str) -> None:
        if not isinstance(params, dict):
            raise ControlError("input params must be an object")
        kind = params.get("kind")
        if kind == "mouse":
            event_type = params.get("type")
            if event_type not in _MOUSE_TYPES:
                raise ControlError(f"invalid mouse event type {event_type!r} (expected one of {', '.join(_MOUSE_TYPES)})")
            cdp_params: dict[str, Any] = {"type": event_type}
            for field in _MOUSE_FIELDS:
                if field in params and params[field] is not None:
                    cdp_params[field] = params[field]
            for coord in ("x", "y"):
                if coord not in cdp_params:
                    raise ControlError(f"mouse event requires '{coord}'")
                if isinstance(cdp_params[coord], bool) or not isinstance(cdp_params[coord], (int, float)):
                    raise ControlError(f"mouse '{coord}' must be a number")
            await self._send_on_target(target_id, "Input.dispatchMouseEvent", cdp_params)
        elif kind == "key":
            event_type = params.get("type")
            if event_type not in _KEY_TYPES:
                raise ControlError(f"invalid key event type {event_type!r} (expected 'keyDown' or 'keyUp')")
            if not isinstance(params.get("key"), str) or not params["key"]:
                raise ControlError("key event requires 'key'")
            cdp_params = {"type": event_type}
            for field in _KEY_FIELDS:
                if field in params and params[field] is not None:
                    cdp_params[field] = params[field]
            if "modifiers" in cdp_params and (
                isinstance(cdp_params["modifiers"], bool) or not isinstance(cdp_params["modifiers"], int)
            ):
                raise ControlError("key 'modifiers' must be an integer bitmask")
            modifiers = cdp_params.get("modifiers", 0)
            key = cdp_params["key"]
            code = cdp_params.get("code") if isinstance(cdp_params.get("code"), str) else ""
            if "windowsVirtualKeyCode" not in cdp_params:
                vk = _virtual_key_code(key, code)
                if vk is not None:
                    cdp_params["windowsVirtualKeyCode"] = vk
            if "nativeVirtualKeyCode" not in cdp_params and "windowsVirtualKeyCode" in cdp_params:
                cdp_params["nativeVirtualKeyCode"] = cdp_params["windowsVirtualKeyCode"]
            # CDP needs `text` for Enter to produce a newline and for legacy clients that
            # omit it on printable keyDown events; never attach text to Ctrl/Alt/Meta chords.
            if event_type == "keyDown" and "text" not in cdp_params and not (modifiers & _MOD_CMD_MASK):
                if key == "Enter":
                    cdp_params["text"] = "\r"
                elif len(key) == 1 and key.isprintable():
                    cdp_params["text"] = key
            await self._send_on_target(target_id, "Input.dispatchKeyEvent", cdp_params)
        elif kind == "text":
            text = params.get("text")
            if not isinstance(text, str):
                raise ControlError("text input requires a 'text' string")
            await self._send_on_target(target_id, "Input.insertText", {"text": text})
        else:
            raise ControlError(f"unknown input kind {kind!r} (expected mouse|key|text)")

    # ------------------------------------------------------------------ downloads

    async def configure_downloads(self, download_dir: str) -> None:
        await self._send(
            "Browser.setDownloadBehavior",
            {"behavior": "allow", "downloadPath": download_dir, "eventsEnabled": True},
        )

    def _on_download_will_begin(self, params: dict) -> None:
        guid = params.get("guid")
        if not isinstance(guid, str) or not guid:
            return
        frame_id = params.get("frameId")
        self._downloads[guid] = {
            "guid": guid,
            "url": str(params.get("url") or ""),
            "suggested_filename": str(params.get("suggestedFilename") or ""),
            "frame_id": frame_id if isinstance(frame_id, str) and frame_id else None,
            "state": "inProgress",
            "file_path": None,
            "total_bytes": 0,
            "received_bytes": 0,
        }

    def _on_download_progress(self, params: dict) -> None:
        guid = params.get("guid")
        if not isinstance(guid, str) or not guid:
            return
        record = self._downloads.setdefault(
            guid,
            {
                "guid": guid,
                "url": "",
                "suggested_filename": "",
                "frame_id": None,
                "state": "inProgress",
                "file_path": None,
                "total_bytes": 0,
                "received_bytes": 0,
            },
        )
        state = params.get("state")
        if isinstance(state, str) and state:
            record["state"] = state
        record["total_bytes"] = params.get("totalBytes", record.get("total_bytes", 0))
        record["received_bytes"] = params.get("receivedBytes", record.get("received_bytes", 0))
        file_path = params.get("filePath")
        if isinstance(file_path, str) and file_path:
            record["file_path"] = file_path

    def download_guids(self) -> set[str]:
        return set(self._downloads)

    def download_record(self, guid: str) -> dict | None:
        record = self._downloads.get(guid)
        return dict(record) if record is not None else None

    async def page_navigate(self, target_id: str, url: str) -> dict:
        """Raw Page.navigate on the target's page session (used for URL-triggered downloads)."""
        return await self._send_on_target(target_id, "Page.navigate", {"url": url})

    async def wait_for_download(self, before: set[str], timeout: float = 60.0) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            for guid, record in list(self._downloads.items()):
                if guid in before:
                    continue
                state = record.get("state")
                if state == "completed":
                    return dict(record)
                if state == "canceled":
                    raise ControlError("download was canceled")
            if time.monotonic() >= deadline:
                raise ControlError(f"download timed out after {timeout:.0f}s")
            await asyncio.sleep(0.05)
