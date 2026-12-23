"""In-memory registry of uploaded file bytes for multipart traffic repair.

Chrome's ``Network.requestWillBeSent`` and ``Network.getRequestPostData`` omit the
contents of files attached to native multipart ``<form>`` submissions (via
``DOM.setFileInputFiles``), leaving only the multipart skeleton behind.
``BrowserEngine.upload_file`` records the bytes it hands to Chrome here so
``TrafficCapture`` can restore the empty file part before emitting the request.

The registry is deliberately bounded: files larger than ``max_file_bytes`` are
skipped (the capture then marks the body partial when its length disagrees with
``Content-Length``) and only the most recent ``max_entries`` files are kept.
"""

from __future__ import annotations

import logging
import re
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

logger = logging.getLogger("oxsy_browser.upload_registry")

MAX_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB per file
MAX_ENTRIES = 64


def _basename(name: str) -> str:
    return re.split(r"[\\/]", name)[-1]


class UploadRegistry:
    """Thread-safe, bounded ``basename -> file bytes`` registry."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES, max_entries: int = MAX_ENTRIES):
        self.max_file_bytes = max(0, int(max_file_bytes))
        self.max_entries = max(0, int(max_entries))
        self._entries: OrderedDict[str, bytes] = OrderedDict()
        self._lock = threading.Lock()

    def record_path(self, path: str | Path) -> bool:
        """Read ``path`` and remember its bytes under its basename.

        Returns True when the bytes were stored. Unreadable or oversized files
        are skipped (logged at debug level) without raising, so callers never
        have to guard against registry failures.
        """
        try:
            p = Path(path)
            name = _basename(str(p))
            if not name:
                return False
            size = p.stat().st_size
            if size > self.max_file_bytes:
                logger.debug(
                    "upload registry skipped %s (%d bytes > limit %d)",
                    name,
                    size,
                    self.max_file_bytes,
                )
                return False
            data = p.read_bytes()
        except Exception as exc:
            logger.debug("upload registry could not read %s: %s", path, exc)
            return False
        if len(data) > self.max_file_bytes:
            logger.debug(
                "upload registry skipped %s (%d bytes > limit %d)",
                name,
                len(data),
                self.max_file_bytes,
            )
            return False
        self.record(name, data)
        return True

    def record(self, name: str, data: bytes) -> None:
        key = _basename(str(name))
        if not key or not isinstance(data, (bytes, bytearray, memoryview)):
            return
        payload = bytes(data)
        if len(payload) > self.max_file_bytes or self.max_entries <= 0:
            return
        with self._lock:
            self._entries[key] = payload
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)

    def get(self, name: str) -> bytes | None:
        key = _basename(str(name))
        if not key:
            return None
        with self._lock:
            data = self._entries.get(key)
            if data is not None:
                self._entries.move_to_end(key)
            return data

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def __contains__(self, name: Any) -> bool:
        if not isinstance(name, str):
            return False
        key = _basename(name)
        with self._lock:
            return key in self._entries
