"""Pure helpers to keep browser state ``state_text``/``elements`` token-friendly.

browser-use's DOM serializer emits one line per element/text node.  Long listing
pages can yield thousands of lines and hundreds of ``[index]<a ...>`` entries,
which bloats the model context.  :func:`compact_state_text` caps anchor lines and
indexed (interactive) lines while preserving kept lines verbatim and in order
(``[index]`` markers are never renumbered) and appends deterministic summary
lines pointing at the ``find_elements`` action.

:func:`find_matching_elements` implements the targeted lookup over a full
selector-map element list and is shared by the engine and per-tab snapshots.
"""

from __future__ import annotations

import os
import re
from typing import Any, Iterable

DEFAULT_MAX_LINKS = 30
DEFAULT_MAX_LINES = 80
DEFAULT_MAX_CHARS = 10_000
DEFAULT_MAX_ELEMENTS = 200
DEFAULT_FIND_LIMIT = 20
MAX_FIND_LIMIT = 50

_FIND_HINT = '可用 browser action="find_elements" 按 text/tag 定向查找'

# Element lines produced by DOMTreeSerializer (interactive, scrollable, iframe,
# shadow markers) start with optional indent/markers then ``[index]<tag`` or
# ``<tag``.  Text lines never start with ``<tag`` after only non-word markers.
_ELEMENT_RE = re.compile(
    r"^[ \t]*(?:(?:\|SHADOW\([^)]*\)\||\|IFRAME\||\|FRAME\||\|scroll element|\*|\[\d+\]|[^\w<\n])*?)"
    r"<(?P<tag>[A-Za-z][A-Za-z0-9:_-]*)(?=[\s/>]|$)"
)
_INDEX_RE = re.compile(r"\[(\d+)\]<[A-Za-z]")
_INDENT_RE = re.compile(r"^[ \t]*")

_TEXT_ATTRIBUTE_KEYS = {
    "aria-label",
    "title",
    "placeholder",
    "value",
    "name",
    "alt",
}


def _env_int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    return max(minimum, value)


def state_text_limits() -> tuple[int, int, int]:
    """Return ``(max_links, max_lines, max_chars)`` from env (read per call)."""
    return (
        _env_int("OXSY_STATE_TEXT_MAX_LINKS", DEFAULT_MAX_LINKS, minimum=0),
        _env_int("OXSY_STATE_TEXT_MAX_LINES", DEFAULT_MAX_LINES, minimum=0),
        _env_int("OXSY_STATE_TEXT_MAX_CHARS", DEFAULT_MAX_CHARS, minimum=1),
    )


def elements_limit() -> int:
    """Max elements included in plain state responses (0 disables the cap)."""
    return _env_int("OXSY_STATE_TEXT_MAX_ELEMENTS", DEFAULT_MAX_ELEMENTS, minimum=0)


def _classify_line(line: str) -> tuple[str | None, bool]:
    """Return ``(lowercase_tag_or_None, has_index_marker)`` for a state line."""
    match = _ELEMENT_RE.match(line)
    if match is None:
        return None, False
    return match.group("tag").lower(), bool(_INDEX_RE.search(line))


def _indent_width(line: str) -> int:
    indent = _INDENT_RE.match(line)
    return len(indent.group(0)) if indent else 0


def _safe_char_prefix(text: str, limit: int) -> str:
    """Hard cap at ``limit`` chars without leaving a partial ``[digits`` marker."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    open_at = cut.rfind("[")
    if open_at != -1 and cut.find("]", open_at) == -1:
        tail = cut[open_at + 1 :]
        if tail == "" or tail.isdigit():
            cut = cut[:open_at]
    return cut.rstrip()


def _fit_output(kept: list[str], summaries: list[str], max_chars: int) -> str:
    joined = "\n".join(kept + summaries)
    if len(joined) <= max_chars:
        return joined
    note = f"... (state_text 已按 {max_chars} 字符上限截断；{_FIND_HINT}元素)"
    tail_options: list[list[str]] = []
    for tail in (summaries + [note], summaries, [note], []):
        if tail not in tail_options:
            tail_options.append(tail)
    for tail in tail_options:
        tail_text = "\n".join(tail)
        if len(tail_text) > max_chars:
            continue
        budget = max_chars - len(tail_text) - (1 if tail_text else 0)
        if budget < 0:
            continue
        candidate: list[str] = []
        used = 0
        truncated = False
        for line in kept:
            extra = len(line) + (1 if candidate else 0)
            if used + extra <= budget:
                candidate.append(line)
                used += extra
            else:
                truncated = True
                break
        if truncated and not candidate and budget > 0 and kept:
            prefix = _safe_char_prefix(kept[0], budget)
            if prefix:
                candidate = [prefix]
        body = "\n".join(candidate)
        if body and tail_text:
            result = body + "\n" + tail_text
        else:
            result = body or tail_text
        if len(result) <= max_chars:
            return result
    # Degenerate tiny cap: leave a safe prefix of the most important summary/note.
    bare = "\n".join(summaries + [note]) if summaries else note
    return _safe_char_prefix(bare, max_chars)


def compact_state_text(
    text: str,
    *,
    max_links: int | None = None,
    max_lines: int | None = None,
    max_chars: int | None = None,
) -> str:
    """Cap anchor lines and indexed interactive lines in browser-use state text.

    - Content/order of kept lines is unchanged; ``[index]`` markers are never
      renumbered or rewritten.
    - Non-link/unindexed lines are preserved (except text descendants of an
      omitted element line, dropped so orphan labels do not linger).
    - Text without structured element lines (e.g. ``"Empty DOM tree ..."``) is
      returned unchanged unless it exceeds the hard character cap.
    - Deterministic: the same input/limits always produce the same output.
    """
    if not isinstance(text, str) or not text:
        return text or ""
    env_links, env_lines, env_chars = state_text_limits()
    max_links = env_links if max_links is None else max(0, int(max_links))
    max_lines = env_lines if max_lines is None else max(0, int(max_lines))
    max_chars = env_chars if max_chars is None else max(1, int(max_chars))

    lines = text.split("\n")
    classifications = [_classify_line(line) for line in lines]
    total_links = sum(1 for tag, _idx in classifications if tag == "a")
    total_interactive = sum(1 for _tag, has_idx in classifications if has_idx)
    total_other_interactive = sum(
        1 for tag, has_idx in classifications if has_idx and tag != "a"
    )

    structured = total_links > 0 or total_interactive > 0
    if len(text) <= max_chars and (
        not structured or (total_links <= max_links and total_interactive <= max_lines)
    ):
        return text

    kept: list[str] = []
    links_kept = 0
    interactive_kept = 0
    other_interactive_kept = 0
    skip_depth: int | None = None

    for line, (tag, has_index) in zip(lines, classifications):
        indent = _indent_width(line)
        if skip_depth is not None:
            if line.strip() and indent > skip_depth:
                # Drop text/structure belonging to an omitted element, but keep
                # any nested indexed interactive element (it has a live index).
                if not (tag is not None and has_index):
                    continue
                skip_depth = None
            else:
                skip_depth = None

        if tag is not None:
            if tag == "a" and links_kept >= max_links:
                skip_depth = indent
                continue
            if has_index and interactive_kept >= max_lines:
                skip_depth = indent
                continue
            if tag == "a":
                links_kept += 1
            if has_index:
                interactive_kept += 1
                if tag != "a":
                    other_interactive_kept += 1
        kept.append(line)

    summaries: list[str] = []
    omitted_links = total_links - links_kept
    if omitted_links > 0:
        summaries.append(
            f"... (省略 {omitted_links} 个链接 / 共 {total_links} 个；{_FIND_HINT}，"
            f"或 get_state 后使用 selector_map 索引)"
        )
    omitted_other = total_other_interactive - other_interactive_kept
    if omitted_other > 0:
        summaries.append(
            f"... (省略 {omitted_other} 个交互元素 / 共 {total_other_interactive} 个；"
            f"{_FIND_HINT}，或使用 selector_map 索引)"
        )

    return _fit_output(kept, summaries, max_chars)


def compact_elements(
    elements: Iterable[dict[str, Any]] | None,
    *,
    max_elements: int | None = None,
) -> tuple[list[dict[str, Any]], int, bool]:
    """Return ``(kept, total, truncated)`` for a state response element list."""
    items = [item for item in (elements or []) if isinstance(item, dict)]
    total = len(items)
    limit = elements_limit() if max_elements is None else max(0, int(max_elements))
    if limit <= 0 or total <= limit:
        return items, total, False
    return items[:limit], total, True


def parse_find_limit(limit: Any) -> int:
    """Validate/clamp the ``find_elements`` limit (default 20, max 50)."""
    if limit is None:
        return DEFAULT_FIND_LIMIT
    if isinstance(limit, bool) or not isinstance(limit, (int, float)):
        raise ValueError(f"find_elements 'limit' must be an integer, got {limit!r}")
    if isinstance(limit, float) and not limit.is_integer():
        raise ValueError(f"find_elements 'limit' must be an integer, got {limit!r}")
    return max(1, min(int(limit), MAX_FIND_LIMIT))


def parse_find_query(
    params: dict[str, Any] | None = None,
    *,
    text: str | None = None,
    tag: str | None = None,
    limit: Any = None,
) -> tuple[str | None, str | None, int]:
    """Validate ``find_elements`` params -> ``(text, tag, limit)``.

    ``params`` (if given) supplies ``text``/``tag``/``limit`` unless overridden
    by explicit keyword values.
    """
    source = params or {}
    raw_text = text if text is not None else source.get("text")
    raw_tag = tag if tag is not None else source.get("tag")
    raw_limit = limit if limit is not None else source.get("limit")
    if raw_text is not None and not isinstance(raw_text, str):
        raise ValueError("find_elements 'text' must be a string")
    if raw_tag is not None and not isinstance(raw_tag, str):
        raise ValueError("find_elements 'tag' must be a string")
    text_q = raw_text.strip() if isinstance(raw_text, str) else ""
    tag_q = raw_tag.strip() if isinstance(raw_tag, str) else ""
    if not text_q and not tag_q:
        raise ValueError("find_elements requires non-empty 'text' or 'tag'")
    lim = parse_find_limit(raw_limit)
    return (text_q or None), (tag_q.lower() or None), lim


def _element_matches_text(element: dict[str, Any], needle: str) -> bool:
    haystacks: list[Any] = [element.get("text")]
    attrs = element.get("attributes")
    if isinstance(attrs, dict):
        for key, value in attrs.items():
            if str(key).strip().lower() in _TEXT_ATTRIBUTE_KEYS:
                haystacks.append(value)
    return any(
        needle in str(value).lower()
        for value in haystacks
        if isinstance(value, str) and value
    )


def find_matching_elements(
    elements: Iterable[dict[str, Any]] | None,
    *,
    text: str | None = None,
    tag: str | None = None,
    limit: Any = DEFAULT_FIND_LIMIT,
) -> tuple[list[dict[str, Any]], int, bool]:
    """Filter selector-map element dicts by text/tag.

    Returns ``(matches[:limit], total_matches, truncated)``.  ``text`` matches
    case-insensitively against element text and aria-label/title/placeholder/
    value/name/alt attributes; ``tag`` matches the lower-cased tag name exactly.
    When both are given both must match.
    """
    text_q = text.strip().lower() if isinstance(text, str) else ""
    tag_q = tag.strip().lower() if isinstance(tag, str) else ""
    if not text_q and not tag_q:
        raise ValueError("find_elements requires non-empty 'text' or 'tag'")
    lim = parse_find_limit(limit)
    out: list[dict[str, Any]] = []
    total = 0
    for element in elements or []:
        if not isinstance(element, dict):
            continue
        if tag_q and str(element.get("tag") or "").strip().lower() != tag_q:
            continue
        if text_q and not _element_matches_text(element, text_q):
            continue
        total += 1
        if len(out) < lim:
            out.append(element)
    return out, total, total > len(out)
