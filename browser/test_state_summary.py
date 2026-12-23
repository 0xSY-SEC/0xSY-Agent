"""Unit tests for oxsy_browser.state_summary (pure helpers, no browser needed)."""

from __future__ import annotations

import asyncio
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from oxsy_browser.state_summary import (  # noqa: E402
    compact_elements,
    compact_state_text,
    find_matching_elements,
    parse_find_limit,
    parse_find_query,
)


def _links_state(count: int = 200) -> str:
    lines: list[str] = []
    for i in range(1, count + 1):
        lines.append(f'[{i}]<a href="/page/{i}" />')
        lines.append(f"\tLink {i}")
    lines.append('[201]<button id="submit">Submit</button>')
    lines.append("Top page prose")
    return "\n".join(lines)


class StateTextCompactionTests(unittest.TestCase):
    def test_200_links_capped_without_renumbering(self) -> None:
        text = _links_state(200)
        out = compact_state_text(text, max_links=30, max_lines=80, max_chars=10_000)

        link_indices = [int(n) for n in re.findall(r"\[(\d+)\]<a\b", out)]
        self.assertEqual(link_indices, list(range(1, 31)))
        for i in range(1, 31):
            self.assertIn(f'[{i}]<a href="/page/{i}" />', out)
        self.assertNotIn("[31]<a", out)
        self.assertNotIn("\tLink 31", out)
        self.assertIn("省略 170 个链接 / 共 200 个", out)
        self.assertIn("browser action=\"find_elements\"", out)
        self.assertIn('[201]<button id="submit">Submit</button>', out)
        self.assertIn("Top page prose", out)
        self.assertLessEqual(len(out), 10_000)
        self.assertEqual(out, compact_state_text(text, max_links=30, max_lines=80, max_chars=10_000))

    def test_env_limits_configure_compaction(self) -> None:
        env = {
            "OXSY_STATE_TEXT_MAX_LINKS": "2",
            "OXSY_STATE_TEXT_MAX_LINES": "3",
            "OXSY_STATE_TEXT_MAX_CHARS": "5000",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            out = compact_state_text(_links_state(5))
        self.assertEqual([int(n) for n in re.findall(r"\[(\d+)\]<a\b", out)], [1, 2])
        self.assertIn("省略 3 个链接 / 共 5 个", out)

    def test_interactive_line_cap_keeps_non_link_text(self) -> None:
        lines = ["Intro text"]
        for i in range(11):
            lines.append(f"[{10 + i}]<button id=b{i} />")
            lines.append(f"\tButton {i}")
        lines.append("Footer prose")
        out = compact_state_text("\n".join(lines), max_links=30, max_lines=3, max_chars=10_000)
        indices = [int(n) for n in re.findall(r"\[(\d+)\]<button\b", out)]
        self.assertEqual(indices, [10, 11, 12])
        self.assertNotIn("\tButton 3", out)
        self.assertIn("Intro text", out)
        self.assertIn("Footer prose", out)
        self.assertIn("省略 8 个交互元素 / 共 11 个", out)
        self.assertIn("find_elements", out)

    def test_unstructured_text_unchanged_and_char_cap(self) -> None:
        plain = "Empty DOM tree (you might have to wait for the page to load)"
        self.assertEqual(compact_state_text(plain, max_chars=10_000), plain)
        short = "Line one\nLine two"
        self.assertEqual(compact_state_text(short, max_chars=10_000), short)

        long_plain = "word " * 100
        out = compact_state_text(long_plain, max_chars=300)
        self.assertLessEqual(len(out), 300)
        self.assertTrue(out.startswith("word "))
        self.assertIn("find_elements", out)

    def test_hard_char_cap_preserves_complete_index_markers(self) -> None:
        lines = []
        for i in range(1, 11):
            lines.append(f'[{i}]<a href="/p/{i}">{"x" * 80}</a>')
        out = compact_state_text("\n".join(lines), max_links=5, max_lines=80, max_chars=400)
        self.assertLessEqual(len(out), 400)
        self.assertIn("find_elements", out)
        self.assertEqual(out.count("["), len(re.findall(r"\[\d+\]", out)), out)
        kept = [int(n) for n in re.findall(r"\[(\d+)\]<a\b", out)]
        self.assertTrue(kept)
        self.assertTrue(set(kept).issubset(set(range(1, 6))), kept)
        self.assertIn("[1]<a", out)


class FindElementsHelperTests(unittest.TestCase):
    def setUp(self) -> None:
        self.elements = [
            {"index": 1, "tag": "a", "text": "Docs Home", "attributes": {"href": "/docs"}},
            {
                "index": 2,
                "tag": "a",
                "text": "Sign in",
                "attributes": {"aria-label": "Open login dialog", "title": "Login"},
            },
            {
                "index": 3,
                "tag": "button",
                "text": "Search",
                "attributes": {"placeholder": "Search docs", "name": "q", "value": "docs"},
            },
            {"index": 4, "tag": "input", "text": "", "attributes": {"placeholder": "SEARCH"}},
            {"index": 5, "tag": "div", "text": "Other", "attributes": {"alt": "Docs icon"}},
        ]

    def test_text_and_tag_filters(self) -> None:
        matches, total, truncated = find_matching_elements(self.elements, text="DOCS")
        self.assertEqual([e["index"] for e in matches], [1, 3, 5])
        self.assertEqual(total, 3)
        self.assertFalse(truncated)

        matches, total, truncated = find_matching_elements(self.elements, tag="A")
        self.assertEqual([e["index"] for e in matches], [1, 2])
        self.assertEqual(total, 2)

        matches, total, _ = find_matching_elements(self.elements, tag="a", text="docs")
        self.assertEqual([e["index"] for e in matches], [1])
        self.assertEqual(total, 1)

        matches, total, _ = find_matching_elements(self.elements, text="open login")
        self.assertEqual([e["index"] for e in matches], [2])
        self.assertEqual(total, 1)

        matches, total, _ = find_matching_elements(self.elements, text="search")
        self.assertEqual([e["index"] for e in matches], [3, 4])
        self.assertEqual(total, 2)

    def test_limit_and_truncation(self) -> None:
        matches, total, truncated = find_matching_elements(self.elements, text="docs", limit=1)
        self.assertEqual([e["index"] for e in matches], [1])
        self.assertEqual(total, 3)
        self.assertTrue(truncated)

        self.assertEqual(parse_find_limit(None), 20)
        self.assertEqual(parse_find_limit(0), 1)
        self.assertEqual(parse_find_limit(500), 50)

    def test_parse_find_query_validation(self) -> None:
        self.assertEqual(parse_find_query({"tag": " BUTTON "}), (None, "button", 20))
        self.assertEqual(parse_find_query({"text": " x ", "limit": 100}), ("x", None, 50))
        for bad in (
            {},
            {"text": "   ", "tag": "  "},
            {"text": 42},
            {"tag": ["a"]},
            {"text": "x", "limit": True},
            {"text": "x", "limit": "10"},
            {"text": "x", "limit": 1.5},
        ):
            with self.assertRaises(ValueError):
                parse_find_query(bad)
        with self.assertRaises(ValueError):
            find_matching_elements(self.elements)

    def test_compact_elements(self) -> None:
        kept, total, truncated = compact_elements(self.elements, max_elements=2)
        self.assertEqual(len(kept), 2)
        self.assertEqual(total, 5)
        self.assertTrue(truncated)
        kept, total, truncated = compact_elements(self.elements, max_elements=0)
        self.assertEqual(len(kept), 5)
        self.assertFalse(truncated)
        with mock.patch.dict(os.environ, {"OXSY_STATE_TEXT_MAX_ELEMENTS": "3"}, clear=False):
            kept, total, truncated = compact_elements(self.elements)
        self.assertEqual(len(kept), 3)
        self.assertEqual(total, 5)
        self.assertTrue(truncated)


class SidecarIntegrationTests(unittest.TestCase):
    def test_engine_find_elements_uses_full_selector_map_and_validates(self) -> None:
        from oxsy_browser.engine import BrowserEngine, EngineError

        with tempfile.TemporaryDirectory() as tmp:
            engine = BrowserEngine(tmp)
            calls: list[dict] = []

            async def fake_get_state(include_text=True, include_elements=True, *, max_elements=None):
                calls.append(
                    {
                        "include_text": include_text,
                        "include_elements": include_elements,
                        "max_elements": max_elements,
                    }
                )
                return {
                    "url": "https://example.test/list",
                    "title": "List",
                    "tabs": [],
                    "elements": [
                        {"index": 4, "tag": "a", "text": "Docs", "attributes": {"href": "/docs"}},
                        {"index": 9, "tag": "button", "text": "Go", "attributes": {}},
                        {"index": 10, "tag": "a", "text": "Docs 2", "attributes": {}},
                    ],
                }

            engine.get_state = fake_get_state  # type: ignore[method-assign]
            res = asyncio.run(engine.find_elements(text="docs", limit=1))
            self.assertEqual(
                calls,
                [{"include_text": False, "include_elements": True, "max_elements": 0}],
            )
            self.assertEqual([e["index"] for e in res["elements"]], [4])
            self.assertEqual(res["total_matches"], 2)
            self.assertTrue(res["truncated"])
            self.assertTrue(res["ok"])
            self.assertEqual(res["url"], "https://example.test/list")

            res_tag = asyncio.run(engine.find_elements(tag="BUTTON"))
            self.assertEqual([e["index"] for e in res_tag["elements"]], [9])
            self.assertFalse(res_tag["truncated"])

            with self.assertRaises(EngineError):
                asyncio.run(engine.find_elements())
            with self.assertRaises(EngineError):
                asyncio.run(engine.find_elements(text=123))  # type: ignore[arg-type]

    def test_sidecar_find_elements_allowed_in_human_mode(self) -> None:
        from oxsy_browser.engine import EngineError
        from oxsy_browser.server import RpcError, Sidecar

        class StubEngine:
            started = True

            async def find_elements(self, *, text=None, tag=None, limit=None):
                try:
                    t_q, g_q, lim = parse_find_query(text=text, tag=tag, limit=limit)
                except ValueError as exc:
                    raise EngineError(str(exc)) from exc
                el = {
                    "index": 7,
                    "tag": g_q or "a",
                    "text": t_q or "x",
                    "attributes": {},
                }
                return {
                    "ok": True,
                    "message": "Found 1 matching element(s)",
                    "url": "https://example.test",
                    "title": "Example",
                    "tabs": [],
                    "elements": [el],
                    "total_matches": 1,
                    "truncated": False,
                    "limit": lim,
                }

        sidecar = Sidecar(lambda _line: None)
        sidecar._engine = StubEngine()  # type: ignore[assignment]
        res = asyncio.run(sidecar._act({"action": "find_elements", "text": "docs"}))
        self.assertTrue(res["ok"])
        self.assertEqual(res["elements"][0]["index"], 7)

        sidecar._control_mode = "human"
        human_res = asyncio.run(sidecar._act({"action": "find_elements", "tag": "a"}))
        self.assertTrue(human_res["ok"])
        with self.assertRaises(RpcError):
            asyncio.run(sidecar._act({"action": "click", "index": 1}))
        with self.assertRaises(RpcError):
            asyncio.run(sidecar._act({"action": "find_elements"}))


if __name__ == "__main__":
    unittest.main()
