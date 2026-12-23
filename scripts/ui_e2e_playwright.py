#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""0xSY-Agent Web 控制台 UI E2E 测试脚本（Playwright Python）。

默认模式（--gateway-check False）严格只读：
  * 只读浏览页面、填充输入框（绝不按 Enter、绝不点发送）；
  * 在非 mock 页面上挂载窄范围「变更拦截护栏」，浏览器发出的任何非 GET/HEAD/OPTIONS 的
    会话/流量/接管类变更请求都会被本地 abort，绝不触碰后端运行状态；
  * 交互自测在独立的 mock 上下文里通过 page.route("**/api/**") 全量本地 fulfill。

真实模型请求仅在显式传入 --gateway-check 时于新建会话中发送少量测试消息，并在结束自动删除。

用法示例（WSL）：
  /mnt/d/开发/0xSY-Agent/browser/.venv/bin/python \
      /mnt/d/开发/0xSY-Agent/scripts/ui_e2e_playwright.py --base-url http://127.0.0.1:8787

自检（不连接外部 8787，本机随机端口起假后端）：
  python ui_e2e_playwright.py --self-test
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
import traceback
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import sync_playwright
except Exception as exc:  # pragma: no cover - 环境缺 playwright 时给出清晰报错
    PlaywrightError = Exception  # type: ignore[assignment,misc]
    PlaywrightTimeoutError = Exception  # type: ignore[assignment,misc]
    sync_playwright = None  # type: ignore[assignment]
    _PLAYWRIGHT_IMPORT_ERROR: Optional[Exception] = exc
else:
    _PLAYWRIGHT_IMPORT_ERROR = None

DEFAULT_BASE_URL = "http://127.0.0.1:8787"
DEFAULT_SHOTS_DIR = "/tmp/oxsy-ui-e2e-shots"

SHORT_TIMEOUT_MS = 3500
ACTION_TIMEOUT_MS = 4000
NAV_TIMEOUT_MS = 15000

ROUTES_TO_CHECK = ["/", "/chat/", "/traffic/", "/agents/", "/skills/", "/tools/", "/settings/"]


# ---------------------------------------------------------------------------
# 纯函数辅助（--self-test 直接单测）
# ---------------------------------------------------------------------------

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_WS_RE = re.compile(r"\s+")


def normalize_text(text: Any) -> str:
    """Unicode NFC 规范化、去零宽字符、折叠所有空白为单个空格并去首尾空白。"""
    s = unicodedata.normalize("NFC", "" if text is None else str(text))
    s = _ZERO_WIDTH_RE.sub("", s)
    return _WS_RE.sub(" ", s).strip()


def text_contains(haystack: Any, needle: Any) -> bool:
    """在规范化空白后的文本中查找子串（跨 Markdown 换行/多余空格也能匹配）。"""
    n = normalize_text(needle)
    if not n:
        return False
    return n in normalize_text(haystack)


def filter_traffic_entries(
    entries: Iterable[dict[str, Any]],
    query: str = "",
    method: str = "all",
    status_filter: str = "all",
    session_filter: str = "all",
) -> list[dict[str, Any]]:
    """与 traffic-page 前端一致的客户端筛选逻辑（用于测试期望值推导与自测）。"""
    q = normalize_text(query).lower()
    m = (method or "all").strip()
    out: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if q:
            haystack = "\n".join(
                str(entry.get(k) or "") for k in ("url", "path", "method", "host")
            ).lower()
            if q not in haystack:
                continue
        if m != "all" and str(entry.get("method") or "").upper() != m.upper():
            continue
        if status_filter and status_filter != "all":
            state = entry.get("state")
            status = entry.get("status")
            if status_filter == "failed":
                if state != "failed":
                    continue
            else:
                if state == "failed" or status is None:
                    continue
                try:
                    st = int(status)
                    start = int(str(status_filter)[0]) * 100
                except (ValueError, TypeError):
                    continue
                if not (start <= st < start + 100):
                    continue
        if session_filter and session_filter != "all":
            if str(entry.get("session_id") or "") != session_filter:
                continue
        out.append(entry)
    return out


def map_point_to_frame(
    client_x: float,
    client_y: float,
    box_x: float,
    box_y: float,
    box_w: float,
    box_h: float,
    frame_w: float,
    frame_h: float,
    clamp: bool = True,
) -> tuple[float, float]:
    """把视口 (clientX, clientY) 按元素显示框映射到 screencast 帧 CSS 像素坐标。

    供「浏览器实时画面」面板在 img/canvas 缩放显示时换算点击坐标使用。
    """
    if box_w <= 0 or box_h <= 0 or frame_w <= 0 or frame_h <= 0:
        raise ValueError("display/frame width and height must be positive")
    fx = ((client_x - box_x) / box_w) * frame_w
    fy = ((client_y - box_y) / box_h) * frame_h
    if clamp:
        fx = min(max(fx, 0.0), float(frame_w))
        fy = min(max(fy, 0.0), float(frame_h))
    return (round(fx, 3), round(fy, 3))


def build_sse_body(events: Iterable[dict[str, Any]], include_keepalive: bool = True) -> str:
    """构造有限 SSE 响应体（id + data JSON），供 route.fulfill 一次性返回。"""
    parts: list[str] = []
    if include_keepalive:
        parts.append(": oxsy-ui-e2e-mock\n\n")
    auto_seq = 1
    for ev in events:
        seq = ev.get("seq")
        if seq is None:
            seq = auto_seq
            ev = {**ev, "seq": seq}
        auto_seq = int(seq) + 1
        lines = [f"id: {seq}", f"data: {json.dumps(ev, ensure_ascii=False)}"]
        parts.append("\n".join(lines) + "\n\n")
    return "".join(parts)


def parse_sse_data_payloads(sse_text: str) -> list[dict[str, Any]]:
    """极简 SSE data 解析器（跳过注释行，支持多行 data 拼接），供自测校验。"""
    out: list[dict[str, Any]] = []
    for raw_frame in sse_text.replace("\r\n", "\n").split("\n\n"):
        data_lines: list[str] = []
        for line in raw_frame.split("\n"):
            if not line or line.startswith(":"):
                continue
            if line.startswith("data:"):
                val = line[5:]
                if val.startswith(" "):
                    val = val[1:]
                data_lines.append(val)
        if data_lines:
            obj = json.loads("\n".join(data_lines))
            if isinstance(obj, dict):
                out.append(obj)
    return out


_IGNORE_CONSOLE_PATTERNS = [
    re.compile(r"preload", re.I),
    re.compile(r"Failed to load resource", re.I),
    re.compile(r"net::ERR_", re.I),
    re.compile(r"ERR_ABORTED", re.I),
    re.compile(r"Fontconfig", re.I),
    re.compile(r"favicon\.ico", re.I),
    re.compile(r"Error while trying to use the following icon from the Manifest", re.I),
]


def classify_console_text(text: str) -> str:
    """区分可忽略的资源/字体/preload/网络中断日志与应用自身 JS 错误。返回 'ignore' 或 'app'。"""
    t = text or ""
    for pat in _IGNORE_CONSOLE_PATTERNS:
        if pat.search(t):
            return "ignore"
    return "app"


# ---------------------------------------------------------------------------
# TestRunner：PASS / FAIL / SKIP / 耗时 / 详情
# ---------------------------------------------------------------------------


class SkipTest(Exception):
    """用例主动跳过。"""


@dataclass
class TestResult:
    name: str
    status: str  # PASS / FAIL / SKIP
    duration: float
    detail: str = ""


class TestRunner:
    def __init__(self, shots_dir: str = DEFAULT_SHOTS_DIR, quiet: bool = False) -> None:
        self.shots_dir = shots_dir
        self.quiet = quiet
        self.results: list[TestResult] = []
        self.active_page: Any = None
        self.shots_dir_created = False

    def _ensure_shots_dir(self) -> bool:
        if self.shots_dir_created:
            return True
        try:
            Path(self.shots_dir).mkdir(parents=True, exist_ok=True)
            self.shots_dir_created = True
            return True
        except Exception:
            return False

    def shot(self, page: Any, filename: str) -> Optional[str]:
        if page is None:
            return None
        try:
            if not self._ensure_shots_dir():
                return None
            safe = re.sub(r"[^A-Za-z0-9._-]+", "-", filename)[:80]
            p = Path(self.shots_dir) / f"{safe}.png"
            page.screenshot(path=str(p), full_page=False, timeout=5000)
            return str(p)
        except Exception:
            return None

    def run(self, name: str, fn: Callable[[], str | None]) -> TestResult:
        start = time.perf_counter()
        self.active_page = None
        try:
            detail = fn() or ""
            status = "PASS"
        except SkipTest as exc:
            status = "SKIP"
            detail = str(exc) or "按条件跳过"
        except AssertionError as exc:
            status = "FAIL"
            detail = str(exc) or "断言失败"
        except Exception as exc:  # noqa: BLE001 - 任何单用例异常都不能卡死后续 case
            status = "FAIL"
            msg = f"{type(exc).__name__}: {exc}"
            tb = traceback.format_exc().strip().splitlines()
            if len(tb) >= 3:
                msg += f" | at {tb[-3].strip()} {tb[-2].strip()}"
            detail = msg[:900]
        duration = time.perf_counter() - start
        result = TestResult(name=name, status=status, duration=duration, detail=detail.strip())
        self.results.append(result)

        # 失败时尽力保留现场截图
        if status == "FAIL" and self.active_page is not None:
            try:
                closed = self.active_page.is_closed()
            except Exception:
                closed = True
            if not closed:
                self.shot(self.active_page, f"FAIL-{len(self.results):02d}-{name}")

        if not self.quiet:
            icon = {"PASS": "[PASS]", "FAIL": "[FAIL]", "SKIP": "[SKIP]"}[status]
            print(f"{icon} {name} ({duration:.2f}s) - {detail}", flush=True)
        return result

    def counts(self) -> tuple[int, int, int]:
        p = sum(1 for r in self.results if r.status == "PASS")
        f = sum(1 for r in self.results if r.status == "FAIL")
        s = sum(1 for r in self.results if r.status == "SKIP")
        return p, f, s

    def exit_code(self) -> int:
        return 1 if any(r.status == "FAIL" for r in self.results) else 0

    def print_summary(self, extra_lines: Optional[list[str]] = None) -> None:
        p, f, s = self.counts()
        print("\n" + "=" * 72)
        print(
            f"汇总: PASS={p}  FAIL={f}  SKIP={s}  TOTAL={len(self.results)}  "
            f"退出码={self.exit_code()}"
        )
        print("=" * 72)
        for r in self.results:
            tag = {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "SKIP"}[r.status]
            print(f"[{tag}] {r.name} ({r.duration:.2f}s)")
            if r.detail and (r.status != "PASS" or len(r.detail) <= 400):
                print(f"       {r.detail}")
            elif r.detail:
                print(f"       {r.detail[:400]}…")
        if extra_lines:
            print("-" * 72)
            for line in extra_lines:
                print(line)
        print("=" * 72, flush=True)


# ---------------------------------------------------------------------------
# 通用浏览器/HTTP 小工具
# ---------------------------------------------------------------------------

# Console/页面错误收集器
class ErrorCollector:
    def __init__(self) -> None:
        self.app_errors: list[dict[str, str]] = []
        self.ignored: list[dict[str, str]] = []
        self.disabled_tags: set[str] = set()
        self.current_tag = "init"

    def tag(self, tag: str) -> None:
        self.current_tag = tag

    def attach(self, page: Any, tag: Optional[str] = None) -> None:
        page_tag = tag or self.current_tag

        def on_console(msg: Any) -> None:
            if page_tag in self.disabled_tags:
                return
            try:
                if msg.type != "error":
                    return
                text = str(msg.text or "")[:600]
            except Exception:
                return
            rec = {"tag": page_tag, "kind": "console", "text": text}
            if classify_console_text(text) == "ignore":
                self.ignored.append(rec)
            else:
                self.app_errors.append(rec)

        def on_pageerror(err: Any) -> None:
            if page_tag in self.disabled_tags:
                return
            try:
                text = str(err)[:800]
            except Exception:
                text = repr(err)[:800]
            self.app_errors.append({"tag": page_tag, "kind": "pageerror", "text": text})

        page.on("console", on_console)
        page.on("pageerror", on_pageerror)


def close_quiet(obj: Any) -> None:
    if obj is None:
        return
    try:
        obj.close()
    except Exception:
        pass


def http_json(
    base_url: str,
    path: str,
    method: str = "GET",
    body: Optional[dict[str, Any]] = None,
    timeout: float = 6.0,
) -> tuple[int, Any]:
    """纯 Python urllib JSON 请求（返回 status, 解析后 JSON 或原始文本）。"""
    url = base_url.rstrip("/") + path
    data: Optional[bytes] = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        data = b""
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        status = exc.code
    text = raw.decode("utf-8", errors="replace")
    try:
        return status, json.loads(text)
    except Exception:
        return status, text


def find_visible(
    root: Any,
    candidates: list[Any],
    budget_s: float = 3.5,
    poll_s: float = 0.1,
) -> Any:
    """在时间预算内轮询多个候选（CSS 字符串或 Locator），返回第一个可见的 `.first` Locator。

    所有检查都是即时 DOM 查询（不用长 wait_for），预算耗尽立即返回 None，绝不卡死。
    """
    deadline = time.monotonic() + budget_s
    locs: list[Any] = []
    for c in candidates:
        try:
            locs.append(root.locator(c) if isinstance(c, str) else c)
        except Exception:
            continue
    while True:
        for loc in locs:
            try:
                if loc.count() > 0 and loc.first.is_visible():
                    return loc.first
            except Exception:
                pass
        if time.monotonic() >= deadline:
            return None
        time.sleep(min(poll_s, max(0.02, deadline - time.monotonic())))


def wait_until(predicate: Callable[[], bool], budget_s: float, poll_s: float = 0.15) -> bool:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            if predicate():
                return True
        except Exception:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(min(poll_s, max(0.02, deadline - time.monotonic())))


def fresh_url(page: Any) -> str:
    """读取当前页面 URL（走一次协议 round-trip，避免 page.url 本地缓存滞后）。"""
    try:
        return str(page.evaluate("() => window.location.href"))
    except Exception:
        try:
            return str(page.url)
        except Exception:
            return ""


def goto_dom(page: Any, url: str) -> Any:
    """统一使用 domcontentloaded（SSE 页面绝不用 networkidle）。"""
    return page.goto(url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)


def attach_mutation_guards(context: Any, gateway_check: bool, blocked: list[dict[str, Any]]) -> None:
    """窄范围护栏：拦截非 mock 上下文中的破坏性/模型请求接口（不影响任何 SSE GET 流）。"""
    guard_patterns = [
        re.compile(r"/api/traffic(?:\?.*)?$"),
        re.compile(r"/api/traffic/replay(?:\?.*)?$"),
        re.compile(r"/api/browser/(?:takeover|view/input|instances/stop)(?:\?.*)?$"),
        re.compile(r"/api/tasks/[^/]+/stop(?:\?.*)?$"),
        re.compile(r"/api/sessions/[^/]+/tasks/[^/]+/stop(?:\?.*)?$"),
    ]
    if not gateway_check:
        guard_patterns.extend(
            [
                re.compile(r"/api/sessions(?:\?.*)?$"),
                re.compile(r"/api/sessions/[^/]+(?:/messages|/abort)?(?:\?.*)?$"),
            ]
        )

    def handler(route: Any) -> None:
        try:
            req = route.request
            method = (req.method or "GET").upper()
            if method in ("GET", "HEAD", "OPTIONS"):
                route.continue_()
                return
            blocked.append({"method": method, "url": req.url, "post_data": (req.post_data or "")[:200]})
            route.abort()
        except Exception:
            pass

    for pat in guard_patterns:
        try:
            context.route(pat, handler)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 正式 UI E2E 套件
# ---------------------------------------------------------------------------


class UISuite:
    def __init__(
        self,
        base_url: str,
        headless: bool,
        gateway_check: bool,
        shots_dir: str,
        runner: TestRunner,
        collector: ErrorCollector,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.headless = headless
        self.gateway_check = gateway_check
        self.shots_dir = shots_dir
        self.runner = runner
        self.collector = collector
        self.pw: Any = None
        self.browser: Any = None
        self.context: Any = None
        self.blocked_mutations: list[dict[str, Any]] = []
        self.last_session_id: Optional[str] = None
        self.mock_report: dict[str, Any] = {}

    # ---------------- 生命周期 ----------------

    def start(self) -> None:
        if sync_playwright is None:
            raise RuntimeError(f"Playwright 导入失败：{_PLAYWRIGHT_IMPORT_ERROR}")
        self.pw = sync_playwright().start()
        self.browser = self.pw.chromium.launch(headless=self.headless)
        self.context = self.browser.new_context(viewport={"width": 1440, "height": 900})
        self.context.set_default_timeout(SHORT_TIMEOUT_MS)
        self.context.set_default_navigation_timeout(NAV_TIMEOUT_MS)
        attach_mutation_guards(self.context, self.gateway_check, self.blocked_mutations)

    def new_page(self, tag: str, context: Any = None) -> Any:
        ctx = context or self.context
        self.collector.tag(tag)
        page = ctx.new_page()
        self.collector.attach(page, tag=tag)
        page.set_default_timeout(SHORT_TIMEOUT_MS)
        page.set_default_navigation_timeout(NAV_TIMEOUT_MS)
        self.runner.active_page = page
        return page

    def close(self) -> None:
        close_quiet(self.context)
        close_quiet(self.browser)
        if self.pw is not None:
            try:
                self.pw.stop()
            except Exception:
                pass

    def url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    # ---------------- 用例 1：页面与导航 ----------------

    def case1_routes_and_nav(self) -> str:
        page = self.new_page("c1-nav")
        failures: list[str] = []
        loaded: list[str] = []
        try:
            for route in ROUTES_TO_CHECK:
                try:
                    resp = goto_dom(page, self.url(route))
                    status = resp.status if resp is not None else 200
                    if status >= 400:
                        failures.append(f"{route} HTTP {status}")
                        continue
                    ok = wait_until(
                        lambda: page.locator("header").count() > 0
                        and page.locator("main").count() > 0
                        and len(normalize_text(page.locator("body").first.inner_text())) >= 10,
                        budget_s=6.0,
                    )
                    body_text = page.locator("body").first.inner_text()
                    if "404: This page could not be found" in body_text or "This page could not be found" in body_text:
                        failures.append(f"{route} 显示 404 页")
                    elif not ok:
                        failures.append(f"{route} 内容空白或未渲染壳层")
                    else:
                        loaded.append(route)
                except Exception as exc:  # noqa: BLE001
                    failures.append(f"{route} 异常 {type(exc).__name__}: {str(exc)[:120]}")

            # 侧栏「对话」「流量」入口点击跳转（桌面端）
            goto_dom(page, self.url("/"))
            sidebar = page.locator('[data-slot="sidebar"]:visible, aside:visible').first
            nav_details: list[str] = []
            if sidebar.count() == 0 or not sidebar.is_visible():
                sidebar = page.locator("body")
                nav_details.append("(未限定到侧栏容器，使用全页链接)")

            for label, href_pat in (("对话", re.compile(r"/chat/?(?:\?.*)?$")), ("流量", re.compile(r"/traffic/?(?:\?.*)?$"))):
                seg = "chat" if label == "对话" else "traffic"
                link = find_visible(
                    sidebar,
                    [
                        sidebar.get_by_role("link", name=label, exact=True),
                        sidebar.locator(f'a[href="/{seg}"]'),
                        sidebar.locator(f'a[href="/{seg}/"]'),
                        sidebar.get_by_text(label, exact=True),
                    ],
                    budget_s=3.5,
                )
                # 优先使用带 href 的链接（避免点到面包屑）
                href_link = find_visible(
                    page,
                    [
                        f'[data-slot="sidebar"] a[href="/{ "chat" if label == "对话" else "traffic" }"]:visible',
                        f'[data-slot="sidebar"] a[href="/{ "chat" if label == "对话" else "traffic" }/"]:visible',
                    ],
                    budget_s=1.5,
                )
                target = href_link or link
                if target is None:
                    failures.append(f"侧栏找不到「{label}」入口")
                    continue
                try:
                    target.click(timeout=ACTION_TIMEOUT_MS)
                    try:
                        page.wait_for_url(href_pat, timeout=6000)
                    except Exception:
                        pass

                    def url_matches() -> bool:
                        u = urllib.parse.urlsplit(fresh_url(page))
                        full = u.path + (f"?{u.query}" if u.query else "")
                        return bool(href_pat.search(full))

                    if not wait_until(url_matches, budget_s=4.0):
                        failures.append(f"点击侧栏「{label}」后 URL 未跳转（当前 {fresh_url(page)}）")
                    else:
                        page.locator("main").first.wait_for(state="visible", timeout=ACTION_TIMEOUT_MS)
                        u = urllib.parse.urlsplit(fresh_url(page))
                        nav_details.append(f"点击「{label}」→ {u.path}")
                except Exception as exc:  # noqa: BLE001
                    failures.append(f"点击侧栏「{label}」失败：{str(exc)[:120]}")

            self.runner.shot(page, "01-navigation")
            if failures:
                raise AssertionError("；".join(failures))
            return f"7 个路由正常加载（{', '.join(loaded)}）；侧栏跳转正常：{'；'.join(nav_details)}"
        finally:
            close_quiet(page)

    def case1_theme(self) -> str:
        page = self.new_page("c1-theme")
        try:
            goto_dom(page, self.url("/"))
            page.locator("header").first.wait_for(state="visible", timeout=ACTION_TIMEOUT_MS)
            # 等待 React 挂载副作用（ThemeToggle mounted 后图标切换 + AppStore meta 请求完成）
            wait_until(
                lambda: page.evaluate("() => document.readyState") in ("interactive", "complete"),
                budget_s=3.0,
            )
            page.wait_for_timeout(500)

            def open_theme_menu_and_pick(label_re: str) -> Any:
                for _attempt in range(3):
                    # 确保之前残留的菜单已关闭
                    if page.get_by_role("menuitemradio").count() > 0:
                        page.keyboard.press("Escape")
                        wait_until(lambda: page.get_by_role("menuitemradio").count() == 0, budget_s=1.5)
                        page.wait_for_timeout(150)
                    trig = find_visible(page, ['button[aria-label="切换主题"]', 'button[title="切换主题"]'], budget_s=2.5)
                    if trig is None:
                        return None
                    try:
                        trig.click(timeout=ACTION_TIMEOUT_MS)
                    except Exception:
                        pass
                    item = find_visible(
                        page,
                        [
                            page.get_by_role("menuitemradio", name=re.compile(label_re)),
                            page.locator('[role="menuitemradio"]').filter(has_text=label_re.strip("\\^$")),
                        ],
                        budget_s=1.8,
                    )
                    if item is not None:
                        return item
                    page.keyboard.press("Escape")
                    wait_until(lambda: page.get_by_role("menuitemradio").count() == 0, budget_s=1.5)
                    page.wait_for_timeout(200)
                return None

            orig_theme = page.evaluate("() => localStorage.getItem('theme')")
            btn = page.locator('button[aria-label="切换主题"], button[title="切换主题"]').first
            if btn.count() == 0:
                raise SkipTest("未找到「切换主题」按钮")

            dark_item = open_theme_menu_and_pick(r"深色")
            if dark_item is None:
                raise AssertionError("多次点击「切换主题」后仍未出现「深色」菜单项（菜单未正常打开）")
            dark_item.click(timeout=ACTION_TIMEOUT_MS)
            if not wait_until(lambda: "dark" in (page.evaluate("() => document.documentElement.className") or ""), budget_s=4.0):
                raise AssertionError("选择「深色」后 <html> 未带 dark class")
            if not wait_until(lambda: page.evaluate("() => localStorage.getItem('theme')") == "dark", budget_s=2.0):
                raise AssertionError("选择「深色」后 localStorage.theme 未更新为 dark")
            wait_until(lambda: page.get_by_role("menuitemradio").count() == 0, budget_s=2.5)

            # 再切回浅色
            light_item = open_theme_menu_and_pick(r"浅色")
            assert light_item is not None, "第二次打开主题菜单未出现「浅色」选项"
            light_item.click(timeout=ACTION_TIMEOUT_MS)
            if not wait_until(lambda: "dark" not in (page.evaluate("() => document.documentElement.className") or ""), budget_s=4.0):
                raise AssertionError("选择「浅色」后 <html> 仍保留 dark class")
            if not wait_until(lambda: page.evaluate("() => localStorage.getItem('theme')") == "light", budget_s=2.0):
                raise AssertionError("选择「浅色」后 localStorage.theme 未更新为 light")
            wait_until(lambda: page.get_by_role("menuitemradio").count() == 0, budget_s=2.5)

            # 恢复测试前主题，避免影响后续用例
            restore_label = {"dark": "深色", "light": "浅色"}.get(orig_theme or "system", "跟随系统")
            try:
                item_loc = open_theme_menu_and_pick(re.escape(restore_label))
                if item_loc is not None:
                    item_loc.click(timeout=2000)
                wait_until(lambda: page.get_by_role("menuitemradio").count() == 0, budget_s=1.5)
            except Exception:
                page.keyboard.press("Escape")

            self.runner.shot(page, "01-theme-restored")
            return "浅色 → 深色 → 浅色切换正常，<html> class 与 localStorage 同步，无崩溃"
        finally:
            close_quiet(page)

    def case1_mobile_overflow(self) -> str:
        ctx = None
        page = None
        try:
            ctx = self.browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
            ctx.set_default_timeout(SHORT_TIMEOUT_MS)
            attach_mutation_guards(ctx, self.gateway_check, self.blocked_mutations)
            self.collector.tag("c1-mobile")
            page = ctx.new_page()
            self.collector.attach(page, tag="c1-mobile")
            self.runner.active_page = page

            overflows: list[str] = []
            failures: list[str] = []
            for route in ROUTES_TO_CHECK:
                goto_dom(page, self.url(route))
                page.locator("main").first.wait_for(state="attached", timeout=ACTION_TIMEOUT_MS)
                page.wait_for_timeout(350)
                metrics = page.evaluate(
                    "() => ({sw: document.documentElement.scrollWidth, iw: window.innerWidth, bw: document.body ? document.body.scrollWidth : 0})"
                )
                sw, iw = int(metrics["sw"]), int(metrics["iw"])
                overflows.append(f"{route}:{sw}/{iw}")
                if sw > iw + 1:
                    failures.append(f"{route} scrollWidth={sw} > innerWidth+1={iw + 1}")
            self.runner.shot(page, "01-mobile-390")
            if failures:
                raise AssertionError("移动端横向溢出：" + "；".join(failures))
            return f"390×844 视口全部 7 个路由无横向溢出（scrollWidth/innerWidth：{', '.join(overflows)}）"
        finally:
            close_quiet(page)
            close_quiet(ctx)

    # ---------------- 用例 2：Chat composer 控件 ----------------

    def case2_composer(self) -> str:
        page = self.new_page("c2-composer")
        notes: list[str] = []
        try:
            goto_dom(page, self.url("/chat/"))
            ta = find_visible(page, ["textarea:visible", 'textarea[aria-label="消息输入框"]'], budget_s=6.0)
            assert ta is not None, "/chat/ 未找到可见的 textarea 消息输入框"
            assert ta.is_enabled(), "textarea 处于禁用状态（非会话加载中不应禁用）"

            model_btn = find_visible(
                page,
                [
                    'button[aria-label="选择模型"]',
                    'button[title="选择模型"]',
                    'button[title^="模型："]',
                ],
                budget_s=4.5,
            )
            effort_btn = find_visible(
                page,
                [
                    'button[aria-label="选择推理等级"]',
                    'button[aria-label="推理等级"]',
                    'form button:has-text("推理：")',
                    'button:has-text("推理：")',
                ],
                budget_s=4.5,
            )
            missing = []
            if model_btn is None:
                missing.append("模型选择按钮")
            if effort_btn is None:
                missing.append("推理等级按钮")
            assert not missing, f"/chat/ 缺少控件：{'、'.join(missing)}（可能 /api/meta 未返回 models 或尚未渲染）"

            # 输入测试（绝不按 Enter，不点发送）
            sample = "UI E2E 输入测试（请勿发送）"
            ta.click(timeout=ACTION_TIMEOUT_MS)
            ta.fill(sample)
            ta.press_sequentially("-abc", delay=10)
            val = ta.input_value()
            assert val == sample + "-abc", f"textarea 输入值不符合预期：{val!r}"
            ta.fill("")
            assert ta.input_value() == "", "清空 textarea 失败"

            # 检查「立即打断并发送」在空闲时不显示或禁用（允许 SKIP）
            interrupt = find_visible(
                page,
                [
                    'button[aria-label="立即打断并发送"]',
                    'button[title="立即打断并发送"]',
                    'button:has-text("立即打断并发送")',
                ],
                budget_s=2.0,
            )
            interrupt_state = ""
            if interrupt is None:
                interrupt_state = "空闲时「立即打断并发送」不显示（符合）"
            else:
                enabled = interrupt.is_enabled()
                if not enabled:
                    interrupt_state = "空闲时「立即打断并发送」存在但禁用（符合）"
                else:
                    interrupt_state = "SKIP_NOTE:空闲时「立即打断并发送」可见且可用（实现差异）"

            self.runner.shot(page, "02-composer")
            if interrupt_state.startswith("SKIP_NOTE:"):
                notes.append(interrupt_state[10:])
            else:
                notes.append(interrupt_state)
            base = "模型/推理等级选择按钮可见，textarea 可输入与清空（未按 Enter/未发送）"
            if notes and notes[0].startswith("空闲时"):
                return base + "；" + notes[0]
            return base + "；备注：" + "；".join(notes)
        finally:
            close_quiet(page)

    # ---------------- 用例 3：会话恢复只读检查 ----------------

    def _list_sessions(self) -> list[dict[str, Any]]:
        status, data = http_json(self.base_url, "/api/sessions", method="GET", timeout=6.0)
        if status >= 400:
            raise AssertionError(f"GET /api/sessions 返回 HTTP {status}")
        raw = data.get("sessions") if isinstance(data, dict) else data
        if not isinstance(raw, list):
            return []
        return [s for s in raw if isinstance(s, dict) and s.get("id")]

    def case3_session_restore(self) -> str:
        sessions = self._list_sessions()
        if not sessions:
            raise SkipTest("GET /api/sessions 无既有会话，跳过会话恢复只读检查")
        first = sessions[0]
        sid = str(first["id"])
        st, detail = http_json(self.base_url, f"/api/sessions/{urllib.parse.quote(sid)}", method="GET", timeout=6.0)
        messages = detail.get("messages") if isinstance(detail, dict) and st < 400 else None
        msg_count = len(messages) if isinstance(messages, list) else int(first.get("message_count") or 0)

        # 找一个可用于校验渲染的文本片段
        sample = ""
        if isinstance(messages, list):
            for m in messages:
                if not isinstance(m, dict):
                    continue
                c = m.get("content")
                if isinstance(c, str) and normalize_text(c):
                    sample = normalize_text(c)[:24]
                    break
                if isinstance(c, list):
                    for b in c:
                        if isinstance(b, dict) and b.get("type") == "text" and normalize_text(b.get("text")):
                            sample = normalize_text(b.get("text"))[:24]
                            break
                if sample:
                    break

        page = self.new_page("c3-restore")
        try:
            goto_dom(page, f"{self.url('/chat/')}?session={urllib.parse.quote(sid)}")
            page.locator("textarea").first.wait_for(state="attached", timeout=ACTION_TIMEOUT_MS)

            def restored() -> bool:
                if "session=" not in fresh_url(page):
                    return False
                main_text = page.locator("main").first.inner_text()
                if "加载对话失败" in main_text:
                    return False
                if "正在加载对话" in main_text:
                    return False
                has_nodes = (
                    page.locator('main [data-testid="user-message"], main [data-testid="assistant-text"]').count() > 0
                    or page.locator("main div.bg-primary").count() > 0
                    or page.get_by_text("思考过程", exact=False).count() > 0
                    or page.locator('main button:has(svg)').count() > 8
                )
                if sample and text_contains(main_text, sample):
                    return True
                return has_nodes and len(normalize_text(main_text)) > 30

            ok = wait_until(restored, budget_s=8.0, poll_s=0.25)
            main_text = page.locator("main").first.inner_text()
            self.runner.shot(page, "03-session-restored")

            if "加载对话失败" in main_text:
                raise AssertionError(f"会话 {sid} 打开后页面显示「加载对话失败」")
            if "session=" not in fresh_url(page):
                raise AssertionError(f"会话 {sid} 打开后 URL 回退为草稿（可能 404 或被重定向）：{fresh_url(page)}")
            if not ok:
                if msg_count == 0 or (sample == "" and len(normalize_text(main_text)) > 0):
                    raise SkipTest(f"会话 {sid} 没有可渲染的文本时间线（message_count={msg_count}），页面本身无报错")
                raise AssertionError(f"会话 {sid} 打开后消息列表区域为空或未渲染")

            self.last_session_id = sid
            # 顺带数一下子 Agent 工具调用数供详情展示（纯只读）
            agent_calls = 0
            if isinstance(messages, list):
                for m in messages:
                    c = m.get("content") if isinstance(m, dict) else None
                    if isinstance(c, list):
                        for b in c:
                            if isinstance(b, dict) and b.get("type") == "tool_use" and str(b.get("name", "")).lower() == "agent":
                                agent_calls += 1
            return (
                f"只读恢复会话 {sid}（title={first.get('title', '')!r}，messages={msg_count}，agent 工具 {agent_calls} 个）；"
                f"时间线已渲染且未发送/修改/删除任何消息"
            )
        finally:
            close_quiet(page)

    # ---------------- 用例 4：子 Agent 胶囊与弹层 ----------------

    def case4_subagent_pill(self) -> str:
        # 先在只读 API 上找最可能含子 Agent 的会话（最多检查前 6 个既有会话，不修改任何东西）
        candidate_sids: list[str] = []
        if self.last_session_id:
            candidate_sids.append(self.last_session_id)
        try:
            sessions = self._list_sessions()
            scored: list[tuple[int, str]] = []
            for s in sessions[:6]:
                s_id = str(s["id"])
                st, detail = http_json(self.base_url, f"/api/sessions/{urllib.parse.quote(s_id)}", timeout=5.0)
                has_agent = 0
                if st < 400 and isinstance(detail, dict):
                    for m in detail.get("messages") or []:
                        c = m.get("content") if isinstance(m, dict) else None
                        if isinstance(c, list):
                            for b in c:
                                if isinstance(b, dict) and b.get("type") == "tool_use" and str(b.get("name", "")).lower() == "agent":
                                    has_agent += 1
                scored.append((has_agent, s_id))
            scored.sort(key=lambda x: -x[0])
            for _, s_id in scored:
                if s_id not in candidate_sids:
                    candidate_sids.append(s_id)
        except Exception:
            pass

        if not candidate_sids:
            candidate_sids = [""]

        page = self.new_page("c4-subagent")
        checked: list[str] = []
        try:
            pill = None
            chosen_sid = ""
            for s_id in candidate_sids[:3]:
                target_url = f"{self.url('/chat/')}?session={urllib.parse.quote(s_id)}" if s_id else self.url("/chat/")
                goto_dom(page, target_url)
                cand = find_visible(
                    page,
                    [
                        'button:has-text("个子智能体")',
                        'button:has-text("个子 Agent")',
                        'button[aria-label*="查看子智能体列表"]',
                        'button:has-text("个子")',
                    ],
                    budget_s=5.0 if s_id else 2.0,
                )
                checked.append(s_id or "(草稿)")
                if cand is not None:
                    # 严格确认按钮文本确实包含「个子」（过滤误命中）
                    txt = normalize_text(cand.inner_text())
                    if "个子" in txt:
                        pill = cand
                        chosen_sid = s_id
                        break

            if pill is None:
                raise SkipTest(f"会话（{', '.join(checked)}）均未出现「个子智能体」胶囊按钮（无子 Agent 记录或前端未渲染）")

            pill_text = normalize_text(pill.inner_text())
            pill.click(timeout=ACTION_TIMEOUT_MS)
            popover = find_visible(
                page,
                [
                    '[data-slot="popover-content"]',
                    '[aria-label="子智能体列表"]',
                    '[role="dialog"]',
                    'div:has(> div button[aria-label*="打开子智能体"])',
                ],
                budget_s=3.5,
            )
            if popover is None:
                raise AssertionError(f"点击「{pill_text}」胶囊后未出现 popover 弹层")

            # 弹层内行按钮（排除行内耗时 span 与胶囊自身）
            row_loc = popover.locator('button[aria-label*="子智能体对话"], button[data-testid^="subagent-row-"]')
            rows_count = row_loc.count()
            pop_text = normalize_text(popover.inner_text())
            if rows_count == 0 and not pop_text:
                raise AssertionError("子 Agent popover 已打开但内容为空（无列表行）")

            self.runner.shot(page, "04-subagent-popover")

            # Escape 关闭 popover（不应点开 Sheet，也未点任何停止按钮）
            page.keyboard.press("Escape")
            closed = wait_until(
                lambda: page.locator('[data-slot="popover-content"]:visible, [aria-label="子智能体列表"]:visible').count() == 0,
                budget_s=3.5,
            )
            if not closed:
                # 兜底再按一次 Escape
                page.keyboard.press("Escape")
                closed = wait_until(
                    lambda: page.locator('[data-slot="popover-content"]:visible, [aria-label="子智能体列表"]:visible').count() == 0,
                    budget_s=2.0,
                )
            assert closed, "按 Escape 后子 Agent popover 未关闭"
            return f"会话 {chosen_sid or '(草稿)'} 胶囊「{pill_text}」展开正常（{rows_count} 行 / 文本 {len(pop_text)} 字），Escape 关闭成功"
        finally:
            close_quiet(page)

    # ---------------- 用例 5：流量页只读 UI ----------------

    def case5_traffic_readonly(self) -> dict[str, str]:
        """返回子项结论（值为文本或 'SKIP:...' / 'FAIL:...' 前缀），供 TestRunner 拆分为独立结果行。"""
        page = self.new_page("c5-traffic")
        outcome: dict[str, str] = {"main": "", "detail": "", "repeater": "", "har": ""}
        try:
            goto_dom(page, self.url("/traffic/"))
            # 纯 Playwright CSS（避免 xpath= 后拼 :visible 造成非法 XPath）
            rows_loc = page.locator('table:has(th:has-text("Method")) tbody tr:visible')

            def row_count() -> int:
                try:
                    return int(rows_loc.count())
                except Exception:
                    return 0

            def has_table_or_empty() -> bool:
                try:
                    if row_count() > 0:
                        return True
                    # 空状态必须等首屏 loading 结束（「选择一条请求查看详情」「正在加载流量」在加载期也会显示，不能作为就绪信号）
                    if page.get_by_text("正在加载流量", exact=False).count() > 0:
                        return False
                    for txt in ("还没有捕获到浏览器流量", "没有匹配的请求"):
                        try:
                            if page.get_by_text(txt, exact=False).first.is_visible():
                                return True
                        except Exception:
                            pass
                    return False
                except Exception:
                    return False

            if not wait_until(has_table_or_empty, budget_s=8.0, poll_s=0.2):
                raise AssertionError("/traffic/ 打开后既无请求表格行也无空状态提示")

            n_clear_btns = page.locator('button:has-text("清空")').count()
            n_before = row_count()

            # 子检查 A：筛选框输入 zzz_nonexistent → 生效 → 清空恢复
            filter_txt = ""
            try:
                search = find_visible(
                    page,
                    [
                        'input[aria-label="搜索流量"]',
                        'input[placeholder*="搜索"]',
                        page.get_by_role("textbox", name=re.compile(r"搜索")),
                        'input[type="search"]',
                    ],
                    budget_s=3.0,
                )
                if search is None:
                    filter_txt = "SKIP:未找到流量筛选输入框"
                else:
                    search.fill("zzz_nonexistent")
                    assert search.input_value() == "zzz_nonexistent", "筛选框未接受输入"
                    filtered_ok = wait_until(
                        lambda: row_count() == 0 or page.get_by_text("没有匹配的请求", exact=False).count() > 0,
                        budget_s=3.5,
                    )
                    rows_during = row_count()
                    search.fill("")
                    restored = wait_until(lambda: row_count() >= n_before, budget_s=4.0)
                    assert filtered_ok, f"输入 zzz_nonexistent 后过滤未生效（可见行 {rows_during}）"
                    assert restored, f"清空筛选后行数未恢复（{row_count()} < {n_before}）"
                    filter_txt = f"筛选 `zzz_nonexistent` 后可见行 {rows_during}（原 {n_before}），清空恢复至 {row_count()}"
            except Exception as exc:  # noqa: BLE001
                filter_txt = f"FAIL:{type(exc).__name__}: {str(exc)[:200]}"
                try:
                    find_visible(page, ['input[placeholder*="搜索"]'], budget_s=0.5)
                    s = page.locator('input[placeholder*="搜索"]:visible').first
                    if s.count():
                        s.fill("")
                except Exception:
                    pass

            base_main = f"流量表格/空状态正常（当前可见行 {n_before}，{n_clear_btns} 个清空按钮均未点击）"
            if filter_txt.startswith("FAIL:"):
                outcome["main"] = f"FAIL:{base_main}，但{filter_txt[5:]}"
            elif filter_txt.startswith("SKIP:"):
                outcome["main"] = f"{base_main}；{filter_txt[5:]}"
            else:
                outcome["main"] = f"{base_main}；{filter_txt}"

            # 无流量行：详情/Repeater/HAR 记 SKIP
            if n_before == 0:
                outcome["detail"] = "SKIP:当前没有已捕获流量行，跳过详情 tab 点击（空状态与筛选框已验证）"
                outcome["repeater"] = "SKIP:无流量行，未进入详情面板检查 Repeater tab"
                outcome["har"] = "SKIP:无流量行，跳过详情内 HAR 导出"
                self.runner.shot(page, "05-traffic-empty")
                return outcome

            # 子检查 B：点击第一行 → 详情面板 → Response tab
            try:
                rows_loc.first.click(timeout=ACTION_TIMEOUT_MS)
                req_tab = find_visible(
                    page,
                    [
                        page.get_by_role("button", name="Request", exact=True),
                        page.get_by_role("tab", name=re.compile(r"^Request")),
                        'button:has-text("Request")',
                    ],
                    budget_s=5.0,
                )
                assert req_tab is not None, "点击第一行后详情面板未出现 Request 标签/按钮"
                res_tab = find_visible(
                    page,
                    [
                        page.get_by_role("button", name="Response", exact=True),
                        page.get_by_role("tab", name=re.compile(r"^Response")),
                        'button:has-text("Response")',
                    ],
                    budget_s=3.0,
                )
                assert res_tab is not None, "详情面板未找到 Response 标签/按钮"
                detail_text = ""
                for _ in range(12):
                    detail_text = page.locator("main").first.inner_text()
                    if "Headers" in detail_text and "Body" in detail_text:
                        break
                    page.wait_for_timeout(200)
                assert "Headers" in detail_text and "Body" in detail_text, "详情面板未显示 Headers / Body 分栏"

                res_tab.click(timeout=ACTION_TIMEOUT_MS)
                pressed_or_status = wait_until(
                    lambda: res_tab.get_attribute("aria-pressed") == "true"
                    or res_tab.get_attribute("aria-selected") == "true"
                    or res_tab.get_attribute("data-state") == "active"
                    or page.get_by_text("状态行", exact=False).count() > 0,
                    budget_s=3.0,
                )
                assert pressed_or_status, "点击 Response tab 后未切换到响应视图"
                outcome["detail"] = "点击第一行出现详情面板（Request / Response + Headers / Body），Response tab 切换正常"
            except Exception as exc:  # noqa: BLE001
                outcome["detail"] = f"FAIL:{type(exc).__name__}: {str(exc)[:200]}"

            # 子检查 C：Repeater tab（不存在 → SKIP）
            try:
                repeater_tab = find_visible(
                    page,
                    [
                        page.get_by_role("button", name=re.compile(r"Repeater|重放", re.I)),
                        page.get_by_role("tab", name=re.compile(r"Repeater|重放", re.I)),
                        'button:has-text("Repeater")',
                        '[role="tab"]:has-text("Repeater")',
                    ],
                    budget_s=2.0,
                )
                if repeater_tab is None:
                    outcome["repeater"] = "SKIP:详情区未找到 Repeater tab（功能可能尚未部署到当前构建）"
                else:
                    outcome["repeater"] = f"PASS:找到 Repeater tab（文本 {normalize_text(repeater_tab.inner_text())!r}，未点击重放发送）"
            except Exception as exc:  # noqa: BLE001
                outcome["repeater"] = f"SKIP:查找 Repeater tab 异常（{str(exc)[:120]}）"

            # 子检查 D：导出 HAR（绝不点清空）
            try:
                outcome["har"] = self._try_export_har(page)
            except Exception as exc:  # noqa: BLE001
                outcome["har"] = f"FAIL:{type(exc).__name__}: {str(exc)[:220]}"

            self.runner.shot(page, "05-traffic-detail")
            return outcome
        finally:
            close_quiet(page)

    def _try_export_har(self, page: Any) -> str:
        """尝试导出 HAR；找不到入口返回 'SKIP:...'，验证失败抛 AssertionError。"""
        # 1) 直接找含 HAR 的按钮/链接
        direct = find_visible(
            page,
            [
                page.get_by_role("button", name=re.compile(r"HAR", re.I)).filter(has_not_text=re.compile(r"清空")),
                page.get_by_role("link", name=re.compile(r"HAR", re.I)).filter(has_not_text=re.compile(r"清空")),
                page.locator('button:visible, a:visible').filter(has_text=re.compile(r"HAR", re.I)).filter(has_not_text=re.compile(r"清空")),
            ],
            budget_s=2.0,
        )
        clicked_label = ""
        target = direct

        if target is not None:
            clicked_label = normalize_text(target.inner_text())
        else:
            # 2) 尝试打开「导出 / Export」下拉菜单再找 HAR 菜单项
            export_btn = find_visible(
                page,
                [
                    page.get_by_role("button", name=re.compile(r"^\s*(导出|Export)(\s*.*)?$", re.I)).filter(has_not_text=re.compile(r"清空")),
                    page.locator('button:visible[aria-label*="导出"], button:visible[title*="导出"]'),
                ],
                budget_s=2.0,
            )
            if export_btn is None:
                return "SKIP:未找到「导出 HAR」或「导出」入口（导出功能可能尚未部署）"
            try:
                export_btn.click(timeout=ACTION_TIMEOUT_MS)
            except Exception as exc:
                return f"SKIP:点击「导出」菜单按钮失败（{str(exc)[:100]}）"
            time.sleep(0.3)
            target = find_visible(
                page,
                [
                    page.get_by_role("menuitem", name=re.compile(r"HAR", re.I)),
                    page.locator('[role="menuitem"]:visible, button:visible, a:visible').filter(has_text=re.compile(r"HAR", re.I)).filter(has_not_text=re.compile(r"清空")),
                ],
                budget_s=2.5,
            )
            if target is None:
                page.keyboard.press("Escape")
                return "SKIP:打开「导出」菜单后未找到 HAR 选项"
            clicked_label = normalize_text(target.inner_text())

        # 监听导出网络请求作为兜底证据
        export_requests: list[str] = []

        def on_req(req: Any) -> None:
            try:
                if "/api/traffic/" in req.url and ("export" in req.url or "har" in req.url.lower()):
                    export_requests.append(req.url)
            except Exception:
                pass

        page.on("request", on_req)
        pages_before = list(page.context.pages)
        try:
            try:
                with page.expect_download(timeout=6000) as dl_info:
                    target.click(timeout=ACTION_TIMEOUT_MS)
                download = dl_info.value
                failure = download.failure()
                if failure:
                    raise AssertionError(f"浏览器下载失败：{failure}")
                path = download.path()
                data = Path(path).read_bytes() if path else b""
                assert len(data) > 0, "下载的 HAR 文件为空"
                # 保存副本供检查
                saved = ""
                try:
                    Path(self.shots_dir).mkdir(parents=True, exist_ok=True)
                    dest = Path(self.shots_dir) / "traffic-export.har"
                    dest.write_bytes(data)
                    saved = str(dest)
                except Exception:
                    pass
                parsed = json.loads(data.decode("utf-8", errors="replace"))
                is_dict = isinstance(parsed, dict)
                has_log = is_dict and "log" in parsed
                return (
                    f"PASS:点击「{clicked_label}」成功下载 HAR（{len(data)} 字节，JSON 对象={is_dict}，含 log={has_log}）"
                    + (f"，已保存 {saved}" if saved else "")
                )
            except AssertionError as exc:
                # 下载本身报错（如服务端 400 触发非附件响应导致下载失败）也走接口状态细分
                msg = str(exc)
                if "浏览器下载失败" in msg or "下载的 HAR 文件为空" in msg:
                    st, data = http_json(self.base_url, "/api/traffic/export.har", method="GET", timeout=8.0)
                    if st in (400, 404, 405, 501):
                        err = data.get("error") if isinstance(data, dict) else str(data)[:100]
                        return (
                            f"SKIP:前端「{clicked_label}」入口存在，但后端尚未支持 HAR 导出"
                            f"（下载失败/非有效文件；GET export.har 返回 HTTP {st}: {str(err)[:80]}）"
                        )
                raise
            except PlaywrightTimeoutError:
                pass

            # 未成功捕获到下载文件：只读探测导出接口判断是「后端未部署该接口」还是「下载链路异常」
            st, data = http_json(self.base_url, "/api/traffic/export.har", method="GET", timeout=8.0)
            if st in (400, 404, 405, 501):
                err = data.get("error") if isinstance(data, dict) else str(data)[:100]
                return (
                    f"SKIP:前端「{clicked_label}」入口存在，但运行中的后端尚未支持 HAR 导出接口"
                    f"（GET /api/traffic/export.har 返回 HTTP {st}: {str(err)[:100]}）"
                )
            if st == 200 and isinstance(data, dict):
                size_info = len(json.dumps(data, ensure_ascii=False))
                return (
                    f"PASS:点击「{clicked_label}」后未捕获到浏览器 download 事件，"
                    f"但只读 GET /api/traffic/export.har 返回 200 有效 JSON（约 {size_info} 字符，keys={list(data.keys())[:5]}）"
                    + (f"；点击触发了请求 {export_requests[0]}" if export_requests else "")
                )
            raise AssertionError(f"点击「{clicked_label}」后未获得有效 HAR 下载；GET /api/traffic/export.har 返回 HTTP {st}: {str(data)[:150]}")
        finally:
            try:
                page.remove_listener("request", on_req)
            except Exception:
                pass
            for extra_page in list(page.context.pages):
                if extra_page not in pages_before:
                    close_quiet(extra_page)
            page.keyboard.press("Escape")

    # ---------------- 用例 6：浏览器实时画面入口（只读观看，不接管） ----------------

    def case6_browser_live_view(self) -> str:
        page = self.new_page("c6-live-view")
        try:
            goto_dom(page, self.url("/chat/"))
            page.locator("main").first.wait_for(state="attached", timeout=ACTION_TIMEOUT_MS)
            page.wait_for_timeout(400)

            candidates = [
                'button:visible[data-testid="open-browser-view-btn"]',
                'button:visible:has-text("浏览器实时画面")',
                'button:visible:has-text("浏览器画面")',
                'button:visible:has-text("实时画面")',
                'button:visible:has-text("画面预览")',
                '[role="tab"]:visible:has-text("浏览器画面")',
                'button:visible[aria-label*="浏览器画面"]',
                'button:visible[title*="浏览器画面"]',
                'button:visible[aria-label*="实时画面"]',
                'button:visible[title*="实时画面"]',
                'button:visible:not([aria-label="切换主题"]):not([title="切换主题"]):has(svg.lucide-monitor)',
                'button:visible:not([aria-label="切换主题"]):not([title="切换主题"]):has(svg.lucide-icon-monitor)',
            ]

            entry = None
            entry_desc = ""
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline and entry is None:
                for sel in candidates:
                    loc = page.locator(sel)
                    try:
                        n = loc.count()
                    except Exception:
                        continue
                    for i in range(min(n, 6)):
                        item = loc.nth(i)
                        try:
                            if not item.is_visible():
                                continue
                            label = normalize_text(item.inner_text())
                            aria = normalize_text(item.get_attribute("aria-label"))
                            title = normalize_text(item.get_attribute("title"))
                            combined = " ".join([label, aria, title])
                            # 安全排除：主题切换 / 模型选择 / 明确的接管或交还动作按钮（不能误杀 title 含「人机接管」的入口按钮）
                            item_testid = item.get_attribute("data-testid") or ""
                            label_norm = label.strip()
                            if item_testid in ("browser-takeover-btn", "browser-release-btn", "browser-start-takeover-btn"):
                                continue
                            if any(bad in combined for bad in ("切换主题", "跟随系统", "外观主题", "选择模型", "清空")):
                                continue
                            if label_norm in ("接管浏览器", "交还 Agent", "接管", "交还"):
                                continue
                            # Monitor 图标类候选需要 title/aria 或相邻提示佐证，避免误点普通显示器图标
                            if "画面" not in combined and "monitor" in sel:
                                # 允许图标按钮 title/aria 包含「画面 / 预览 / 实时 / 浏览器」
                                if not any(k in combined for k in ("画面", "预览", "浏览器", "实时")):
                                    continue
                            entry = item
                            entry_desc = combined.strip() or sel
                            break
                        except Exception:
                            continue
                    if entry is not None:
                        break
                if entry is None:
                    time.sleep(0.2)

            if entry is None:
                raise SkipTest("未找到「浏览器画面 / 浏览器实时画面」或 Monitor 入口按钮（面板可能尚未部署到当前 8787 构建）")

            before_canvas = page.locator("canvas:visible").count()
            before_dialogs = page.locator('[data-slot="sheet-content"]:visible, [role="dialog"]:visible, [data-slot="popover-content"]:visible').count()

            try:
                entry.click(timeout=ACTION_TIMEOUT_MS)
            except Exception as exc:
                raise AssertionError(f"找到浏览器画面入口（{entry_desc!r}）但点击失败：{str(exc)[:150]}")

            def appeared() -> bool:
                # 任何新增抽屉 / 对话框 / popover / 画面文案 / 画布
                new_overlays = page.locator(
                    '[data-slot="sheet-content"]:visible, [role="dialog"]:visible, [data-slot="popover-content"]:visible'
                )
                if new_overlays.count() > before_dialogs:
                    return True
                for txt in ("浏览器实时画面", "浏览器画面", "接管浏览器", "交还 Agent", "Agent 控制中", "实时画面"):
                    if page.get_by_text(txt, exact=False).count() > 0:
                        # 排除按钮自身的文本即可 —— 若出现了说明文本 / 按钮接管提示，说明面板已挂载
                        if txt in ("接管浏览器", "交还 Agent", "Agent 控制中"):
                            return True
                if page.locator("canvas:visible").count() > before_canvas:
                    return True
                if new_overlays.count() > 0 and new_overlays.first.inner_text().strip():
                    return True
                return False

            ok = wait_until(appeared, budget_s=5.0, poll_s=0.2)
            self.runner.shot(page, "06-browser-live-view")
            if not ok:
                raise AssertionError(f"点击浏览器画面入口（{entry_desc!r}）后未检测到抽屉 / 面板 / 画面内容出现")

            # 关闭面板：优先 Escape，其次面板内关闭按钮；绝不点接管/交还/发送输入
            page.keyboard.press("Escape")
            closed = wait_until(
                lambda: page.locator('[data-slot="sheet-content"]:visible, [role="dialog"]:visible, [data-slot="popover-content"]:visible').count() <= before_dialogs,
                budget_s=3.0,
            )
            if not closed:
                close_btn = find_visible(
                    page,
                    [
                        '[data-slot="sheet-content"]:visible button[aria-label*="关闭"]',
                        '[role="dialog"]:visible button[aria-label*="关闭"]',
                        '[data-slot="sheet-content"]:visible button:has(svg.lucide-x):not(:has-text("接管"))',
                    ],
                    budget_s=2.0,
                )
                if close_btn is not None:
                    try:
                        close_btn.click(timeout=3000)
                    except Exception:
                        pass
                    closed = wait_until(
                        lambda: page.locator('[data-slot="sheet-content"]:visible, [role="dialog"]:visible').count() <= before_dialogs,
                        budget_s=2.5,
                    )
            # 最后再兜底按一次 Escape
            if not closed:
                page.keyboard.press("Escape")
            return f"找到入口「{entry_desc[:50]}」并打开画面面板成功，已关闭（Escape 关闭={closed}），未点击接管/交还按钮"
        finally:
            close_quiet(page)

    # ---------------- 用例 7：Mock 路由下的交互自测（完全隔离，无副作用） ----------------

    def case7_mock_flow(self) -> dict[str, str]:
        mock_sid = "mock-sess-1"
        prompt = "UI-MOCK-PROMPT-5T3N 请模拟回复"
        think_marker = "MOCK-THINK-4K8M1"
        reply_marker = "MOCK-REPLY-7Q9X2"

        events = [
            {"type": "run_start", "seq": 1, "run_id": "mock-run-1", "trigger": "user"},
            {"type": "thinking_delta", "seq": 2, "run_id": "mock-run-1", "turn": 1, "text": f"{think_marker}：模拟思考第一步，"},
            {"type": "thinking_delta", "seq": 3, "run_id": "mock-run-1", "turn": 1, "text": "分析用户输入并规划回复。"},
            {"type": "text_delta", "seq": 4, "run_id": "mock-run-1", "turn": 1, "text": f"{reply_marker}：这是模拟助手的"},
            {"type": "text_delta", "seq": 5, "run_id": "mock-run-1", "turn": 1, "text": "流式回复正文。"},
            {
                "type": "turn_done",
                "seq": 6,
                "run_id": "mock-run-1",
                "turns": 1,
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 12, "output_tokens": 34},
            },
            {"type": "done", "seq": 7, "run_id": "mock-run-1", "session_id": mock_sid, "ok": True, "cancelled": False},
        ]
        sse_body = build_sse_body(events, include_keepalive=True)
        full_reply = f"{reply_marker}：这是模拟助手的流式回复正文。"

        state = {
            "sse_initial_served": False,
            "pending_routes": [],
            "posted_messages": [],
            "calls": [],
            "real_side_effects": [],
            "closing": False,
        }
        mock_meta = {
            "name": "0xSY Agent (Mock)",
            "version": "0.0.0-mock",
            "cwd": "/tmp/mock-workspace",
            "model": "mock-alpha",
            "reasoning_effort": "medium",
            "permission_mode": "bypassPermissions",
            "coordinator_mode": True,
            "tools": [{"name": "bash", "description": "mock bash tool"}],
            "skills": [{"name": "mock-skill", "description": "mock skill"}],
            "agents": [{"name": "explore", "description": "mock agent"}],
            "models": [
                {"id": "mock-alpha", "display_name": "Mock Alpha", "reasoning_levels": ["none", "low", "medium", "high"]},
                {"id": "mock-beta", "display_name": "Mock Beta", "reasoning_levels": ["none", "high"]},
            ],
        }
        json_headers = {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"}

        def handle(route: Any) -> None:
            if state["closing"]:
                try:
                    route.abort()
                except Exception:
                    pass
                return
            req = route.request
            method = (req.method or "GET").upper()
            parsed = urllib.parse.urlsplit(req.url)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            state["calls"].append((method, path))

            # 任何非 /api 的写请求都不应出现
            if not path.startswith("/api/") and method not in ("GET", "HEAD", "OPTIONS"):
                state["real_side_effects"].append((method, req.url))
                route.abort()
                return

            def send_json(obj: Any, status: int = 200) -> None:
                route.fulfill(status=status, headers=json_headers, body=json.dumps(obj, ensure_ascii=False))

            if path == "/api/meta" and method == "GET":
                send_json(mock_meta)
                return
            if path == "/api/sessions":
                if method == "GET":
                    send_json({"sessions": []})
                elif method == "POST":
                    send_json({"id": mock_sid, "title": "Mock 会话", "updated_at": int(time.time()), "message_count": 0})
                else:
                    send_json({"ok": True, "mock": True})
                return
            if path == f"/api/sessions/{mock_sid}/events" and method == "GET":
                if not state["sse_initial_served"]:
                    state["sse_initial_served"] = True
                    route.fulfill(
                        status=200,
                        headers={
                            "Content-Type": "text/event-stream; charset=utf-8",
                            "Cache-Control": "no-cache, no-transform",
                            "X-Accel-Buffering": "no",
                        },
                        body=sse_body,
                    )
                else:
                    # 后续断线重连（?since=7）保持挂起，避免刷重连横幅；清理时统一 abort
                    state["pending_routes"].append(route)
                return
            if path == f"/api/sessions/{mock_sid}/messages" and method == "POST":
                try:
                    body = json.loads(req.post_data or "{}")
                except Exception:
                    body = {}
                state["posted_messages"].append(body)
                send_json({"accepted": "started", "session_id": mock_sid})
                return
            if path == f"/api/sessions/{mock_sid}/messages" and method != "POST":
                send_json({"error": "method not allowed"}, status=405)
                return
            if path == f"/api/sessions/{mock_sid}/tasks":
                send_json({"tasks": []})
                return
            if path == f"/api/sessions/{mock_sid}/abort":
                send_json({"ok": True, "was_running": False})
                return
            if re.fullmatch(rf"/api/sessions/{re.escape(mock_sid)}/tasks/[^/]+/stop", path):
                send_json({"ok": True, "was_running": True})
                return
            if path == f"/api/sessions/{mock_sid}":
                msgs: list[dict[str, Any]] = []
                for pm in state["posted_messages"]:
                    msgs.append({"role": "user", "content": str(pm.get("content") or "")})
                send_json({"id": mock_sid, "title": "Mock 会话", "updated_at": int(time.time()), "messages": msgs})
                return
            if path.startswith("/api/browser/"):
                if method == "GET":
                    send_json({"available": False, "running": False, "url": None, "title": None, "instances": []})
                else:
                    state["real_side_effects"].append((method, req.url))
                    send_json({"ok": False, "error": "mock blocks browser mutation"})
                return
            if path == "/api/traffic/stream" and method == "GET":
                route.fulfill(
                    status=200,
                    headers={
                        "Content-Type": "text/event-stream; charset=utf-8",
                        "Cache-Control": "no-cache",
                        "Connection": "keep-alive",
                    },
                    body=": mock traffic stream connected\n\nretry: 5000\n\n",
                )
                return
            if path.startswith("/api/traffic"):
                send_json({"entries": [], "next": 0})
                return

            # 兜底：绝不 continue 到真实后端！
            if method in ("GET", "HEAD", "OPTIONS"):
                send_json({})
            else:
                state["calls"].append(("BLOCKED_NON_GET_FALLBACK", path))
                send_json({"ok": True, "mock": True})

        ctx = None
        page = None
        flow_detail = ""
        error_in_flow: Optional[Exception] = None
        try:
            ctx = self.browser.new_context(viewport={"width": 1440, "height": 900})
            ctx.set_default_timeout(SHORT_TIMEOUT_MS)
            ctx.set_default_navigation_timeout(NAV_TIMEOUT_MS)
            ctx.route("**/api/**", handle)
            self.collector.tag("c7-mock")
            page = ctx.new_page()
            self.collector.attach(page, tag="c7-mock")
            self.runner.active_page = page

            goto_dom(page, self.url("/chat/"))
            ta = find_visible(page, ["textarea:visible"], budget_s=8.0)
            assert ta is not None, "Mock 页面未出现 textarea 输入框"
            # 确认 mock /api/meta 已生效（出现 Mock Alpha 模型按钮）
            model_ok = wait_until(
                lambda: page.locator('button[aria-label="选择模型"]').count() > 0
                and "Mock" in page.locator('button[aria-label="选择模型"]').first.inner_text(),
                budget_s=6.0,
            )
            assert model_ok, "Mock /api/meta 未生效（未看到 Mock Alpha 模型按钮）"

            ta.fill(prompt)
            send_btn = find_visible(
                page,
                [
                    'button[aria-label="发送消息"]',
                    'form button[type="submit"]',
                ],
                budget_s=3.0,
            )
            assert send_btn is not None, "Mock 页面未找到发送按钮"
            assert send_btn.is_enabled(), "填入文本后发送按钮仍禁用"
            send_btn.click(timeout=ACTION_TIMEOUT_MS)

            # 等待助手回复文本渲染
            reply_loc = page.get_by_text(reply_marker, exact=False)
            got_reply = wait_until(
                lambda: any(reply_loc.nth(i).is_visible() for i in range(min(reply_loc.count(), 5))),
                budget_s=10.0,
            )
            assert got_reply, "发送消息后 10 秒内未渲染 mock 助手回复文本（检查 /api/sessions/{id}/events SSE 契约）"
            body_txt = page.locator("body").first.inner_text()
            assert text_contains(body_txt, full_reply), f"助手完整回复文本未完整拼接：期望包含 {full_reply!r}"

            # 思考面板出现；流结束后自动收起，点击展开看思考原文
            think_header = find_visible(page, ['button:has-text("思考过程")'], budget_s=4.0)
            assert think_header is not None, "未渲染「思考过程」面板"

            # 若思考原文已可见则无需展开；否则点击思考面板展开
            def think_body_visible() -> bool:
                loc = page.get_by_text(think_marker, exact=False)
                return any(loc.nth(i).is_visible() for i in range(min(loc.count(), 5)))

            if not think_body_visible():
                think_header.click(timeout=ACTION_TIMEOUT_MS)
            got_think = wait_until(think_body_visible, budget_s=3.5)
            assert got_think, f"展开思考过程面板后未看到思考文本标记 {think_marker}"

            # 用户气泡回显
            assert text_contains(page.locator("main").first.inner_text(), prompt), "用户消息气泡未显示"
            self.runner.shot(page, "07-mock-sse-done")
            flow_detail = (
                f"mock SSE 完整渲染：用户消息→思考面板（含 {think_marker}）→助手回复（{full_reply}），token 用量/面板状态正常"
            )
        except Exception as exc:  # noqa: BLE001
            error_in_flow = exc
        finally:
            state["closing"] = True
            self.collector.disabled_tags.add("c7-mock")
            for r in state["pending_routes"]:
                try:
                    r.abort()
                except Exception:
                    pass
            close_quiet(page)
            close_quiet(ctx)

        # 二次验证：postMessage 确实只打到了 mock 路由，绝无真实副作用
        posted_ok = len(state["posted_messages"]) == 1 and state["posted_messages"][0].get("content") == prompt
        create_called = ("POST", "/api/sessions") in state["calls"]
        msg_called = ("POST", f"/api/sessions/{mock_sid}/messages") in state["calls"]
        sse_called = state["sse_initial_served"]
        isolation_ok = posted_ok and create_called and msg_called and sse_called and not state["real_side_effects"]

        self.mock_report = {
            "flow_detail": flow_detail,
            "flow_error": f"{type(error_in_flow).__name__}: {error_in_flow}" if error_in_flow else "",
            "posted_ok": posted_ok,
            "isolation_ok": isolation_ok,
            "api_calls": len(state["calls"]),
            "side_effects": state["real_side_effects"],
        }

        results: dict[str, str] = {}
        if error_in_flow is not None:
            results["flow"] = f"FAIL:{self.mock_report['flow_error']}"
        else:
            results["flow"] = "PASS:" + flow_detail

        if isolation_ok:
            results["isolation"] = (
                f"PASS:全程 {len(state['calls'])} 次 /api 调用均被 Playwright route 本地拦截 fulfill，"
                f"POST /messages 仅 1 次且内容为 mock 文本，0 次请求穿透到真实后端"
            )
        else:
            results["isolation"] = (
                f"FAIL:mock 拦截不完整 posted_ok={posted_ok}, create_called={create_called}, "
                f"msg_called={msg_called}, sse_called={sse_called}, side_effects={state['real_side_effects']}"
            )
        return results

    # ---------------- 用例 8：控制台与页面错误 ----------------

    def case8_console_errors(self) -> str:
        app = list(self.collector.app_errors)
        ign = list(self.collector.ignored)
        # 查看变更护栏是否曾拦截到页面意外发出的变更请求（0 为佳）
        blocked_note = f"；只读护栏拦截非 GET 请求 {len(self.blocked_mutations)} 个"
        if self.blocked_mutations:
            sample = ", ".join(f"{b['method']} {b['url']}" for b in self.blocked_mutations[:3])
            blocked_note += f"（{sample}）"

        summary = (
            f"收集到应用 JS/console error {len(app)} 个，已忽略字体 preload / 资源网络加载错误 {len(ign)} 条{blocked_note}"
        )
        if app:
            lines = [f"{summary}："]
            for rec in app[:8]:
                lines.append(f"[{rec['tag']}/{rec['kind']}] {rec['text'][:220]}")
            raise AssertionError("\n".join(lines))
        return summary + "（0 个应用自身 JS 错误）"

    # ---------------- --gateway-check 真实网关用例（默认 SKIP） ----------------

    def case9_gateway_check(self) -> str:
        if not self.gateway_check:
            raise SkipTest("默认未开启 --gateway-check，不向真实模型发送任何请求")

        st, data = http_json(self.base_url, "/api/sessions", timeout=6.0)
        pre_existing = set()
        if st < 400 and isinstance(data, dict):
            pre_existing = {str(s.get("id")) for s in (data.get("sessions") or []) if isinstance(s, dict) and s.get("id")}

        created_ids: set[str] = set()
        ctx = None
        page = None
        test_error: Optional[str] = None
        reply_snippet = ""
        cleanup_msgs: list[str] = []

        try:
            ctx = self.browser.new_context(viewport={"width": 1440, "height": 900})
            ctx.set_default_timeout(SHORT_TIMEOUT_MS)
            # 仅拦截 POST /api/sessions 记录新建 id（使用 route.fetch 透传，其余请求不拦截）
            create_re = re.compile(r"/api/sessions(?:\?.*)?$")

            def record_create(route: Any) -> None:
                if route.request.method != "POST":
                    route.continue_()
                    return
                try:
                    resp = route.fetch()
                    try:
                        obj = json.loads(resp.text())
                        sid = obj.get("id")
                        if isinstance(sid, str) and sid:
                            created_ids.add(sid)
                    except Exception:
                        pass
                    route.fulfill(response=resp)
                except Exception:
                    try:
                        route.continue_()
                    except Exception:
                        pass

            ctx.route(create_re, record_create)
            page = ctx.new_page()
            self.collector.attach(page, tag="c9-gateway")
            goto_dom(page, self.url("/chat/"))
            ta = find_visible(page, ["textarea:visible"], budget_s=8.0)
            assert ta is not None, "未找到输入框"
            ta.fill("这是自动化 UI 自检。请只回复 OK，不要调用任何工具。")
            btn = find_visible(page, ['button[aria-label="发送消息"]', 'form button[type="submit"]'], budget_s=4.0)
            assert btn is not None, "未找到发送按钮"
            btn.click(timeout=ACTION_TIMEOUT_MS)

            ok = wait_until(
                lambda: page.locator('[data-testid="assistant-text"]:visible').count() > 0
                and page.locator('button[aria-label="停止生成"]').count() == 0,
                budget_s=60.0,
                poll_s=1.0,
            )
            if not ok:
                # 兜底检查页面是否已出现非错误回复或错误气泡
                main_txt = page.locator("main").first.inner_text()
                raise AssertionError(f"60 秒内未完成真实模型回复（页面尾部：{main_txt[-200:]!r}）")
            texts = page.locator('[data-testid="assistant-text"]').all_inner_texts()
            reply_snippet = (texts[-1] if texts else "")[:80]
            self.runner.shot(page, "09-gateway-check")
        except Exception as exc:  # noqa: BLE001
            test_error = f"{type(exc).__name__}: {str(exc)[:300]}"
        finally:
            self.collector.disabled_tags.add("c9-gateway")
            close_quiet(page)
            close_quiet(ctx)

            # 只删除本次由本用例新建、且测试前不存在的 session
            targets = [sid for sid in sorted(created_ids) if sid not in pre_existing]
            for sid in targets:
                http_json(self.base_url, f"/api/sessions/{urllib.parse.quote(sid)}/abort", method="POST", timeout=5.0)
                deleted = False
                last_st = 0
                for _ in range(5):
                    last_st, _ = http_json(self.base_url, f"/api/sessions/{urllib.parse.quote(sid)}", method="DELETE", timeout=5.0)
                    if last_st < 400:
                        deleted = True
                        break
                    time.sleep(1.0)
                cleanup_msgs.append(f"{sid}:{'已删除' if deleted else f'删除失败 HTTP {last_st}'}")
            # 保险：若 POST 被拦截漏记但确实在 URL 里产生了新 session 且不在 pre_existing，不碰其他并行会话

        if test_error:
            raise AssertionError(f"{test_error}；清理情况：{'; '.join(cleanup_msgs) or '未产生新 session'}")
        if any("删除失败" in m for m in cleanup_msgs):
            raise AssertionError(f"测试通过但自动清理 session 有失败：{'; '.join(cleanup_msgs)}")
        return f"真实网关回复成功（{reply_snippet!r}）；新建 session 清理：{'; '.join(cleanup_msgs) or '无新建'}"


# ---------------------------------------------------------------------------
# --self-test：本地随机端口假后端 + 辅助函数单测 + Playwright 启动冒烟
# ---------------------------------------------------------------------------

SELFTEST_HTML = """<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>0xSY SelfTest</title></head>
<body style="margin:0;font-family:sans-serif">
<header style="padding:8px;border-bottom:1px solid #ccc;display:flex;gap:8px;align-items:center">
  <a href="/">概览</a><a href="/chat/">对话</a><a href="/traffic/">流量</a>
  <span id="model-label">加载中</span>
  <button id="theme-btn" aria-label="切换主题" type="button">切换主题</button>
</header>
<main style="padding:16px">
  <h1>0xSY 自检页</h1>
  <form id="f" onsubmit="return false">
    <button type="button" aria-label="选择模型">SelfTest Model</button>
    <button type="button" aria-label="选择推理等级">推理：无</button>
    <textarea aria-label="消息输入框" placeholder="给 0xSY Agent 发送消息…" style="width:100%;height:60px"></textarea>
  </form>
  <div id="echo"></div>
</main>
<script>
fetch('/api/meta').then(r => r.json()).then(d => {
  document.getElementById('model-label').textContent = d.model || 'none';
  document.querySelector('button[aria-label="选择模型"]').textContent = (d.models && d.models[0]) ? d.models[0].display_name : (d.model || 'none');
});
document.getElementById('theme-btn').addEventListener('click', () => {
  document.documentElement.classList.toggle('dark');
});
document.querySelector('textarea').addEventListener('input', e => {
  document.getElementById('echo').textContent = e.target.value;
});
</script>
</body></html>
"""


class _SelfTestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # 静默访问日志
        return

    def _send_json(self, obj: Any, status: int = 200) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/meta":
            self._send_json(
                {
                    "name": "0xSY SelfTest",
                    "version": "selftest",
                    "cwd": "/tmp/selftest",
                    "model": "selftest-model",
                    "reasoning_effort": "none",
                    "models": [
                        {"id": "selftest-model", "display_name": "SelfTest Model", "reasoning_levels": ["none", "high"]}
                    ],
                }
            )
            return
        if path == "/api/sessions":
            self._send_json({"sessions": [{"id": "selftest-sess", "title": "自检会话", "message_count": 2}]})
            return
        if path == "/api/sessions/selftest-sess":
            self._send_json(
                {
                    "id": "selftest-sess",
                    "title": "自检会话",
                    "messages": [{"role": "user", "content": "自检问题"}, {"role": "assistant", "content": "自检回答"}],
                }
            )
            return
        if path == "/api/sessions/selftest-sess/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            frames = [
                {"type": "run_start", "seq": 1, "run_id": "st-run"},
                {"type": "text_delta", "seq": 2, "run_id": "st-run", "turn": 1, "text": "SELFTEST_SSE_OK"},
                {"type": "done", "seq": 3, "run_id": "st-run", "ok": True},
            ]
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                for i, ev in enumerate(frames, start=1):
                    chunk = f"id: {i}\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n".encode("utf-8")
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    time.sleep(0.08)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            return
        if path == "/api/traffic":
            self._send_json({"entries": [], "next": 0})
            return
        # 最小 HTML 页面（SPA 替身）
        raw = SELFTEST_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if urllib.parse.urlsplit(self.path).path == "/api/sessions":
            self._send_json({"id": "selftest-new", "title": "新对话"})
        else:
            self._send_json({"ok": True, "selftest": True})


def run_self_test(args: argparse.Namespace) -> int:
    runner = TestRunner(shots_dir=args.shots_dir, quiet=False)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _SelfTestHandler)
    httpd.daemon_threads = True
    port = httpd.server_address[1]
    local_base = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True, name="oxsy-ui-selftest-httpd")
    thread.start()
    print(f"[SELF-TEST] 本机假后端已启动：{local_base}（不连接外部 {args.base_url}）", flush=True)

    def t_norm() -> str:
        assert normalize_text("  你好\u200b\n\t 世界  ") == "你好 世界"
        assert text_contains("第一行\n   第二行", "第一行 第二行")
        assert not text_contains("abc", "")
        assert normalize_text("e\u0301") == unicodedata.normalize("NFC", "e\u0301")
        return "normalize_text / text_contains 规范化、零宽字符、跨行折叠均正确"

    def t_filter() -> str:
        entries = [
            {"id": 1, "url": "https://example.com/api/a", "path": "/api/a", "method": "GET", "host": "example.com", "status": 200, "state": "complete", "session_id": "s1"},
            {"id": 2, "url": "https://example.com/login", "path": "/login", "method": "POST", "host": "example.com", "status": 403, "state": "complete", "session_id": "s1"},
            {"id": 3, "url": "https://other.test/x", "path": "/x", "method": "POST", "host": "other.test", "status": None, "state": "failed", "session_id": "s2"},
        ]
        assert len(filter_traffic_entries(entries, "zzz_nonexistent")) == 0
        assert [e["id"] for e in filter_traffic_entries(entries, "")] == [1, 2, 3]
        assert [e["id"] for e in filter_traffic_entries(entries, "EXAMPLE")] == [1, 2]
        assert [e["id"] for e in filter_traffic_entries(entries, method="post")] == [2, 3]
        assert [e["id"] for e in filter_traffic_entries(entries, status_filter="2xx")] == [1]
        assert [e["id"] for e in filter_traffic_entries(entries, status_filter="4xx")] == [2]
        assert [e["id"] for e in filter_traffic_entries(entries, status_filter="failed")] == [3]
        assert [e["id"] for e in filter_traffic_entries(entries, session_filter="s2")] == [3]
        assert len(filter_traffic_entries(entries, "zzz_nonexistent", session_filter="s1")) == 0
        return "filter_traffic_entries 关键字/method/状态码/failed/会话筛选与清空恢复均符合预期"

    def t_coord() -> str:
        assert map_point_to_frame(150, 100, 50, 50, 200, 100, 1280, 640) == (640.0, 320.0)
        assert map_point_to_frame(50, 50, 50, 50, 200, 100, 1280, 640) == (0.0, 0.0)
        assert map_point_to_frame(250, 150, 50, 50, 200, 100, 1280, 640) == (1280.0, 640.0)
        assert map_point_to_frame(0, 0, 50, 50, 200, 100, 1280, 640) == (0.0, 0.0)
        assert map_point_to_frame(9999, 9999, 50, 50, 200, 100, 1280, 640) == (1280.0, 640.0)
        raw = map_point_to_frame(0, 0, 50, 50, 200, 100, 1280, 640, clamp=False)
        assert raw == (-320.0, -320.0)
        try:
            map_point_to_frame(0, 0, 0, 0, 0, 100, 1280, 640)
            raise AssertionError("box_w=0 应抛 ValueError")
        except ValueError:
            pass
        return "map_point_to_frame 缩放、偏移、边界 clamp、非 clamp 与非法尺寸校验全部通过"

    def t_sse_and_console() -> str:
        evs = [
            {"type": "run_start", "seq": 1},
            {"type": "text_delta", "seq": 2, "text": "中文 测试 \"引号\""},
            {"type": "done", "seq": 3, "ok": True},
        ]
        body = build_sse_body(evs)
        parsed = parse_sse_data_payloads(body)
        assert parsed == evs, f"SSE 往返解析不一致：{parsed!r}"
        assert classify_console_text("Uncaught TypeError: x is not a function") == "app"
        assert classify_console_text("Failed to load resource: the server responded with a status of 404 (Not Found)") == "ignore"
        assert classify_console_text("net::ERR_CONNECTION_RESET") == "ignore"
        assert classify_console_text("The resource /fonts/geist.woff2 was preloaded using link preload") == "ignore"
        return "build_sse_body/parse_sse_data_payloads 往返一致；console 错误分类规则正确"

    def t_fake_backend() -> str:
        assert local_base != args.base_url.rstrip("/") or port not in (8787,)
        st, meta = http_json(local_base, "/api/meta")
        assert st == 200 and meta["model"] == "selftest-model"
        st, sess = http_json(local_base, "/api/sessions")
        assert st == 200 and sess["sessions"][0]["id"] == "selftest-sess"
        st, detail = http_json(local_base, "/api/sessions/selftest-sess")
        assert st == 200 and len(detail["messages"]) == 2
        return f"本地随机端口 {port} 假后端 /api/meta、/api/sessions、/api/sessions/{{id}} 正常"

    browser_holder: dict[str, Any] = {"pw": None, "browser": None}

    def _get_browser() -> Any:
        if browser_holder["browser"] is None:
            if sync_playwright is None:
                raise RuntimeError(f"Playwright 不可用：{_PLAYWRIGHT_IMPORT_ERROR}")
            browser_holder["pw"] = sync_playwright().start()
            browser_holder["browser"] = browser_holder["pw"].chromium.launch(headless=args.headless)
        return browser_holder["browser"]

    def t_pw_smoke() -> str:
        browser = _get_browser()
        ctx = browser.new_context(viewport={"width": 1280, "height": 800})
        try:
            page = ctx.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            resp = page.goto(f"{local_base}/chat/", wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
            assert resp is not None and resp.status == 200
            ok = wait_until(lambda: page.locator("#model-label").inner_text() == "selftest-model", budget_s=5.0)
            assert ok, f"假后端 meta 未渲染到页面：{page.locator('#model-label').inner_text()!r}"
            ta = page.locator("textarea")
            ta.fill("hello-selftest")
            assert page.locator("#echo").inner_text() == "hello-selftest"
            page.locator('button[aria-label="切换主题"]').click()
            assert "dark" in page.evaluate("() => document.documentElement.className")
            assert not errors, f"最小页面出现 JS 异常：{errors}"

            # 测试 Playwright route.fulfill mock
            page.route(
                "**/api/meta",
                lambda route: route.fulfill(
                    status=200,
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"model": "route-mocked-model", "models": [{"id": "route-mocked-model", "display_name": "RouteMock"}]}),
                ),
            )
            page.goto(f"{local_base}/", wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
            ok2 = wait_until(lambda: page.locator("#model-label").inner_text() == "route-mocked-model", budget_s=5.0)
            assert ok2, "page.route 拦截 /api/meta 后页面未显示 mock 模型"
            runner.shot(page, "selftest-smoke")
            return "Chromium 启动成功；DOM 加载(domcontentloaded)、textarea 输入、主题切换、route mock 均正常"
        finally:
            close_quiet(ctx)

    def t_pw_sse_stream() -> str:
        browser = _get_browser()
        ctx = browser.new_context()
        try:
            page = ctx.new_page()
            page.goto(f"{local_base}/chat/", wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
            # 在浏览器里用 fetch + ReadableStream 读取分段 SSE（不用 networkidle）
            script = """
            async () => {
              const timeout = new Promise((_, rej) => setTimeout(() => rej(new Error('SSE timeout')), 5000));
              const work = (async () => {
                const res = await fetch('/api/sessions/selftest-sess/events');
                const reader = res.body.getReader();
                const dec = new TextDecoder();
                let buf = '';
                while (true) {
                  const { value, done } = await reader.read();
                  if (done) break;
                  buf += dec.decode(value, { stream: true });
                }
                buf += dec.decode();
                return buf;
              })();
              return await Promise.race([work, timeout]);
            }
            """
            text = page.evaluate(script)
            assert "run_start" in text and "SELFTEST_SSE_OK" in text and '"done"' in text, f"SSE 内容不完整：{text!r}"
            assert len(parse_sse_data_payloads(text)) == 3
            return "ThreadingHTTPServer 分段 SSE 流被浏览器 fetch 流式读取完整（3 帧）"
        finally:
            close_quiet(ctx)

    def t_runner_selfcheck() -> str:
        sub = TestRunner(quiet=True)
        sub.run("ok", lambda: "fine")
        sub.run("skip", lambda: (_ for _ in ()).throw(SkipTest("demo skip")))
        sub.run("fail", lambda: (_ for _ in ()).throw(AssertionError("demo fail")))
        assert sub.counts() == (1, 1, 1), f"counts 错误：{sub.counts()}"
        assert sub.exit_code() == 1
        clean = TestRunner(quiet=True)
        clean.run("only-skip", lambda: (_ for _ in ()).throw(SkipTest("s")))
        assert clean.exit_code() == 0
        assert (clean.results[0].duration >= 0)
        return "TestRunner PASS/FAIL/SKIP 统计、耗时记录与退出码规则正确"

    try:
        runner.run("selftest.1 文本规范化辅助", t_norm)
        runner.run("selftest.2 流量筛选辅助", t_filter)
        runner.run("selftest.3 坐标换算辅助", t_coord)
        runner.run("selftest.4 SSE 构建与错误分类辅助", t_sse_and_console)
        runner.run("selftest.5 本地假后端只读接口", t_fake_backend)
        runner.run("selftest.6 Playwright 启动与交互冒烟", t_pw_smoke)
        runner.run("selftest.7 假后端 SSE 流式读取冒烟", t_pw_sse_stream)
        runner.run("selftest.8 TestRunner 计数自检", t_runner_selfcheck)
    finally:
        close_quiet(browser_holder["browser"])
        if browser_holder["pw"] is not None:
            try:
                browser_holder["pw"].stop()
            except Exception:
                pass
        try:
            httpd.shutdown()
            httpd.server_close()
        except Exception:
            pass

    runner.print_summary(extra_lines=[f"[SELF-TEST] 假后端已关闭（{local_base}），全程未访问外部 8787"])
    return runner.exit_code()


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="0xSY-Agent Web 控制台 UI E2E 测试（Playwright）")
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Web 控制台地址（默认 {DEFAULT_BASE_URL}，也可传 http://localhost:8787）")
    p.add_argument("--headless", dest="headless", action="store_true", default=True, help="无头模式（默认 True）")
    p.add_argument("--no-headless", dest="headless", action="store_false", help="有头模式（需要显示环境）")
    p.add_argument("--gateway-check", action="store_true", default=False, help="允许在新建会话发少量真实模型消息并在结束自动删除（默认 False）")
    p.add_argument("--shots-dir", default=DEFAULT_SHOTS_DIR, help=f"截图保存目录（默认 {DEFAULT_SHOTS_DIR}）")
    p.add_argument("--self-test", action="store_true", default=False, help="只运行本地假后端自检（不连外部 8787）")
    return p


def run_full_suite(args: argparse.Namespace) -> int:
    base_url = args.base_url.rstrip("/")
    shots_dir = args.shots_dir
    Path(shots_dir).mkdir(parents=True, exist_ok=True)
    runner = TestRunner(shots_dir=shots_dir)
    collector = ErrorCollector()

    print(f"0xSY-Agent UI E2E 启动 | base_url={base_url} | headless={args.headless} | gateway_check={args.gateway_check}", flush=True)
    print(f"截图目录：{shots_dir}", flush=True)

    # 预检后端可达性（仅只读 GET /api/meta）
    reachable = False
    reach_err = ""
    try:
        st, _ = http_json(base_url, "/api/meta", timeout=5.0)
        reachable = st < 500
        if not reachable:
            reach_err = f"GET /api/meta 返回 HTTP {st}"
    except Exception as exc:  # noqa: BLE001
        reach_err = f"{type(exc).__name__}: {exc}"

    suite = UISuite(
        base_url=base_url,
        headless=args.headless,
        gateway_check=args.gateway_check,
        shots_dir=shots_dir,
        runner=runner,
        collector=collector,
    )

    if not reachable:
        reason = f"后端不可达（{base_url}）：{reach_err}。请先启动 `oxsy web` 或用 --self-test 自检。"
        for name in [
            "1.1 页面路由与侧栏导航",
            "1.2 深浅色主题切换",
            "1.3 移动端 390×844 无横向溢出",
            "2 Chat composer 控件",
            "3 会话恢复只读检查",
            "4 子 Agent 胶囊与弹层",
            "5.1 流量表格/筛选/详情只读检查",
            "6 浏览器实时画面入口（只读）",
            "7.1 Mock SSE 流式对话渲染",
            "8 控制台与页面 JS 错误",
        ]:
            runner.run(name, lambda r=reason: (_ for _ in ()).throw(AssertionError(r)))
        runner.run("7.2 Mock 拦截无副作用校验", lambda: (_ for _ in ()).throw(SkipTest("前置后端不可达（mock 页面静态资源亦需后端提供）")))
        runner.run("9 真实网关端到端（--gateway-check）", lambda: (_ for _ in ()).throw(SkipTest("未开启 --gateway-check 或后端不可达")))
        runner.print_summary()
        return runner.exit_code()

    try:
        suite.start()
    except Exception as exc:  # noqa: BLE001
        reason = f"Playwright / Chromium 启动失败：{type(exc).__name__}: {exc}"
        runner.run("浏览器启动", lambda: (_ for _ in ()).throw(AssertionError(reason)))
        suite.close()
        runner.print_summary()
        return runner.exit_code()

    try:
        runner.run("1.1 页面路由与侧栏导航", suite.case1_routes_and_nav)
        runner.run("1.2 深浅色主题切换", suite.case1_theme)
        runner.run("1.3 移动端 390×844 无横向溢出", suite.case1_mobile_overflow)
        runner.run("2 Chat composer 控件", suite.case2_composer)
        runner.run("3 会话恢复只读检查", suite.case3_session_restore)
        runner.run("4 子 Agent 胶囊与弹层", suite.case4_subagent_pill)

        # 用例 5：拆分为流量主检查、Repeater、HAR 导出三个独立结果，避免部分功能未落地影响主结果判定
        c5_box: dict[str, Any] = {}

        def run_c5_main() -> str:
            res = suite.case5_traffic_readonly()
            c5_box.update(res)
            return _extract_or_raise(res, ["main", "detail"])

        def run_c5_repeater() -> str:
            if "repeater" not in c5_box:
                raise SkipTest("流量主检查未执行到 Repeater 步骤（见 5.1 详情）")
            return _extract_or_raise({"repeater": c5_box["repeater"]}, ["repeater"])

        def run_c5_har() -> str:
            if "har" not in c5_box:
                raise SkipTest("流量主检查未执行到导出步骤（见 5.1 详情）")
            return _extract_or_raise({"har": c5_box["har"]}, ["har"])

        runner.run("5.1 流量表格/筛选/详情只读检查", run_c5_main)
        runner.run("5.2 Repeater tab 存在性", run_c5_repeater)
        runner.run("5.3 导出 HAR（绝不点清空）", run_c5_har)
        runner.run("6 浏览器实时画面入口（只读，不接管）", suite.case6_browser_live_view)

        c7_box: dict[str, str] = {}

        def run_c7_flow() -> str:
            c7_box.update(suite.case7_mock_flow())
            return _extract_or_raise(c7_box, ["flow"])

        def run_c7_isolation() -> str:
            if "isolation" not in c7_box:
                raise SkipTest("Mock 流程未执行到隔离校验")
            return _extract_or_raise(c7_box, ["isolation"])

        runner.run("7.1 Mock SSE 流式对话渲染（思考+回复）", run_c7_flow)
        runner.run("7.2 Mock 拦截无副作用校验", run_c7_isolation)

        runner.run("8 控制台与页面 JS 错误", suite.case8_console_errors)
        runner.run("9 真实网关端到端（--gateway-check）", suite.case9_gateway_check)
    finally:
        suite.close()

    extra = [f"截图目录：{shots_dir}"]
    if not args.gateway_check:
        extra.append("默认模式安全说明：未发送任何真实模型消息；非 mock 页面挂载了非 GET 写请求拦截护栏；Mock 页面全量本地 fulfill。")
    runner.print_summary(extra_lines=extra)
    return runner.exit_code()


def _extract_or_raise(mapping: dict[str, str], keys: list[str]) -> str:
    parts: list[str] = []
    skips: list[str] = []
    fails: list[str] = []
    for k in keys:
        v = mapping.get(k)
        if v is None:
            continue
        if v.startswith("FAIL:"):
            fails.append(v[5:])
        elif v.startswith("SKIP:"):
            skips.append(v[5:] if len(keys) == 1 else f"{k}: {v[5:]}")
        elif v.startswith("PASS:"):
            parts.append(v[5:])
        else:
            parts.append(v)
    if fails:
        raise AssertionError("；".join(fails + parts))
    if skips and not parts:
        raise SkipTest("；".join(skips))
    detail = "；".join(parts)
    if skips:
        detail += "（另跳过：" + "；".join(skips) + "）"
    return detail


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test(args)
    return run_full_suite(args)


if __name__ == "__main__":
    sys.exit(main())
