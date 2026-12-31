# oxsy-browser — 0xSY-Agent browser sidecar

Python sidecar that wraps **[browser-use](https://github.com/browser-use/browser-use)** as a
browser execution engine (low-level `BrowserSession` + `Tools` registry, **no LLM Agent loop**),
captures the browser's HTTP(S) traffic and WebSocket frames via **CDP** on separate websockets,
and offers an interactive control channel (human takeover, screencast, raw input, downloads).

The Rust backend (`oxsy`) launches it over stdio JSON Lines JSON-RPC and turns the traffic /
screencast notifications into the browser tool, Burp-style traffic panel, and live-view panel
(design doc §12.5 P2 + §12.6 P3 + §13.3–13.6 E3–E6).

```
Chrome/Chromium (launched by the sidecar, or external via cdp_url)
   ▲ CDP (browser-use BrowserSession: DOM state, actions, screenshots)
   ▲ CDP (passive Network.* capture: HTTP traffic + WebSocket frames)
   ▲ CDP (control channel: screencast, raw input, Browser downloads)
oxsy-browser sidecar  ── stdio JSON Lines JSON-RPC ──▶  oxsy (Rust)
```

---

## 1. Versions (pinned)

| Component | Version | Notes |
| --- | --- | --- |
| Python | 3.12.3 (WSL Ubuntu 24.04) | `requires-python = ">=3.11"` |
| uv | 0.14.0 (`/root/.local/bin/uv`) | installer only |
| **browser-use** | **0.13.14** | pinned in `pyproject.toml` + `uv.lock` |
| websockets | 15.0.1 | pinned; CDP traffic capture + control channel |
| playwright | 1.66.1 (dev dependency group) | only used to download Chromium, not at runtime |
| Chromium (Chrome for Testing) | **161.0.8219.4** (playwright build `chromium-1260`) | `/root/.cache/ms-playwright/chromium-1260/chrome-linux64/chrome` |
| cdp-use | 1.4.5 | transitive dependency of browser-use |
| pydantic | 2.13.5 | transitive dependency of browser-use |

### Why browser-use 0.13.14 and not 1.0.x?

`browser-use` **1.0.0** (2026-11-10) was a full rewrite: `BrowserSession`, `BrowserProfile`,
`get_state`/DOM serializer with `[index]` markers and the controller actions were removed in
favour of an LLM agent that writes Python against a `browser-harness` daemon
(`ax.py` uses backendNodeIds, not `[index]` indices).

This sidecar needs exactly the 0.x engine: DOM state text with numeric `[index]` markers +
`selector_map`, and index-based `click`/`type`/`scroll` actions without any LLM. **0.13.14 is
the last 0.x release** and provides all of that. All browser-use imports are isolated in
`oxsy_browser/engine.py`; upgrading later only touches that adapter.

---

## 2. Layout

```
browser/
├── pyproject.toml          # pins browser-use==0.13.14, websockets==15.0.1, dev: playwright==1.66.1
├── uv.lock                 # full lock (275 packages, canonical PyPI sources)
├── README.md
├── smoke_test.py           # round 1 smoke test (core protocol + HTTP traffic), 95 checks
├── smoke_test_ext.py       # round 2 smoke test (E3–E6), 141 checks
├── smoke_test_owners.py    # multi-agent tab affinity/isolation test, 61 checks
├── .venv/                  # uv virtualenv (installed package `oxsy_browser`)
└── oxsy_browser/
    ├── __init__.py         # __version__, browser_use_version()
    ├── __main__.py         # python -m oxsy_browser entry point
    ├── server.py           # stdio JSONL JSON-RPC loop, Sidecar (all RPC methods)
    ├── chrome.py           # cross-platform Chromium discovery, launch flags, process-tree kill,
    │                       #   stale profile / orphan process cleanup
    ├── engine.py           # browser-use adapter: state, all act actions, URL-policy enforcement
    ├── tabscope.py         # multi-agent owner/tab_handle bindings, per-tab snaps, target-scoped actions
    ├── traffic.py          # CDP Network.* capture: HTTP traffic + WebSocket frames (+ tab/owner attribution)
    ├── control.py          # CDP control channel: screencast + ack, raw input, downloads
    └── security.py         # DomainPolicy (SSRF / allow-block globs) + secret redaction
```

---

## 3. Install / reinstall from scratch (WSL Ubuntu 24.04, root)

```bash
# 1) uv
curl -LsSf https://astral.sh/uv/install.sh | sh        # -> /root/.local/bin/uv
export PATH="/root/.local/bin:$PATH"

# 2) Python venv + pinned dependencies (creates browser/.venv, installs oxsy_browser editable)
cd /mnt/d/开发/0xSY-Agent/browser
uv sync
#   Slow/blocked PyPI? Use a mirror for the download (lock hashes are still verified):
#   uv sync --default-index https://mirrors.aliyun.com/pypi/simple/

# 3) Chromium (Playwright Chrome for Testing; needed by browser-use + the sidecar)
uv run playwright install chromium
#   Slow Playwright CDN? Use the npmmirror mirror:
#   PLAYWRIGHT_DOWNLOAD_HOST=https://cdn.npmmirror.com/binaries/playwright uv run playwright install chromium
#   Missing system libraries? Run as root:  uv run playwright install --with-deps chromium
#   (only fonts-liberation was missing on this machine)

# 4) Verify: works from ANY cwd (installed package, no PYTHONPATH needed)
cd / && echo '{"id":1,"method":"ping","params":{}}' | \
  /mnt/d/开发/0xSY-Agent/browser/.venv/bin/python -m oxsy_browser
# -> {"id":1,"result":{"pong":true,"browser_use":"0.13.14"}}   (exits on stdin EOF)

# 5) Smoke tests
/mnt/d/开发/0xSY-Agent/browser/.venv/bin/python /mnt/d/开发/0xSY-Agent/browser/smoke_test.py
/mnt/d/开发/0xSY-Agent/browser/.venv/bin/python /mnt/d/开发/0xSY-Agent/browser/smoke_test_ext.py
```

Installed-package check: `/mnt/d/开发/0xSY-Agent/browser/.venv/bin/python -c "import oxsy_browser; print(oxsy_browser.__file__)"`
resolves into `browser/oxsy_browser/` via the editable install; `uv.lock` pins every transitive dependency.

---

## 4. Chromium discovery, launch and lifecycle

### Discovery order (`oxsy_browser/chrome.py: find_chromium`)

1. Environment overrides (first existing executable): `OXSY_CHROME_PATH`, `CHROME_PATH`, `BROWSER_USE_EXECUTABLE_PATH`
2. Playwright browser cache (newest revision first) in `$PLAYWRIGHT_BROWSERS_PATH` (if set) then the platform cache
   (`~/.cache/ms-playwright` on Linux, `%LOCALAPPDATA%\ms-playwright` on Windows, `~/Library/Caches/ms-playwright` on macOS):
   - Linux: `chromium-*/chrome-linux*/chrome` → `/root/.cache/ms-playwright/chromium-1260/chrome-linux64/chrome`,
     then `chromium_headless_shell-*/chrome-linux*/chrome-headless-shell`
   - Windows: `chromium-*/chrome-win*/chrome.exe`, `chromium_headless_shell-*/chrome-headless-shell-win*/chrome-headless-shell.exe`
   - macOS: `chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium`, `.../Google Chrome for Testing.app/...`
3. System paths (Linux `/usr/bin/google-chrome*`, `/usr/bin/chromium*`, snap; Windows `%PROGRAMFILES%`/`%LOCALAPPDATA%`
   `Google\Chrome\Application\chrome.exe`, `Chromium\Application\chrome.exe`; macOS `/Applications/...`), then `PATH` lookups
4. Otherwise a clear error telling you to run `uv run playwright install chromium --with-deps`.

> Windows/macOS discovery branches are implemented and their path logic was exercised by simulating
> `sys.platform` on Linux; **native Windows execution has not been tested here** (see §10).

### Launch flags (`start` with `cdp_url: null`)

```
<chrome> --remote-debugging-port=<free local port> --user-data-dir=<user_data_dir>
         --headless=new                      # only when headless: true
         --no-sandbox --disable-dev-shm-usage --disable-gpu
         --no-first-run --no-default-browser-check
         --window-size=1280,800 about:blank
```

- Runs as **root in WSL** headless: `--no-sandbox` + `--disable-dev-shm-usage` + `--disable-gpu` are always passed.
- **POSIX**: Chrome is started with `start_new_session=True` (own session / process group). Cleanup sends
  `SIGTERM` to the process group, waits **~2 s**, then `SIGKILL`s the group and `wait()`s to reap (renderers /
  crashpad children included), and finally sends `SIGKILL` to the group again in case children outlived the leader.
- **Windows**: Chrome is started with `CREATE_NEW_PROCESS_GROUP`; cleanup runs `taskkill /PID <pid> /T /F`
  (process tree) and reaps with `wait()`. (`chrome.py: launch_chromium / terminate_process`, not natively tested.)
- The sidecar polls `http://127.0.0.1:<port>/json/version` (proxy env vars bypassed) until Chrome answers,
  then attaches browser-use (`BrowserSession(BrowserProfile(cdp_url=...))`), the control channel, and traffic capture.
- `user_data_dir: null` → temporary directory `oxsy-chrome-profile-*`, removed on stop. A supplied dir is created and **kept**.
- **Reused `user_data_dir`** (`prepare_user_data_dir`): before launching, the sidecar scans `/proc/*/cmdline`
  (Chrome rewrites argv into one space-separated string, matched with argument boundaries) for Chrome processes
  whose command line contains `--user-data-dir=<dir>`. Leftover/orphan Chrome processes for that profile are
  terminated (SIGTERM 2 s → SIGKILL); only once no live process references the directory are stale `Singleton*`
  lock files removed. (Windows branch: PowerShell CIM query + `taskkill`, unverified natively.)
- `headless: false` needs a display (WSLg / Xvfb).
- `window_size` is passed both as `--window-size=W,H` and as browser-use's headless viewport (`Emulation.setDeviceMetricsOverride`).
- browser-use profile tuning: `enable_default_extensions=False` (no extension downloads), `highlight_elements=False`
  (no DOM/screenshot overlays), `captcha_solver=False`, `viewport={width,height}`, `downloads_path=<downloads_dir>`.

### `cdp_url` provided

No browser is launched: the sidecar validates the endpoint (`http://host:port` → reads `/json/version`; or a browser-level
`ws://` URL), attaches browser-use, the control channel and traffic capture, returns `pid: null`. `stop` disconnects and
closes the websockets but **never closes the external Chrome** (verified by `smoke_test.py`).

Discovery hardening for `http(s)://` endpoints (`server.py: _resolve_external_cdp`):

- `cdp_url` and `webSocketDebuggerUrl` must be `http(s)` / `ws(s)` URLs without userinfo (`user:pass@` or `@`), fragments,
  whitespace/control characters or backslashes, with a non-zero valid port.
- `/json/version` is fetched **without following HTTP redirects** (3xx fails closed), with proxy env vars bypassed and the
  response body capped at **64 KiB** (must be a JSON object).
- When `webSocketDebuggerUrl` is present, it must be a `ws://`/`wss://` URL whose `(hostname, effective port)` matches the
  discovery URL's authority, and `https://` discovery requires `wss://`. If a reverse proxy intentionally exposes WebSocket
  on a different public host, pass the final `ws://`/`wss://` URL directly as `cdp_url`.
- When `webSocketDebuggerUrl` is omitted/empty the legacy `browser_ws_url = None` fallback is preserved.

### Process cleanup guarantees (E6)

On `stop`, stdin EOF, `SIGTERM`/`SIGINT`, unhandled exit and `atexit`, the sidecar tears down capture/control/browser-use
and kills a self-launched Chrome process tree (never an external `cdp_url` Chrome). `smoke_test_ext.py` verifies:
`stop`, SIGTERM, stdin-EOF-without-stop, and reuse of a profile after a `SIGKILL` crash (orphan Chrome + `Singleton*` locks).

---

## 5. Protocol (stdio JSON Lines JSON-RPC)

- Transport: one UTF-8 JSON object per line on stdin/stdout. Logs go to stderr only.
- At startup `main()` duplicates fd 1 for the protocol writer and points fd 1 / `sys.stdout` at stderr, so stray library prints cannot corrupt the stream.
- Requests: `{"id": 1, "method": "start", "params": {...}}`
- Responses: `{"id": 1, "result": {...}}` or `{"id": 1, "error": {"message": "..."}}`
- Notifications (no `id`): `traffic`, `traffic_ws`, `screencast` (see §6 and §8).
- Requests are processed sequentially in arrival order (deterministic; one browser action in flight). Notifications are interleaved at any time, including while an action is running.
- On stdin EOF, SIGTERM or SIGINT the sidecar tears down and exits 0.

### Methods

| Method | Params | Result |
| --- | --- | --- |
| `ping` | `{}` | `{"pong": true, "browser_use": "0.13.14"}` |
| `start` | see below | `{"cdp_url": "http://127.0.0.1:<port>", "pid": <chrome pid or null>, "already_running": false}` |
| `stop` | `{}` | `{"ok": true}` |
| `state` | `{"owner"?: str, "tab_handle"?: str}` | legacy: `{"url", "title", "tabs": [{"url","title","active","tab_id"}], "state_text", "elements": [{"index","tag","text","attributes"}]}`; with `owner`: same + `"state_version"`, `"tab_id"`, `"owner"`, `"tab_handle"`, `"bindings"` (see §5.1) |
| `act` | `{"action": ..., "owner"?: str, "tab_handle"?: str, "state_version"?: int}` (see below) | `ActResult` |
| `takeover` | `{"mode": "human"\|"agent"}` | `{"ok": true, "mode": mode, "control_mode": mode}` (+ `"state": {...}` when mode is `"agent"`) |
| `set_policy` | `{"allow_domains"?, "block_domains"?, "block_private"?, "allow_metadata"?, "scope"?}` | `{"ok": true, "policy_active": bool}` (replaces the active URL/SSRF/scope policy without restarting Chrome and re-asserts `Fetch` interception on every already-open tab; fails closed with an error if a tab still cannot be intercepted) |
| `screencast_start` | `{"quality"?: 70, "max_width"?: 1280, "max_height"?: 800, "owner"?: str, "tab_id"?: str}` | `{"ok": true}` (idempotent) |
| `screencast_stop` | `{}` | `{"ok": true}` (idempotent) |
| `input` | see below | `{"ok": true}` |
| `bindings` | `{}` | `{"bindings": [{"key","owner","tab_handle","target_id","url","title"}]}` (empty list when not started) |

**`start` params** (all optional except none — every key may be omitted):

```json
{
  "headless": true,
  "cdp_url": null,
  "user_data_dir": null,
  "screenshot_dir": "/abs/dir",
  "capture_traffic": true,
  "window_size": [1280, 800],
  "sensitive_data": {"NAME": "value"},
  "allow_domains": ["*.example.com"],
  "block_domains": ["*.blocked.test"],
  "block_private": false,
  "allow_metadata": false,
  "scope": {
    "domains": ["*.example.com", "192.168.10.10"],
    "exclude_domains": ["cdn.example.com"],
    "cidrs": ["10.0.0.0/8", "::1/128"],
    "ports": [80, 443, 8080],
    "allow_ip_direct": false
  },
  "max_tabs": 16
}
```

- `scope` is the project/session `ScopePolicy` serialized by the Rust backend (same field names as
  `src/scope.rs`); `null`/omitted disables it (legacy behaviour). When `domains` or `cidrs` is
  non-empty the scope is enforced in addition to the domain/SSRF lists (both must allow a URL);
  malformed scope values fail the call instead of being ignored.
- `set_policy` accepts the same policy keys (`allow_domains`/`block_domains`/`block_private`/
  `allow_metadata`/`scope`) and hot-swaps the active `DomainPolicy` on the engine, TabScope and
  traffic capture; Rust sends it when the session/project scope changes after `start`. It also
  re-asserts CDP `Fetch.enable` on every page session that is already open (tabs that attached
  while no policy was set, or whose earlier enable failed), so already-open tabs are intercepted
  under the new policy; sessions that already have it are left untouched. Moving back to a
  non-enforcing policy is silent and symmetric (`Fetch` stays armed, the policy object decides).
  If a session still cannot be intercepted after retries the call returns a JSON-RPC error
  (see §7 "Request-level interception").

- `start` is idempotent: if already started it returns the current `cdp_url`/`pid` with `already_running: true`.
- `stop`, `state`, `act`, `takeover`, `screencast_start`, `input` before `start` (or after `stop`) → error `"browser not started (call start first)"`. `screencast_stop` is always a no-op returning `{"ok": true}`.
- `screenshot_dir` is created if missing (null/missing → `/tmp/oxsy-browser-shots`).
- Downloads go to `<user_data_dir>/downloads` (external `cdp_url` with `user_data_dir: null` → `/tmp/oxsy-browser-downloads`); `<dir>/downloads` is created at start.
- **Defaults**: `headless: true`, `capture_traffic: true`, `window_size: [1280, 800]`, `block_private: false` (backward compatible; Rust passes `true` by default), `max_tabs: 16`, `allow_domains`/`block_domains`/`sensitive_data` empty.
- `max_tabs` caps the number of page tabs in the Chrome instance (legacy tabs + owner tabs). Creating a tab beyond the limit (new owner / `new_tab`) fails with an error containing `max_tabs`.
- If `capture_traffic` is true, `start` returns only after auto-attach + `Network.enable` for existing page targets are in place. The control channel (screencast/input/downloads) connects during `start` too.
- **First `start` latency**: typically 2–12 s (browser-use import from `/mnt/d` + attach ≈ 1 s); attach is retried up to 3 times if browser-use's internal connect timeout fires under heavy host load. Use a start timeout ≥ 30 s (60 s+ on a busy machine) on the Rust side.

### `act` actions and `ActResult`

| `act` params | Behaviour | `state_text` refreshed? |
| --- | --- | --- |
| `{"action": "navigate", "url": "https://..."}` | policy check → `NavigateToUrlEvent` (wait for lifecycle 'load') → post-navigation guard. `about:blank` allowed | yes |
| `{"action": "click", "index": 12}` | browser-use `click` on selector-map index (auto-switches to a new tab opened by the click) → URL guard | yes |
| `{"action": "type", "index": 5, "text": "hello", "submit": false}` | browser-use `input` (`clear=true`); `submit:true` presses `Enter` and waits briefly for navigation | yes |
| `{"action": "type", "index": 5, "secret": "API_TOKEN", "submit": false}` | fills the secret value (see §7); `secret` wins over `text`; `text` may be omitted. Message is `已填入密钥 <NAME>` | yes |
| `{"action": "new_tab", "url": "https://..."}` | URL optional (default `about:blank`); policy-checked; opens a new tab and switches to it | yes |
| `{"action": "close_tab", "tab_index": 0}` | `tab_index` optional (default: current active tab, 0-based index in `tabs`); closing the last tab opens and activates `about:blank` instead | yes |
| `{"action": "select_option", "index": 3, "values": ["green"]}` | selects option(s) on a `<select>` by value or visible label (case-insensitive); `"value": "..."` or `"values": [...]` accepted; multi-select supported | yes |
| `{"action": "hover", "index": 4}` or `{"action": "hover", "x": 100, "y": 200}` | `mouseMoved` at element center (scrolls into view) or viewport coordinates | no |
| `{"action": "press_key", "key": "Escape"}` | browser-use key dispatch: special keys and combos like `Control+a`, `Control+A`, `Alt+Shift+k` | yes |
| `{"action": "upload_file", "index": 6, "file_paths": ["/abs/f1"]}` | validates every file exists (else error `file not found: ...`) → `DOM.setFileInputFiles` | yes |
| `{"action": "evaluate_js", "script": "..."}` | `Runtime.evaluate` (`awaitPromise:true, returnByValue:true`); JSON result (truncated to 10000 chars) in `message`; result has `"sensitive": true`; JS exceptions → JSON-RPC error | yes |
| `{"action": "extract", "selector": "a.item", "attribute": "href", "limit": 50}` | `querySelectorAll` → JSON array of trimmed `innerText` (or attribute values, `null` when missing) in `message`; `limit` default 50 (1..500); kept ≤ 10000 chars as valid JSON (trailing items dropped) | no |
| `{"action": "download", "url": "..."}` or `{"action": "download", "index": 7}` | at least one of `url`/`index`; `Browser.setDownloadBehavior {"behavior": "allow", "downloadPath": "<downloads>", "eventsEnabled": true}`; triggers `Page.navigate` (url) or click (index); waits for `Browser.downloadWillBegin`/`downloadProgress` completion (timeout 60 s); returns `file_path` + message `下载完成: <abs path>` | yes |
| `{"action": "click_xy", "x": 120.5, "y": 88}` | raw mouse move/press/release at viewport CSS pixels (left button) | yes |
| `{"action": "scroll", "direction": "down", "amount": 600}` | `ScrollEvent` in pixels (`up`/`down`) | no |
| `{"action": "back"}` / `{"action": "forward"}` | `GoBackEvent` / `GoForwardEvent` | yes |
| `{"action": "wait", "seconds": 1.0}` | `asyncio.sleep` (0..300 s) | no |
| `{"action": "get_state"}` | full state without acting (allowed in human takeover mode) | yes |
| `{"action": "screenshot", "full_page": false}` | PNG via `BrowserSession.take_screenshot`; `screenshot_path` added | no |
| `{"action": "tabs"}` | list tabs | no (`tabs`, `url`, `title` only) |
| `{"action": "switch_tab", "index": 0}` | `SwitchTabEvent`; 0-based index in `tabs` | yes |

`ActResult`:

```json
{
  "ok": true,
  "message": "Clicked button \"Increment\" id=inc",
  "url": "http://127.0.0.1:PORT/index.html",
  "title": "0xSY Smoke Test",
  "state_text": "... [5]<button id=inc />\n\tIncrement (0) ...",
  "elements": [{"index": 5, "tag": "button", "text": "Increment (0)", "attributes": {"id": "inc"}}],
  "tabs": [{"url": "...", "title": "...", "active": true}]
}
```

- Extra optional fields: `screenshot_path` (screenshot), `sensitive: true` (evaluate_js), `file_path` (download).
- `state_text`, `elements` are included for state-refreshing actions and `get_state`.
- `state_text` is browser-use's `SerializedDOMState.llm_representation()` (numeric `[index]` markers; indices start at **1** — keys of `selector_map`; browser-use omits `value=` for `type="password"` inputs); `elements` is built from the same `selector_map`.
- `url`/`title` come fresh from the focused page (`Runtime.evaluate` of `location.href`/`document.title`); tabs from `Target.getTargets`.
- **Errors** (unknown element index, out-of-range tab index, invalid params/action, URL policy rejection, navigation failure, JS exception, missing file, unknown secret, timeouts) → `{"id": .., "error": {"message": "..."}}`.
- On `click`/`type` the index must come from the last `state`/`get_state` (browser-use selector map cache). `type` with `index: 0` types into whatever has focus; `click` with `index: 0` is rejected.
- Screenshots: `<screenshot_dir>/shot-<unix_ms>-<n>.png` (per-process monotonic `n`), absolute path returned.
- `tabs` and `elements` are refreshed from live targets; `tabs[].active` marks the focused tab.

### E4: control mode, takeover, screencast, raw input

- Instance field `control_mode`: `"agent"` (default after every `start`) or `"human"`.
- `takeover {"mode": "human"}` → sets human mode, returns `{"ok": true, "mode": "human", "control_mode": "human"}`.
- While `control_mode == "human"`, **every `act` action except `get_state` is rejected** with the exact JSON-RPC error
  `"browser is under user control (human takeover)"`. `state`, `screencast_start`, `screencast_stop`, `input`, `takeover`,
  `ping`, `stop` remain available.
- `takeover {"mode": "agent"}` → switches back and immediately captures a fresh state:
  `{"ok": true, "mode": "agent", "control_mode": "agent", "state": {"url", "title", "tabs", "state_text", "elements"}}`.
- Invalid mode → error `invalid takeover mode ...`.

**screencast** (third CDP websocket, `Page.startScreencast` on the focused page target):

- `screencast_start {"quality"?: 70, "max_width"?: 1280, "max_height"?: 800}` →
  `Page.startScreencast {format:"jpeg", quality, maxWidth, maxHeight, everyNthFrame:1}`. Idempotent if already streaming
  the same target. If the active tab changes (e.g. `new_tab`, `switch_tab`, a click opening a tab), the screencast is
  automatically moved to the new active tab (`screencast_retarget`).
- Every `Page.screencastFrame` is acknowledged immediately with `Page.screencastFrameAck {sessionId: <frame sessionId>}`
  routed on the flattened event's outer `sessionId`, and pushed as a notification:

```json
{"method":"screencast","params":{"data":"<base64 JPEG>","width":1280,"height":800}}
```

  (`width`/`height` come from the frame metadata `deviceWidth`/`deviceHeight`). Note: headless Chrome ignores the
  `maxWidth`/`maxHeight` scale hint — frames arrive at viewport-derived dimensions.
- `screencast_stop {}` → `Page.stopScreencast`, no further `screencast` notifications. Idempotent.

**input** (`Input.*` on the focused page target via flattened session; coordinates are viewport CSS pixels):

```json
{"kind":"mouse","type":"mouseMoved|mousePressed|mouseReleased|mouseWheel","x":100,"y":80,
 "button":"left","buttons":1,"clickCount":1,"deltaX":0,"deltaY":120,"modifiers":0,"pointerType":"mouse"}
{"kind":"key","type":"keyDown|keyUp","key":"Escape","code":"Escape","modifiers":0,
 "text":"\r","windowsVirtualKeyCode":27,"nativeVirtualKeyCode":0}
{"kind":"text","text":"hello"}
```

- `mouse` → `Input.dispatchMouseEvent` (`x`/`y` required numbers; optional `button`, `buttons`, `clickCount`, `deltaX`,
  `deltaY`, `modifiers`, `pointerType` passed through).
- `key` → `Input.dispatchKeyEvent` (`type` must be `keyDown`/`keyUp`; `key` required; optional `code`, `modifiers`,
  `text`, `windowsVirtualKeyCode`, `nativeVirtualKeyCode`, `autoRepeat`, `isKeypad`, `location`).
- `text` → `Input.insertText {"text": ...}`.
- Returns `{"ok": true}`; invalid `kind`/`type`/missing fields → JSON-RPC error.
- The sidecar accepts `input` in either control mode (the Rust web API gates it to `control_mode == "human"`).

### Multi-agent tab affinity & isolation (`owner` / `tab_handle` / `state_version`)

Calls **without** `owner` keep the legacy behaviour (global focused tab, browser-use global selector map).
Calls **with** `owner` (non-empty string) are isolated per binding:

- **Bindings**: `binding_key = "handle:" + tab_handle` when a non-empty `tab_handle` is given, else `"owner:" + owner`.
  Each binding key maps to one Chrome page target. The **first** binding created reuses the initial focused tab;
  every later new binding auto-creates its own background tab (`Target.createTarget {background: true}`). If a binding's
  target was closed/gone it is dropped and re-created on the next owner call. Owner-scoped calls never call
  `activateTarget` / `SwitchTabEvent`, never refresh browser-use's global selector map and never change the global
  focused tab. `bindings[].owner` is the owner that created the binding (for `handle:` bindings this is the first owner
  that used the handle).
- **New owner tabs** are created at `about:blank`, bound immediately, then the sidecar waits for browser-use's CDP
  session attach **and** for traffic capture to have enabled `Network` on the new page session, and only then navigates
  to the requested URL (so the very first Document request is captured and attributed). `about:blank` owners stay blank.
- **Per-tab state cache**: `state`/`act get_state` for an owner extract DOM state directly from the bound target's CDP
  session via browser-use's `DomService.get_dom_tree(target_id=...)` (all sessions `focus=False`) and cache that tab's
  own `selector_map`, `state_text`, `elements`, document identity (`location.href` + `performance.timeOrigin`) and an
  incrementing `state_version` (bumped on every successful capture and whenever a navigation is detected).
  Result adds `"state_version": <int>`, `"tab_id": "<targetId>"`, `"owner": "<owner>"`, `"tab_handle"` (and
  `"bindings"` on `state` RPC).
- **Index-based owner actions** (`click`, `type`, `select_option`, `hover` with index, `upload_file`, `download` with
  index) resolve `index` from **that tab's own cached selector_map** (never browser-use's shared map) and act via raw CDP
  on the bound tab's session (`DOM.resolveNode` + `Input.dispatchMouseEvent` at the element center, `Input.insertText`
  after focusing/selecting, `DOM.setFileInputFiles` for file inputs, `Runtime.callFunctionOn` for `<select>`).
  Validation → lookup → action all happen inside the single serial RPC handler.
  - With `state_version`: if it differs from the tab's current cached `state_version`, **or** the live document identity
    changed since the cached snapshot was taken, the action is **rejected without touching the page** with an error
    containing `stale state` (e.g. `"stale state: state_version 3 does not match current state_version 4; call get_state
    to refresh"` or `"stale state: page changed since state_version 5 ...; call get_state to refresh"`); the detected
    navigation also invalidates the cache and bumps the version.
  - Without `state_version`: the latest cached snapshot is used when it still matches the live document; otherwise the
    tab is re-captured first (same RPC) and the index is resolved against the fresh map.
  - After the action the tab's state is re-captured, so the result carries the fresh `state_text`/`elements` and the new
    `state_version` (`ActResult` + `state_version`, `tab_id`, `owner`, `tab_handle`, `tabs` with `tab_id`).
- **Owner-scoped `act` actions**: every action is routed to the bound tab: `navigate` (policy-checked + post-nav guard),
  `click`, `type` (incl. `secret`), `select_option`, `hover` (index or x/y), `press_key` (combos via `Input.dispatchKeyEvent`),
  `upload_file`, `evaluate_js` (`sensitive:true`), `extract`, `click_xy`, `scroll` (`window.scrollBy`), `back`/`forward`
  (`Page.getNavigationHistory`/`navigateToHistoryEntry`), `wait`, `get_state`, `screenshot` (`Page.captureScreenshot`),
  `download` (url or index), `tabs` (`tabs` + `bindings`, `tab_id` of the binding), `switch_tab` (moves **this owner's**
  binding to `tabs[index].tab_id`), `new_tab` (opens a new background tab and rebinds this owner to it; `max_tabs` applies),
  `close_tab` (closes this owner's bound tab, or `tab_index` if given; other owners' tabs are untouched; if it was the last
  tab an `about:blank` tab is opened first; the owner's binding is dropped and re-created on its next call).
- **`state_version` is per binding target**; index/version rules also apply to `type(secret=...)`.
- **Legacy helpers with owner tabs**: `tabs` entries now always include `"tab_id"` (legacy and owner paths); the legacy
  `tabs` act result and the `bindings` RPC also return `bindings`. `screencast_start {"owner": ...}` / `{"tab_id": ...}`
  streams that tab (pinned): because headless Chrome only renders the active tab, the sidecar calls
  `Target.activateTarget` on the requested tab for the duration of the pinned screencast (browser-use's focus and
  selector state stay untouched) and restores the previous active tab on `screencast_stop`; legacy `screencast_start`
  (no owner/tab_id) keeps following the focused tab.
- Owner-scoped actions are still blocked in human takeover mode exactly like legacy ones (except `get_state`).
- `smoke_test_owners.py` verifies: alice (`/a`) and bob (`/b`) interleaving 20 click + get_state rounds each with zero
  cross-tab clicks and an unchanged global active tab; stale-version rejection after another owner navigates the tab
  (via shared `tab_handle`) and after external document changes; shared `tab_handle` + cookie sharing across owner tabs;
  traffic/traffic_ws attribution; `max_tabs`; owner `new_tab`/`switch_tab`/`close_tab`; owner/tab_id screencast.

---

## 6. Traffic capture

Separate browser-level websocket to `webSocketDebuggerUrl` from `/json/version`:

1. `Target.setDiscoverTargets {discover: true}`
2. `Target.setAutoAttach {autoAttach: true, waitForDebuggerOnStart: false, flatten: true}`
3. On every `Target.attachedToTarget` with `targetInfo.type == "page"`: `Network.enable {maxTotalBufferSize: 256 MiB, maxResourceBufferSize: 64 MiB, maxPostDataSize: 1 MiB}` with the flattened `sessionId`. Non-page targets (service workers, workers, iframes, browsers) are ignored.
4. Events handled per `sessionId`: `Network.requestWillBeSent`, `Network.requestWillBeSentExtraInfo`,
   `Network.responseReceived`, `Network.responseReceivedExtraInfo`, `Network.loadingFinished`
   (→ `Network.getResponseBody` with the same `sessionId`), `Network.loadingFailed`, `Target.detachedFromTarget`,
   and `Network.webSocketCreated` / `webSocketFrameSent` / `webSocketFrameReceived` / `webSocketClosed`.

### HTTP notifications (`method: "traffic"`)

```json
{"method":"traffic","params":{"key":"<sessionId>:<requestId>:<seq>","phase":"request",
  "request":{"method":"GET","url":"http://127.0.0.1:42271/api.json","headers":{"Host":"127.0.0.1:42271","User-Agent":"...","Accept":"*/*"},
             "body":null,"body_encoding":"text","timestamp_ms":1797944957512},
  "tab_id":"<targetId or null>","owner":"alice or null"}}

{"method":"traffic","params":{"key":"<sessionId>:<requestId>:<seq>","phase":"response",
  "response":{"status":200,"status_text":"OK","headers":{"Content-Type":"application/json","Content-Length":"61"},
              "mime":"application/json","body":"{\"ok\": true, \"message\": \"hello-from-api\", \"items\": [1, 2, 3]}",
              "body_encoding":"text","body_truncated":false,"encoded_data_length":230,"resource_type":"Fetch",
              "timing":{"ttfb_ms":1.43,"duration_ms":2.04,"started_at_ms":1797944957512}},
  "tab_id":"<targetId or null>","owner":"alice or null"}}

{"method":"traffic","params":{"key":"<sessionId>:<requestId>:<seq>","phase":"failed","error":"net::ERR_CONNECTION_REFUSED",
  "tab_id":"<targetId or null>","owner":"alice or null"}}
```

- **Attribution (`tab_id`, `owner`)**: every `traffic` notification carries the page target that produced it (`tab_id`,
  mapped from the flattened CDP session) and the owner currently bound to that target (`owner`): the owner string for
  `owner:<owner>` bindings, the creating owner for `handle:<tab_handle>` bindings, `null` for unbound tabs / unknown
  sessions. Notifications for a bound target whose binding is not registered yet (a brand-new owner tab starting to load)
  are buffered in order for up to 200 ms and flushed as soon as the owner is known, so a new tab's first Document request
  is attributed correctly.

- **Keys**: `<sessionId>:<requestId>:<seq>`, `seq` starts at 0 and increments on every redirect hop. Every entry starts with a `phase: "request"` notification.
- **Redirects**: each hop is its own entry. When `requestWillBeSent` carries `redirectResponse`, the previous hop is completed with a `phase: "response"` notification built from `redirectResponse` (status 3xx, `Location`, headers incl. `Set-Cookie` from extraInfo, `body: null`, timing from `redirectResponse.timing`), then a new `request` notification is emitted for the redirected URL with the next `seq`.
- **Headers**: object `name -> value`; repeated values joined `", "`, except `set-cookie` joined `"\n"`. `requestWillBeSentExtraInfo` / `responseReceivedExtraInfo` headers are merged in (case-insensitive, extraInfo wins) so request `Host`/`Cookie`/`Accept` and response `Set-Cookie` are present. Request/redirect notifications are emitted a few ms later (or after 250 ms) to let extraInfo arrive, always before the response/failed notification of the same key.
- **Bodies**: response bodies via `Network.getResponseBody` on `loadingFinished`; `base64Encoded` → `body_encoding: "base64"`, else UTF-8 text; capped at **262144 bytes** (`body_truncated: true`, base64 re-encoded from truncated bytes). Unavailable body (cache/redirect/preflight/evicted/error) → `body: null`, `body_truncated: false`. Request body from `postData`/`postDataEntries`, capped at 256 KiB (no truncation flag in the request schema).
- **Timing**: `started_at_ms` / request `timestamp_ms` = `wallTime * 1000`; `ttfb_ms` = `response.timing.receiveHeadersEnd`; `duration_ms` = `(loadingFinished.timestamp - timing.requestTime) * 1000`.
- **`encoded_data_length`**: `loadingFinished.encodedDataLength` (fallback `response.encodedDataLength`).
- **`failed`**: from `Network.loadingFailed` (`errorText`, e.g. `net::ERR_CONNECTION_REFUSED`).
- For WebSocket handshakes Chrome emits only `Network.webSocket*` events (no `requestWillBeSent`/`responseReceived`), so WS connections do **not** appear as HTTP `traffic` entries; the Rust store builds WS connection entries from `traffic_ws` (`socket_key` + `url`).

### WebSocket frame notifications (`method: "traffic_ws"`, E5)

```json
{"method":"traffic_ws","params":{"socket_key":"<sessionId>:<requestId>","url":"ws://127.0.0.1:9001/echo",
  "direction":"sent","opcode":1,"data":"hello-ws","timestamp_ms":1797944957512,
  "tab_id":"<targetId or null>","owner":"bob or null"}}
```

- `direction`: `"sent"` (`Network.webSocketFrameSent`) or `"received"` (`Network.webSocketFrameReceived`).
- `socket_key`: `<sessionId>:<requestId>`, stable per WebSocket connection (same as the `webSocketCreated` requestId); `url` from `webSocketCreated`.
- `opcode`: 1 text, 2 binary, 8 close, 9 ping, 10 pong. Chrome reports text payloads as plain text and non-text payloads base64-encoded; `data` is passed through accordingly.
- `data` is capped at **65536 characters**; when cut, the optional field `"truncated": true` is added.
- `timestamp_ms`: Unix epoch ms derived from the event's monotonic timestamp.
- `tab_id` / `owner`: same attribution as HTTP `traffic` notifications (the page target / owner the WebSocket was created in).
- `Network.webSocketClosed` drops the socket from the map.

---

## 7. SSRF / domain policy and secrets

### URL policy (sidecar-side defense; Rust checks the same rules before calling)

`start` params `allow_domains: [glob]`, `block_domains: [glob]`, `block_private: bool` (default `false`; Rust passes `true` by default), `allow_metadata: bool`, and `scope` (project/session `ScopePolicy`, see §5).

Checked **before access** for `navigate`, `new_tab` URL, and `download` URL:

1. **Scheme**: only `http`/`https` (and literal `about:blank` for navigate/new_tab). `file:`, `data:`, `javascript:` etc. are rejected: `URL scheme 'file' is not allowed (only http/https)`.
2. **Project scope** (when `domains` or `cidrs` is non-empty, mirroring Rust `ScopePolicy`): `exclude_domains` first, then `ports` (default ports 80/443 normalized), then `domains` (exact host or `*.suffix` root+subdomains; `host:port` / scheme entries may pin ports) and `cidrs` for IP literals; bare IPs require `allow_ip_direct=true` and no hostname rules. Violations use the unified `out of scope: host \`...\` (reason)` wording. Scope matching does not reverse-resolve DNS to CIDRs.
3. **`block_domains`** (checked first, unconditional): host matches any pattern → rejected `host '...' is blocked by block_domains rule '...'`.
4. **`allow_domains`**: when non-empty the host must match one of the patterns, otherwise rejected `host '...' is not in allow_domains`.
5. **`block_private`** (when true and the host was **not** matched by `allow_domains`):
   - host `localhost` / `metadata.google.internal` → rejected;
   - literal IP in `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `0.0.0.0`, `::1`, `::`, `fc00::/7`, `fe80::/10` (also IPv4-mapped IPv6) → rejected `IP address '...' is in a blocked private range (block_private)`;
   - hostname → `socket.getaddrinfo` (5 s timeout); any resolved address in those ranges → rejected `host '...' resolves to blocked private address '...' (block_private)`; resolution failure/timeout → rejected (`DNS resolution failed ...`).
   - An explicit `allow_domains` match exempts the host from `block_private` (and DNS checks), which is how local test targets are allow-listed deliberately (e.g. `allow_domains: ["127.0.0.1"]`).

**Pattern syntax**: case-insensitive; a pattern containing `://` matches the full URL via glob (e.g. `http://127.0.0.1:*/deny*`);
otherwise it matches the hostname via glob (`*.example.com`), and a plain hostname (`example.com`) also covers its subdomains.

**Post-navigation guard**: after `navigate`, `new_tab`, `click`, `type` (submit), `back`, `forward`, `switch_tab`,
`close_tab`, `press_key`, `evaluate_js`, `click_xy`, `download`, and on every `state`/`get_state` capture, the focused page URL
is validated again (this also catches redirects). A violation triggers `Page.stopLoading` + `Page.navigate about:blank`
and a JSON-RPC error `Navigation blocked by URL policy: ...`; the page is left on `about:blank`. Browser-internal
`chrome-error://` pages are ignored.

**Request-level interception (CDP `Fetch`)**: every attached session enables `Fetch` at the request stage — the
top-level page plus its auto-attached child targets (cross-origin iframes / OOPIFs, dedicated & shared workers,
service workers) — and new targets attach paused (`waitForDebuggerOnStart: true`), so their first request cannot race
`Fetch.enable`: a target is resumed with `Runtime.runIfWaitingForDebugger` only after `Fetch.enable` succeeded, and
stays paused when interception failed. Every `Fetch.requestPaused` request is validated fail-closed with the same
`DomainPolicy` (including `scope`): only HTTP(S) URLs that pass are continued — any other scheme or a missing URL is
failed with `BlockedByClient` before leaving Chrome. WebSocket handshakes cannot be paused by CDP `Fetch`: the
handshake URL is validated in the `Network.webSocketCreated` handler and violations are reported via `on_blocked`
(but the handshake itself is not aborted). Rust also re-checks the `url`/`tabs[].url` echoed in every tool result as a
defense-in-depth layer (BUG-26).

> DNS rebinding note: `DomainPolicy.validate_url` resolves DNS once for its checks while Chrome resolves the hostname
> again when connecting, so a rebinding resolver can swap the address between check and use. Request-level
> interception re-validates every request URL but not the resolved address; pinning Chrome's resolution would need a
> local proxy or `--host-resolver-rules`.

**Interception is a hard gate (fails closed)**: `Fetch.enable` is retried up to 3 times per page session (0.2 s apart).
If every attempt fails, the session is recorded as *unprotected* (`TrafficCapture.unprotected_sessions()`) and the sidecar
never silently continues without it:

- `start` with an enforcing policy (`policy_active`) fails with a JSON-RPC error and tears the browser down.
- `set_policy` returns a JSON-RPC error (`failed to enforce the new browser policy: request interception (CDP
  Fetch.enable) failed ...`); the new policy stays in force on the engine/capture but the caller knows interception is
  not in place (Rust keeps `scope_sent` unchanged and retries on the next call).
- Every `act` action that can make the browser issue a request (`navigate`, `click`, `type`, `evaluate_js`, `download`,
  `new_tab`, ...) is rejected with `request interception is not active on N open tab(s); refusing to act ...` until a
  later `set_policy` retry (or `stop` + `start`) succeeds. Read-only actions (`get_state`, `tabs`, `find_elements`,
  `screenshot`, `wait`) and the human takeover channel (`takeover`, `input`, `view`) stay available so the tab can still
  be inspected.

### Secrets (`sensitive_data`)

- Sources: `start` params `"sensitive_data": {"NAME": "value"}` (dict, may be empty) and environment variables
  `OXSY_SECRET_<NAME>=<value>`. **Environment wins** over a start-param value with the same name. Kept only in memory
  (never written to files), cleared on `stop`, re-collected on each `start`.
- `act {"action": "type", "index": N, "secret": "<NAME>", "submit"?: false}` fills the value via browser-use's sensitive
  input path (its logs only show `<NAME>`, never the value), then returns `message: "已填入密钥 <NAME>"`. `secret` takes
  precedence over `text`. Unknown name → error `unknown secret name: <NAME>`. The secret value is never written to stdout or stderr.
- **Redaction**: any secret value with length ≥ 3 is replaced with `***` in `state`, in every `act` result
  (`message`, `state_text`, `url`, `title`, `elements`, `tabs`), in `takeover`'s returned `state`, and in JSON-RPC error
  messages. (Values shorter than 3 chars are not redacted. Redaction is literal string replacement; URL-encoded/transformed
  forms, screenshots and captured HTTP/WS traffic bodies are not redacted.)
- `evaluate_js` results carry `"sensitive": true` (Rust treats the action as Ask-worthy) and are redacted like everything else.
- Note: browser-use's DOM serializer already omits `value=` for `type="password"` inputs; redaction matters for
  secrets typed into ordinary text fields and for values returned by `evaluate_js`/`extract`/`state_text`.

---

## 8. Smoke tests

```bash
/mnt/d/开发/0xSY-Agent/browser/.venv/bin/python /mnt/d/开发/0xSY-Agent/browser/smoke_test.py         # 95/95 PASS
/mnt/d/开发/0xSY-Agent/browser/.venv/bin/python /mnt/d/开发/0xSY-Agent/browser/smoke_test_ext.py     # 141/141 PASS
/mnt/d/开发/0xSY-Agent/browser/.venv/bin/python /mnt/d/开发/0xSY-Agent/browser/smoke_test_owners.py  # 61/61 PASS
```

`smoke_test.py` (round 1, 95 checks): ping/start (idempotent)/stop/errors; navigate → `[index]` state_text + elements;
click counter; type (`submit:false`/`true` → `/result?q=hello`); back/forward; tabs + `switch_tab`; screenshot PNG /
full page; scroll; wait; get_state; HTTP traffic (Document HTML body, image base64 PNG, JSON body, POST body/headers,
form document, 302 chain with `Set-Cookie`/`X-Multi` normalization, failed request); external `cdp_url` attach (stop keeps
Chrome alive); optional example.com; stdout purity.

`smoke_test_ext.py` (round 2, 141 checks, local HTTP site + local `websockets` echo server):

- **E3 actions**: `evaluate_js` (JSON, `sensitive:true`, promise await, 10000-char truncation, JS exception error),
  `extract` (text/attribute/null/limit/invalid selector), `select_option` (value / values / label / unknown option),
  `hover` (index, x/y, error), `click_xy` (+ error), `press_key` (Escape, `Control+a`, `Control+A`, `Alt+Shift+k`, empty key),
  `upload_file` (temp file → DOM shows name/size/content; missing path error; empty list error), `new_tab` (url + default
  about:blank), `close_tab` (inactive, active, last-tab → about:blank, out of range), `download` (url + index → files under
  `<user_data_dir>/downloads`, `下载完成` message + `file_path`, missing args error).
- **Secrets**: `type(secret=API_TOKEN)` uses env value over start-param value (verified by DOM checksum), `type(secret=PARAM_ONLY)`
  uses start-param value, message `已填入密钥 <NAME>`, unknown secret error, `state_text` shows `value=***` for a text input,
  `evaluate_js` returning the value yields `"***"`, raw secret values appear in **no** stdout line and **no** stderr line.
- **SSRF/policy**: metadata/private IPs, `localhost`, `*.blocked.test`, `blocked.example`, URL-glob blocklist (beats
  allow-list), `allow_domains` rejection, `file:`/`data:`/`javascript:` rejection, `new_tab` policy + no tab opened,
  302 → `localhost` redirect blocked and aborted to `about:blank`, `about:blank` allowed, `download url` policy;
  phase B: omitted `block_private` = false allows local 127.0.0.1; `block_private:true` without allow-list rejects
  127.0.0.1 and rejects a hostname resolving to 127.0.0.1 (DNS-rebinding check).
- **E4 takeover/screencast/input**: invalid mode; `takeover human`; `act click/navigate/evaluate_js` rejected with exact
  message; `act get_state` + `state` allowed; `input` mouse click triggers page button, `mouseWheel`, mouse-focus + `insertText`,
  keyDown/keyUp Escape; invalid input errors; `takeover agent` returns refreshed `state` reflecting human edits; `act` works
  again. `screencast_start` → ≥2 base64 JPEG frames with numeric width/height; idempotent start/stop; no frames after stop;
  retarget after `new_tab` keeps frames arriving.
- **E5 traffic_ws**: well-formed fields, url, sent/received text frames, binary frames base64 (opcode 2), 70000-char frame
  truncated to 65536 with `truncated:true` (both directions), HTTP `traffic` Document entries unchanged, WS upgrade not in
  HTTP entries.
- **E6 cleanup**: SIGKILL sidecar → orphan Chrome + `Singleton*` locks remain; restart with same `user_data_dir` kills the
  orphan, launches a fresh Chrome that works, stop cleans up; SIGTERM exits 0 and kills Chrome; stdin EOF without `stop`
  exits 0 and kills Chrome; no temp profiles left behind.

`smoke_test_owners.py` (multi-agent tab affinity, 61 checks; local HTTP site `/a` `/b` `/c` + hit counters + WS echo):

- **Bindings**: alice (`owner=alice, tab_handle=alice-tab`) reuses the initial tab; bob (`owner=bob`) gets a new background
  tab; `bindings` RPC, `state` with owner (`state_version`/`tab_id`/`owner`/`bindings`), legacy `tabs` includes `tab_id`
  and `bindings`, global active tab never moves.
- **Concurrency**: asyncio tasks interleave 20 rounds of `click` (with `state_version`) + `get_state` for alice and bob →
  `/owner-a-hit=20`, `/owner-b-hit=20`, `/owner-c-hit=0` (zero cross-tab clicks), each tab shows its own counter,
  every response carries the right `tab_id`/title/state, versions advance, active tab unchanged.
- **Stale protection**: bob navigating alice's tab via the shared `tab_handle` → alice's old `state_version` click gets
  `stale state ... get_state` and no click happens; a legacy navigation on the same document (same version, new document)
  is also rejected; a click without `state_version` on the stale cache re-captures the fresh map (old index → `not found`
  error, never a mis-click) and then works with the fresh cached state; repeated `get_state` makes the previous version stale.
- **Sharing**: carol + dave with `tab_handle=shared-x` bind to the same tab; erin without a handle gets her own tab;
  a cookie set by carol's tab is visible in erin's tab (same Chrome profile/session) while DOM pages stay isolated.
- **Traffic attribution**: `traffic` requests for `/api/data.json` and Document `/a` `/b` carry the right `tab_id` +
  `owner` (alice/bob/carol); every `traffic` and `traffic_ws` notification has `tab_id` + `owner` keys; bob's WebSocket
  frame carries bob's `tab_id` + `owner`.
- **Owner tab management**: `new_tab` (new background tab, rebind, old tab kept), `switch_tab` (binding moves only),
  `close_tab` (closes only that owner's tab; next call auto-rebinds a fresh tab), owner `screenshot`, owner-pinned
  `screencast_start(owner=...)` streams JPEG frames and stops, `screencast_start(tab_id=...)`, legacy screencast still ok.
- **max_tabs** (phase B, `max_tabs: 2`): third owner and `new_tab` at the limit → error containing `max_tabs`; closing a
  tab frees a slot and the third owner then gets an `about:blank` tab.

---

## 9. How the Rust backend launches it

```
<browser>/.venv/bin/python -m oxsy_browser          # e.g. /mnt/d/开发/0xSY-Agent/browser/.venv/bin/python
```

- Any cwd works (installed package); no arguments, no secrets/API keys on disk.
- Speak JSON Lines on stdin/stdout; read stderr for logs. Read stdout line-by-line continuously: `traffic`, `traffic_ws`
  and `screencast` notifications arrive asynchronously (including during requests).
- Shutdown: send `stop` (kills a self-launched Chrome, ~0.1–2 s), then close stdin (or SIGTERM); the sidecar exits 0 and
  never leaves children behind. Closing stdin without `stop` also triggers full teardown.
- Typical flow: `ping` → `start` (timeout ≥ 30 s recommended) → `state` / `act` → (`takeover`/`screencast_start`/`input`/
  `screencast_stop`/`takeover agent`) → `stop`.
- Rust defaults to pass: `block_private: true`, `allow_domains`/`block_domains` from settings/env, `sensitive_data` merged
  from settings + `OXSY_SECRET_*` env (env wins).

Environment variables (all optional):

| Variable | Default | Meaning |
| --- | --- | --- |
| `OXSY_SECRET_<NAME>` | — | secret value injected into the in-memory secret table (wins over `start.sensitive_data` for same NAME) |
| `OXSY_BROWSER_LOG_LEVEL` | `info` | sidecar log level (stderr) |
| `OXSY_CHROME_PATH` / `CHROME_PATH` / `BROWSER_USE_EXECUTABLE_PATH` | — | explicit Chrome/Chromium binary |
| `PLAYWRIGHT_BROWSERS_PATH` | platform cache dir | Chromium cache location |
| `ANONYMIZED_TELEMETRY` | `false` (set by sidecar) | browser-use telemetry disabled |
| `BROWSER_USE_CLOUD_SYNC` | `false` (set by sidecar) | |
| `BROWSER_USE_LOGGING_LEVEL` | `warning` (set by sidecar) | browser-use library log level |

---

## 10. Known limitations / notes

- **browser-use 0.13.14 only** — see §1; API isolated in `engine.py`.
- **Indices**: selector-map indices are browser-use's selector indices, which in 0.13.14 are **backendNodeIds** (not sequential 1..N); they are document-specific, so identical pages in different tabs (or after a reload) may have different indices, and a legacy DOM capture on a tab can shift them. `elements[].index` always matches `state_text` markers. `state_text` omits some inline text nodes (browser-use serializer); prefer `elements` for structured data.
- **Multi-agent owner tabs**: owner-scoped state/actions never switch focus, but Chrome-internal side effects: closing the legacy focused tab via owner `close_tab` makes browser-use recover its focus to another tab; a click that opens a new tab (`target=_blank`) keeps the owner bound to its current tab (the new tab is unbound); `type` with owner requires an element index ≥ 1; `download` by index/url inside an owner tab uses the same shared downloads directory. Owner-created tabs are created at `about:blank`, bound, and then navigated once traffic `Network.enable` is ready (so the Document request is captured; one extra about:blank hop vs. `createTarget(url)`). A pinned screencast (`screencast_start` with `owner`/`tab_id`) calls `Target.activateTarget` on that tab because headless Chrome only renders the active tab; `screencast_stop` restores the previously focused tab.
- **about:blank screensaver**: browser-use's `AboutBlankWatchdog` injects a waiting animation (title `Starting agent <id>...`) into about:blank tabs; `state_text` for non-http(s) pages is the placeholder `Empty DOM tree (you might have to wait for the page to load)`.
- **Traffic scope**: without a policy only top-level `page` targets are attached; with an enforcing policy child targets (OOPIF/cross-origin iframes, dedicated/shared workers, service workers) are auto-attached too and covered by request interception (their traffic capture is best-effort). WebTransport and `data:`/`blob:` internals are not captured. WebSocket handshakes are not HTTP `traffic` entries (see §6); only frames are reported via `traffic_ws`. New-tab first Document requests can race `Network.enable` (a placeholder `GET` request is synthesized if only the response is seen).
- **Streaming HTTP responses** (SSE/long-poll/downloads) emit their `response` notification only when `loadingFinished` fires; until then the entry stays pending in Rust. Large bodies are capped at 262144 bytes; unavailable bodies are `null`.
- **traffic_ws truncation** cuts the `data` string at 65536 characters (not bytes; for base64 binary frames this may cut a base64 quantum, so decode defensively when `truncated` is true). Frames are emitted per CDP event; no ordering guarantee across sockets beyond arrival order.
- **Screencast**: uses a third CDP websocket; headless Chrome ignores `maxWidth`/`maxHeight` scaling hints (frames arrive at viewport-derived size). Frames are produced when the page repaints (a static page yields few frames) and only for the active tab. Legacy `screencast_start` (no owner/tab_id) streams the focused tab and follows tab switches triggered through sidecar actions; pinned `screencast_start {owner|tab_id}` activates that tab for streaming and restores the previous active tab on stop.
- **URL policy**: `allow_domains` match exempts a host from `block_private` (intended for explicit local allow-listing). DNS checks run per navigation (5 s timeout) when `block_private` applies to the host. Post-navigation enforcement is best-effort for navigations that commit after the action returns (the next `state` call validates the reported URL too). `block_domains`/`allow_domains` match hostnames or full URLs when the pattern contains `://`.
- **Secrets**: redaction is literal replacement of values with length ≥ 3 in protocol responses and error messages; it does not cover URL-encoded/transformed copies, screenshots, or request/response bodies captured in `traffic`/`traffic_ws`. Secrets are cleared on `stop`.
- **Downloads**: saved to `<user_data_dir>/downloads` (temp profile → removed on stop). Wait timeout 60 s; a URL that returns a normal page instead of a file errors after ~3 s. Download events rely on `Browser.setDownloadBehavior {eventsEnabled: true}`; if Chrome omits `filePath`, the newest file in the downloads directory is used.
- **`evaluate_js`/`extract` budgets**: `evaluate_js` result JSON is cut at 10000 characters (may be invalid JSON when cut); `extract` keeps a valid JSON array ≤ 10000 chars by dropping trailing items (then shortening a single oversized item).
- **Proxies / auth / custom flags**: the sidecar launches a fixed flag set with a fresh or supplied profile; for other setups launch Chrome yourself and pass `cdp_url`. `headless: false` needs a display server.
- **Sequential RPC handling**: one in-flight request at a time; `stop` waits for an in-flight action (bounded by its internal timeout).
- **Windows / macOS**: cross-platform Chrome discovery, `CREATE_NEW_PROCESS_GROUP` + `taskkill /PID /T /F` cleanup, and a PowerShell CIM orphan-process scan are implemented in `chrome.py`, but **only Linux was executed here** (Windows path logic was checked by simulating `sys.platform`; native Windows smoke is left to the integration worker).
- **No LLM, no cloud, no secrets on disk**: browser-use's `Agent`, LLM providers, telemetry and cloud sync are never used.
