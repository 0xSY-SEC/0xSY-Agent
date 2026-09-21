# AI 浏览器流量面板方案（Burp 式 HTTP History）

> 目标：AI 调用 browser-use 浏览器产生的所有 HTTP/WS 流量，实时显示在客户端的流量面板里，
> 形态对标 Burp Suite 的 Proxy → HTTP History（列表 + 请求/响应详情）。
> 基于 v3.14.0 源码调研，2026-09-21。

---

## 1. 现状链路（调研结论）

AI 调浏览器的完整链路，自上而下：

```text
AI 工具调用（mcp__node_repl__js / browser-use skill）
  └─ browser-use-plugin（MCP server，apps/zcode-cli/packages/browser-use-plugin）
      └─ node-repl runtime bridge（@zcode/node-repl-host/runtime-bridge）
          └─ @zcode/core/browser-client（facade.ts，backend-neutral transport）
              ├─ 后端 A：Desktop IAB   ← 主战场（本方案 P1/P2）
              ├─ 后端 B：Chrome 扩展
              └─ 后端 C：CLI 无头 CDP（apps/zcode-cli/packages/adapters/src/browser/index.ts）
```

关键事实：

| 事实 | 位置 | 对本方案的意义 |
|------|------|----------------|
| 桌面 IAB = Electron WebContentsView guest + `webContents.debugger`（CDP 会话） | `packages/desktop/src/main/browserView/browserGuestManager.ts` | **流量截获点**：同一个 CDP 会话，`Network.enable` 后监听事件即可，零代理 |
| CDP 消息已有统一入口 `guest.debugger.on("message", onMessage)` | browserGuestManager.ts:3194；`sendCommand` :3512 | 在 onMessage 里分流 `Network.*` 事件，不动现有命令通路 |
| Main↔Renderer 已有 `BrowserView*` 通道族（双向） | `packages/shared/src/channels.ts`（217-237、348-356 行附近） | 照现有模式加 `BrowserViewTraffic*` 通道，架构合规 |
| 浏览器 UI = 工作区 body panel 的 "browser" tab | `packages/ui/src/browser-use/`（BrowserUseSidePaneContent 等 15 个文件）；`WorkspaceShellLayout.tsx:123` | 流量面板嵌入 browser tab（推荐），不新增顶层 panel |
| Network domain 当前未启用 | 全库无 `Network.` 调用 | 需要新增启用逻辑，与现有 CDP 用法共存（同一 debugger 会话，`Network.enable` 幂等） |
| 虚拟滚动组件已在依赖 | `@tanstack/react-virtual`（根 package.json） | 流量列表直接用，长列表无压力 |

**选型结论：CDP Network domain 事件截获，不走 MITM 代理。**
理由：Burp 的代理模式是为了截外部浏览器；我们 owns 浏览器进程本身，CDP 层直接拿到
浏览器内核的明文请求/响应（TLS 解密后的），无需证书、无需改系统代理、不破坏 AI 的浏览行为，
且天然覆盖 WebSocket / fetch / xhr / 任何由页面发起的流量。

---

## 2. 数据流设计

```text
[Electron Main]
browserGuestManager (CDP onMessage)
  └─ browserTrafficRecorder.ts（新文件）
      ├─ Network.enable（attach 成功后，含 maxResourceBufferSize）
      ├─ 事件归一化：requestWillBeSent / responseReceived / loadingFinished / loadingFailed
      │  / requestWillBeSentExtraInfo / responseReceivedExtraInfo / webSocketCreated|Frame...
      │  → TrafficEntry（含 sessionId 归并到 tab）
      └─ browserTrafficStore.ts（新文件）：环形缓冲（默认 2000 条，可配）
          ├─ 100ms 批量合并 → channel: BrowserViewTrafficUpdated (Main→Renderer，增量)
          ├─ body 不随事件发，按需拉：BrowserViewTrafficGetBody (Renderer→Main)
          │   → Network.getResponseBody / getRequestPostData（loadingFinished 后立即预取小 body，大 body 按需）
          └─ BrowserViewTrafficControl (Renderer→Main)：pause / resume / clear

[Renderer / UI]
desktopBrowserPlatformBridge（现有桥）→ useTrafficStore (Zustand，新)
  └─ browser-use/BrowserTrafficPanel.tsx（新）：
      位置：**Side Pane 独立「流量」tab**（与浏览器 tab 并列，用户拍板 2026-09-21）
      ├─ 左：流量列表（虚拟滚动，可拉宽）：# | 方法 | Host | 路径 | 状态 | 类型 | 大小 | 耗时
      ├─ 右/下：详情区：请求 / 响应 / 参数 / 预览（headers 表格 + body 着色，font-mono）
      └─ 工具栏：暂停/继续 · 清空 · 过滤（状态码/方法/关键字/仅 WS）· 条数 · 导出
      （P2 可选增强：browser tab 里加流量计数徽标/迷你抽屉，同一 store 双视图入口，成本很低）
```

### 通道定义（加进 channels.ts，复用现有注释风格）

```ts
/** Main → Renderer：流量条目批量增量（数组，100ms 合并） */
BrowserViewTrafficUpdated: "zcode:browser-view-traffic-updated",
/** Renderer → Main：流量面板控制（pause/resume/clear） */
BrowserViewTrafficControl: "zcode:browser-view-traffic-control",
/** Renderer → Main：按 requestId 拉取请求/响应 body；Main 回 BrowserViewTrafficBody */
BrowserViewTrafficGetBody: "zcode:browser-view-get-body",
BrowserViewTrafficBody: "zcode:browser-view-body",
```

### TrafficEntry 归一化结构（shared 里定义类型）

```ts
interface TrafficEntry {
  requestId: string;        // CDP requestId（多 tab 各自独立命名空间，带 tabId 前缀归并）
  tabId: string;
  url: string; host: string; path: string; method: string;
  status?: number; statusText?: string; resourceType?: string;   // document/xhr/fetch/ws...
  requestHeaders: Record<string, string>;   // 含 ExtraInfo 合并后的最终头
  responseHeaders?: Record<string, string>;
  requestBodySize?: number; responseBodySize?: number;
  requestBodyPreview?: string;              // 小 body 直接带（≤8KB），大的按需拉
  fromCache?: boolean; fromServiceWorker?: boolean;
  remoteIP?: string;                        // responseReceived 里有，对标 Burp 的目标列
  timing?: { start: number; totalMs?: number };
  failure?: { errorText: string; canceled: boolean };
  wsFrames?: number;                        // WebSocket 计数（帧详情 P2）
  redirectedFromId?: string;                // 重定向链
}
```

---

## 3. 关键技术点与坑（实现前必读）

1. **多 target/sessionId**：iframe、service worker、shared worker 是独立 CDP target，
   事件带 `sessionId`。onMessage 已带此参数，按 sessionId→tab 归并即可，别漏 worker 流量
   （对安全研究恰恰是高价值流量）。
2. **body 生命周期**：`Network.getResponseBody` 只在 `loadingFinished` 后、缓冲被逐出前有效。
   策略：`Network.enable` 时设 `maxResourceBufferSize: 10_000_000`（约 10MB）；小响应
   （Content-Length ≤ 8KB 或实际 ≤ 8KB）在 loadingFinished 时立即预取；大响应面板点开时才拉，
   拉不到显示 "body 已逐出"。二进制走 base64，标 content-type，预览区分文本/图片/JSON。
3. **请求体截断**：`requestWillBeSent.postData` 可能被 CDP 截断，`hasPostData` 为真时用
   `Network.getRequestPostData` 补全。
4. **ExtraInfo 双流合并**：真实 header（含 cookie、:authority 等）在
   `requestWillBeSentExtraInfo` / `responseReceivedExtraInfo`，与主事件按 requestId 合并，
   两条都可能先到，要做无序合并。
5. **背压与批量**：一个重页面瞬间几百事件。recorder 里**不逐条发 IPC**，100ms 窗口合并成
   数组再发；renderer 里 Zustand 增量合并 + 虚拟列表。暂停 = recorder 停发但缓冲继续记
   （或直接停录，二选一，推荐停发不停录，恢复时可回放）。
6. **attach 时机**：guest CDP 会话是 re-attach 生命周期（代码里有 detach/reatch 状态机）。
   recorder 必须跟着 attach/detach 走，reattach 后 `Network.enable` 重做，requestId 会换代
   ——缓冲里的旧条目保留展示，标记会话代次。
7. **隐私红线**：流量里会有 cookie/token。面板 body 默认脱敏显示 `Authorization`/
   `Cookie` 值（点击展开），日志层（createServiceLogger debug）只记 URL 级摘要不落 body。
8. **架构合规**（AGENTS.md / architecture-policy）：
   - 新通道进 `channels.ts`；新文件 4 个起步：`browserTrafficRecorder.ts`、
     `browserTrafficStore.ts`（desktop main）、`BrowserTrafficPanel.tsx`、`useTrafficStore.ts`（ui），
     每个都远低于 400 行上限；流量缓冲是 browserView 运行态、owner 唯一（store），
     Main 不承载跨窗口业务状态（tab 级流量随 tab 生灭）。
   - spec 先行：`spec/browser-traffic-panel.md` 写行为/所有者/事件顺序后再动码。
   - 收工跑 `pnpm typecheck && pnpm lint && pnpm architecture:check --changed`。

---

## 4. UI 设计要点（DESIGN.md 合规）

- 位置：**Side Pane 独立「流量」tab**，与浏览器 tab 并列（tab 注册参考
  `WorkspaceShellLayout.tsx` / `AnimatedSidePanePanel.tsx` 现有 browser pane 编排）。
  列表+详情左右分栏吃宽度，Side Pane 可拖宽正合适；tab 标题带实时计数徽标（如「流量 128」）。
  browser tab 里的页内迷你抽屉留作 P2 可选。
- 列表：`@tanstack/react-virtual` 虚拟滚动；列宽可拖；行高紧凑（h-7）；
  状态色用语义 token（2xx `--color-success` 系、3xx `--color-icon-blue`、4xx/5xx `--color-destructive`）。
- 文本：URL/host/method/headers 全部 `font-mono`；界面文字 `text-ui-*` 刻度；
  禁止裸色值/内联字号。
- 详情区：左列表右详情（或上下），Tabs 用现有 ui 组件变体；JSON body 做格式化着色
  （复用会话里已有的代码高亮基建，搜 packages/ui 现成 code 渲染）。
- 快捷键：Ctrl+F 聚焦过滤框；↑↓ 切换条目；Enter 展开详情（键盘优先，DESIGN.md 要求）。

---

## 5. 分期计划

| 阶段 | 内容 | 验收 | 预估 |
|------|------|------|------|
| **P0 spec + 骨架** | 写 spec；channels.ts 加 4 个通道 + shared 类型；recorder/store 空实现接通 attach 生命周期 | 通道能通，Side Pane 出现「流量」tab（空态） | 0.5 天 |
| **P1 MVP** | Network.enable + 六个核心事件归一化 + 小 body 预取 + 批量推送 + 列表/基础详情（headers + 文本 body） | 让 AI 开几个网页，面板实时出现全部请求，点开能看请求/响应头和小 body | 1.5~2 天 |
| **P2 完整版** | 大 body 按需拉 + ExtraInfo 合并（真 cookie 头）+ 过滤/搜索 + WS 计数 + 暂停/清空 + 导出 HAR + 脱敏开关 | 对着一个真实站点的 AI 会话，信息量不低于 Burp HTTP History | 1~1.5 天 |
| **P3 进阶（安全研究向）** | ① 拦截改包：`Fetch.enable` + `requestPaused` 面板式断点（Intercept）② 重放（Repeater）③ CLI 无头 CDP 路径流量回传桌面 | 按 Burp 工作流可完成一次改包重放 | 按需另排 |

P1+P2 合计约 3~4 个工作日的量。

---

## 6. 明确不做 / 边界

- 不做系统级代理、不碰正式浏览器流量（只观测 AI 受控的 IAB）。
- 不做 TLS 以下层信息（CDP 看不到握手细节；Burp 的 certificate/tls 面板无对等物）。
- CLI headless 路径（后端 C）的流量面板放 P3：流量在 agent 进程，回传要过 zcode-protocol
  事件流，改动面大，先让桌面 IAB（用户主场景）跑通。
- Chrome 扩展后端（后端 B）不在范围内。
