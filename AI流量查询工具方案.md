# AI 流量查询工具方案（闭环第二层）

> 目标：AI 不仅能「开」浏览器，还能自己**查询**刚才产生的流量、自己**清理**流量缓冲——
> 补全「AI 开网页 → AI 自查流量 → AI 分析 → AI 继续操作」的闭环，无需用户手动转发。
> 前置：流量面板（browser-traffic）已上线，数据 owner 在 desktop main 的
> `browserTrafficStore`。基于 v3.14.0 源码调研，2026-09-21。

---

## 1. 现状链路与缺口

```text
AI（node_repl MCP / browser-use skill）
  └─ agent.browsers.open(...)                    ← 现有：对象图 + BrowserCommand transport
      └─ @zcode/core browser-client（facade.run(command)）
          └─ transport → desktop main browserCommandExecutor → CDP

流量数据：desktop main browserTrafficStore（环形缓冲 2000 条 + body 反查）
缺口：agent 进程没有任何命令能读这个 store —— BrowserCommand 的 method
空间里没有 traffic 相关命令；manifest 对象图也没声明。
```

**关键事实（决定方案形态）**：

| 事实 | 位置 | 含义 |
|------|------|------|
| AI 的浏览器能力 = 对象图 `agent.browsers.*`，走 `BrowserCommand {method, action}` 经 transport 到 main | `core/src/browser-client/facade.ts` + `manifest.ts`（hideUnknown 代理：**未在 manifest 声明的成员在 REPL 里是 undefined**） | 加新能力必须同时改 manifest 声明 + facade 实现 + main 派发 |
| main 侧命令按 action case 派发 | `desktop/src/main/browserView/browserCommandExecutor.ts:55+` | traffic 命令在此加路由，目标 store 就在同目录 |
| 流量 store 已有全部读/清能力 | `browserTrafficStore.ts`：entries/order/totalRecorded、`getBrowserTrafficBody`、`controlBrowserTraffic("clear")` | main 侧零新增状态，只做命令映射 |
| 命令通道依赖 tab/view 上下文 | executor 签名 `(view, command)` | traffic 是**全局观测面**，命令必须支持「无 tab 也能查」——在 tab 定位之前短路 |

---

## 2. 设计：三条命令走既有 transport，不另开通道

**不新增 MCP server、不新增 IPC 通道**。流量查询建模为 BrowserCommand 的新 method，
复用整条既有链路（序列化、路由、能力协商、skill 文档分发），这是与仓库不割裂的关键。

### 2.1 对象图与命令协议

```ts
// REPL 里 AI 看到的形状（manifest 声明后 hideUnknown 不再隐藏）：
agent.browsers.traffic          // Traffic 对象（全局，不挂某个 tab）

await agent.browsers.traffic.list({ limit?: 50, since?: number,
                                     filter?: { host?: string; method?: string;
                                                statusClass?: "2xx"|"3xx"|"4xx"|"5xx"|"error" } })
// → { total: number; entries: Array<{ id, url, host, method, status?, resourceType?,
//      requestBodySize?, responseBodySize?, totalMs?, finished, failure? } > }
//   id 与流量面板完全一致（tabId::requestId），用户可对照面板定位

await agent.browsers.traffic.get(id, { includeBody?: true })
// → 单条完整详情（headers + 小 body 预览 + on-demand body，等价面板详情区）

await agent.browsers.traffic.clear()
// → 清空 main 环形缓冲；面板（如打开）同步清空（既有 clear 空批次广播）
```

对应命令：`{method: "traffic.list" | "traffic.get" | "traffic.clear", params?}`。

### 2.2 各层改动清单

| 层 | 文件 | 改动 |
|----|------|------|
| ① contracts | `contracts/src/browser-control`（BrowserCommand 类型） | method 联合加三个 traffic 值 |
| ② core facade | `core/src/browser-client/facade.ts` + `manifest.ts` | `traffic` 对象实现（list/get/clear → run(command)）；manifest 声明 `Traffic` 对象成员（不声明 = REPL 里 undefined） |
| ③ main 派发 | `desktop/src/main/browserView/browserCommandExecutor.ts`（或其上游 method 路由） | 三个 case 短路到 `browserTrafficStore`：list/get→entries 快照+`getBrowserTrafficBody`；clear→`controlBrowserTraffic("clear")`。**在 view/tab 定位前处理**（流量全局） |
| ④ 能力语义 | manifest `unsupportedByDefaultIn` | 无桌面 main 时（CLI 无头 CDP）返回明确 `unavailable` 结果而非报错；无头自身流量是 P3 |
| ⑤ skill 文档 | `browser-use-plugin/skills/control-browser/SKILL.md`（或新 traffic 节） | 教 AI：开网页后用 `agent.browsers.traffic.list()` 复盘请求、`get(id)` 看详情、`clear()` 收尾 |
| ⑥ result | `core/src/browser-client/result.ts` | 返回值 schema（面板 TrafficEntry 复用 shared 类型，别重定义） |

### 2.3 clear 的边界（AI 清理流量）

- 语义 = 清空观测缓冲（数据易再生，重开网页即回流），**与面板「清空」按钮同一入口**
  （`controlBrowserTraffic("clear")`），两端天然一致。
- 不加确认门：流量缓冲不是用户数据，AI 的 Bash 工具破坏力本就更大；
  但 skill 文档写明「clear 会清掉用户面板里的历史，仅在任务收尾/噪声过多时用」。
- 顺手加 `paused?: boolean` 参数（P2）：AI 分析期间可暂停推送避免面板刷屏，看完恢复。

---

## 3. 权限与安全

- body 含 Cookie/token：AI 是用户自己的 agent，可见性与「发给 AI」按钮一致，由用户语境决定；
  `get()` 返回同样遵守**脱敏默认关**（AI 拿明文——它的职责就是分析；面板 UI 的脱敏只管展示层）。
- 命令只读 store + clear，不引入写浏览器行为；不与 Fetch domain 交互（拦截改包仍是 P3）。
- 流量条目带 `tabId`，AI 可交叉 `agent.browsers.tabs.list()` 定位来源 tab。

---

## 4. 分期与工作量

| 阶段 | 内容 | 量 |
|------|------|----|
| **P1 只读闭环** | ①~⑥ 全链路打通，list + get（含 body），clear；skill 文档一句话教用法 | ~1 天 |
| **P2 易用性** | filter/statusClass 参数、since、paused 控制、get 批量化（多 id）；面板 id 点击高亮联动（可选） | ~0.5 天 |
| **P3 覆盖面** | CLI 无头 CDP 路径的流量自采集（adapters/src/browser 内 recorder，同 store 形状）；拦截改包工具（Fetch domain）另立方案 | 按需另排 |

P1 验收场景：
1. AI 用 browser-use 打开某站 → 主动调 `traffic.list()` 报告它触发了哪些接口；
2. AI 对某条 401 调 `traffic.get(id, {includeBody:true})` 分析响应体并给出结论；
3. AI 调 `traffic.clear()` 后面板同刻清空；
4. `pnpm typecheck && pnpm lint && architecture:check --changed` 全绿。

---

## 5. 明确不做

- 不做 AI 侧流量「订阅推送」（AI 拉模式足够；推送会话化改造成本高、收益低）。
- 不做跨 CLI 无头路径的流量查询透传（无头自身没有 main store，P3 一起做）。
- 不动「发给 AI」手动按钮（两者互补：用户主动喂上下文 vs AI 主动复盘）。