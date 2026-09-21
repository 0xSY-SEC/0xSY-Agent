# AI 浏览器流量面板（browser-traffic）

## 行为

Side Pane 新增全局「流量」tab（`browser-traffic`，与 developer-tools 同级的
WORKSPACE_GLOBAL 单例）。AI 通过 browser-use 控制内置浏览器（IAB guest）产生的
HTTP/WebSocket 交换实时滚动展示，形态对标 Burp Suite 的 HTTP History：工具栏
（过滤 / 暂停 / 清空）+ 虚拟滚动列表（方法 / 状态 / host+path / 大小）+ 选中条目的
请求/响应详情（headers 表格 + body，小请求体随条目携带，其余按需拉取）。

## 状态所有者与数据流

```text
guest.debugger(CDP) ─ Network.* events
  └─ browserTrafficRecorder（每 tab 一个，随 guest attach/detach 生命周期）
      └─ browserTrafficStore（main 唯一 owner：环形缓冲 2000 + 100ms 批量合并）
          ├─ BrowserViewTrafficUpdated → 所有窗口 renderer（全局观测面）
          ├─ BrowserViewTrafficGetBody（invoke）→ 反查 recorder 拉取 body
          └─ BrowserViewTrafficControl（pause/resume/clear；pause 停发不停录）
renderer：useTrafficStore（zustand，last-write-wins 合并 + 客户端 3000 条裁剪）
  └─ BrowserTrafficPanel（订阅挂在面板挂载；清空/暂停走 main authority）
```

- 状态所有者唯一：main 的 `browserTrafficStore` 是权威缓冲；renderer store 是投影。
- 事件顺序：recorder 每次更新发**全量条目快照**，renderer 按 id 覆盖，天然幂等。
- guest 换代：attach 时重挂 recorder 并重新 `Network.enable`；detach 时随
  cdpMessageCleanup 一起收口（trafficCleanup），旧条目保留展示、requestId 自然换代。

## 不变量

- **scope 隔离（2026-09-22 起）**：条目继承产生它的受控 tab 的会话归属
  （workspaceKey + remoteSessionId + sessionId 三元组，与 browser-use 面板路由同语义）。
  AI 的 trafficList/trafficGet/trafficClear 按调用方会话隔离——其他会话与 human tab
  （用户手动浏览）的条目对 AI 不可见（get 返回 not-found）；AI clear 只删自己条目并
  广播 removedIds 让面板同步移除，水位与 seq 不回收。面板（用户 UI）保持全局视角。
- 失败语义：`Network.enable` 失败只记日志，不阻断 attach；body 拉取失败给
  `evicted/fetch-failed` 原因，不静默吞。
- 背压：recorder 不逐条发 IPC，store 100ms 窗口合并；列表用虚拟滚动。
- 边界：只观测 AI 受控 guest，不碰 human browser 分区的系统代理；日志层不落
  请求/响应 body。
- Web/旧 preload：`onBrowserViewTrafficUpdated` 缺失时面板显示「仅桌面版支持」，
  不抛错。

## 验收场景

1. 桌面 dev 实例让 AI 打开若干网页 → 流量 tab 实时出现请求列表，状态码/耗时正确。
2. 选中条目 → 请求/响应 headers 与 body 可见；大二进制 body 显示占位。
3. 暂停 → 列表停更，恢复后补发；清空 → 两端立即归零。
4. 关闭 AI 浏览器 tab → 对应 recorder 收口，无监听泄漏；重开 tab 流量继续累积。
5. `pnpm typecheck`、`pnpm lint`、`pnpm architecture:check --changed` 通过。
