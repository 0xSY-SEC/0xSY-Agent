# Web 控制台与 HTTP/SSE 接口

> 本文件由《开发设计文档》拆分而来。对应原 §11。
> 拆分时间：2026-12-28；内容未改写，章节编号沿用原编号。

---

### 11. Web 控制台（已实现）

> **历史版本存档（v0.10 时期）**：§11.2–§11.6 的路由/请求响应契约、前端页面与已知限制已大面积过时。当前真实契约以 README 与 §16 为准，例如：`POST /api/sessions` 必须带 `project_id` 且立即写 `.meta.json`（不再是懒创建）；`POST /api/sessions/{id}/messages` 返回 JSON `{accepted:"started"|"queued"}`，SSE 走独立的 `GET /api/sessions/{id}/events`；`GET /api/sessions/{id}` 返回含 `messages/plan/topology/running/has_pending` 等字段的对象而非原始 `MessageParam` 数组；`/mcp`、`/tasks`、`/settings` 均为真实页面（设置页可编辑）；SSE 断线前端自动重连续传且断开不取消运行；`bash` 支持后台运行；`trim_trailing_user_messages` 已不存在（现为 `begin_user_turn` 合并修复）。仍成立：无 OpenTelemetry；`Ask` 在无 prompter 的嵌入式上下文由 `DenyPrompter` 拒绝。注：原「无权限审批 UI」已过时——2026-12-28 起已提供 Web 审批卡片与 CLI TTY 审批（见 §16.44）。

> 定位：面向“Agent 平台”的 Web 控制台外壳（后续加 Agents / MCP / Skills / 任务 / 设置等模块），对话是其中一个页面。技术栈：**Next.js 16（App Router）+ React 19 + TypeScript + Tailwind CSS v4 + shadcn/ui（new-york 风格，基于官方 Dashboard 模板）+ radix-ui + cmdk + next-themes + sonner + Geist 字体 + react-markdown/remark-gfm**。静态导出到 `web/out`，由 `oxsy web` 单进程托管。

#### 11.1 架构

```
浏览器（Next.js 静态站点 web/out）
   │  fetch /api/*   （同源；开发模式由 next dev rewrites 反代到 :8080）
   ▼
oxsy web（Rust：axum + tower-http）
   ├─ /api/*        JSON + SSE（text/event-stream）
   ├─ ServeDir      web/out 静态文件（未知路径回退 index.html）
   └─ WebState      每会话 SessionSlot { running, cancel, ctx: AgentContext }
                        │ run_agent_loop(&mut ctx, tx) + 桥接 AgentEvent → SSE
                        ▼
                  AgentContext / 工具 / MCP / 会话持久化（~/.0xsy/sessions）
```

- 启动：`oxsy web [--host 127.0.0.1] [--port 8080] [--static-dir web/out] [--cwd DIR] [--model M]`；`--model/--cwd/--max-turns/--coordinator` 为全局参数，写在 `web` 前后均可。
- 静态目录解析顺序：`--static-dir` > `OXSY_WEB_DIR` > `./web/out`；未构建时 `/` 返回提示文本，API 仍可用；默认只绑定 `127.0.0.1`。
- 开发模式：`oxsy web`（:8080）+ `cd web && npm run dev`（:3000，`/api/*` 反代到 `OXSY_WEB_API`，默认 `http://127.0.0.1:8080`）。
- 静态构建：`cd web && npm run build:static`（`NEXT_EXPORT=1 next build` → `web/out`）。

#### 11.2 HTTP / SSE 接口（历史契约，已过时，见本节顶部说明与 README/§16）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/meta` | 名称/版本/cwd/model/permission_mode/tools/skills/agents + `reasoning_effort`（默认推理等级）+ `models[]`（网关 `/v1/models` 目录：`{id, display_name, reasoning_levels}`；配置模型必在其中）（不含任何密钥） |
| GET | `/api/sessions` | 扫描 `session_dir/*.jsonl`，返回 `{id,title,updated_at,message_count}`，按时间倒序 |
| POST | `/api/sessions` | 分配新会话 id（首次发送前懒创建） |
| GET | `/api/sessions/{id}` | 返回原始 Anthropic `MessageParam` 数组（供前端还原时间线；assistant 内容可含 `thinking` 块） |
| POST | `/api/sessions/{id}/messages` | body `{content, model?, reasoning_effort?}` → SSE 流；同会话并发 409；空内容/非法 id/非法 effort/未知模型 400；覆盖值保存在会话内存 ctx 并对后续轮生效 |
| POST | `/api/sessions/{id}/abort` | 置协作式 `cancel_flag`，返回 `{ok, was_running}` |
| DELETE | `/api/sessions/{id}` | 删除 transcript + memory（运行中 409） |
| GET | `/api/sessions/{id}/tasks` | 会话的后台任务（异步子 Agent）列表：`{tasks:[{id, kind:"agent", status, description, agent_type, model, started_at, ended_at, duration_ms, turns, input_tokens, output_tokens, error}]}`；运行中可查；无 slot → `[]`；非法 id 400 |
| GET | `/api/agents/{agent_id}/transcript?session_id=&project_id=` | 读取子 Agent 落盘对话（同步/异步均可）：`{id, meta, messages:[raw MessageParam]}`；读取 `<transcript_dir>/<id>.jsonl` + `.json`。**归属校验**：必须带调用方所在的 `session_id` 和/或 `project_id`，只返回元数据里记录的归属与之匹配的记录（会话所有 → `session_id` 相同；仅项目所有 → `project_id` 相同）；无归属信息的旧记录视为归属**默认项目**：带默认项目 `project_id` 可读，带其他项目或仅带 `session_id` 仍 404（前端回退到工具结果文本）。非法 id 400、缺参数 400、归属不符/缺失统一 404（不泄露他人 agent id 是否存在） |
| GET | `/api/usage/overview`、`/api/usage/records`、`/api/usage/filters`、`/api/usage/export.csv` | Token 用量账本（§16.23）：过滤参数 `from`/`to`/`project_id`/`unassigned`/`session_id`/`agent_id`/`agent_type`/`model`/`source`；records 分页默认 50 最大 500；非法参数 400 |

SSE 事件（每条 `data:` 一个 JSON）：`text_delta`、`thinking_delta`、`assistant_message`（含 `thinking` 字段）、`tool_use_start`、`tool_result`、`subagent_event`（`parent_tool_use_id / agent_name / agent_id / event`，内层事件与顶层同构；同步与后台异步子 Agent 都会转发，异步的 `parent_tool_use_id` 为启动它的 `agent` tool_use id）、`turn_done`、`error`，最后必发 `done {session_id, ok, cancelled}`；`KeepAlive` 心跳防代理超时。斜杠命令入队前经 `expand_slash_command` 展开（与 CLI 一致）。

#### 11.3 会话生命周期

- 每个会话一个 `SessionSlot`：`running`（CAS 互斥）、`cancel: Arc<AtomicBool>`、内存中的 `AgentContext`（跨轮保留 `last_context_tokens` 等状态）。
- 首次消息（历史描述）：`AgentContext::from_config` → `apply_instructions(mcp)` → `with_session_id` → 从磁盘 `load_session` 恢复历史 → `trim_trailing_user_messages`（该函数已不存在，现为 `begin_user_turn` 合并修复）→ `push_user_message`。
- 运行：`tokio::spawn(run_agent_loop(&mut ctx, ev_tx))`，桥接任务把 `AgentEvent` 序列化为 SSE；循环结束后把 `ctx` 放回 slot、释放 `running`、发送 `done`。
- 取消（已按后续实现修正）：显式 `abort` 置 `cancel_flag`；SSE 客户端断开只退出该转发任务，**不会**置 `cancel_flag` 取消 Agent 运行；循环在检查点以 `agent was cancelled` 退出（LLM 流/重试与部分工具已支持协作式取消）。
- 持久化仍由 `run_agent_loop` 负责（每轮历史变化后原子写 `<id>.jsonl` + `index.json`）；服务重启后按需从磁盘重建上下文。
- 安全：`/api/meta` 不暴露 `api_key`/`base_url`；密钥、base URL、模型只经环境变量 / settings 注入，不写入任何源码或前端产物。

#### 11.4 前端（`web/`）

- 技术栈：Next.js 16.5（App Router，`output: "export"` + `trailingSlash`）、React 19、TypeScript、Tailwind CSS v4（`@tailwindcss/postcss`）、shadcn/ui（`components.json` new-york，`radix-ui` 统一包、lucide-react、`tw-animate-css`）、`next-themes`（`attribute="class"`，system 默认）、`sonner`、`cmdk`、Geist 本地字体、`react-markdown` + `remark-gfm`。
- 壳层（`src/components/app-shell.tsx`、`app-sidebar.tsx`、`providers.tsx`）：
  - `SidebarProvider` + `AppSidebar`（`variant="inset"`、`collapsible="icon"`）+ `SidebarInset`；顶栏 `SiteHeader` 带侧栏折叠钮、路由/会话面包屑、命令面板按钮、主题菜单。
  - 侧栏：品牌头（0xSY Agent · 版本 · cwd）、「工作台」导航组（概览 / 对话 / Agents / 技能 / 工具 / MCP / 任务 / 设置）、「最近会话」组（新建对话 + 最近 15 条会话，悬停菜单打开/删除，运行中禁用）、底部模型信息 + 主题 + 设置入口。
  - `AppStoreProvider`（`src/components/app-store.tsx`）：启动时拉取 `/api/meta` 与 `/api/sessions`，向页面/侧栏提供 `meta / sessions / refresh` 与当前会话、运行中状态；后端不可达时外壳仍可渲染（空状态 + 一次 toast）。
  - `CommandPalette`：`⌘K / Ctrl+K` 打开，可搜索页面、会话并执行动作（新建对话、切换主题）；`⌘B / Ctrl+B` 折叠侧栏。
- 路由（全部静态导出，无动态段；会话通过 `/chat?session=<id>` 传递）：
  - `/` 概览：会话数 / 工具 / 技能 / Agents 统计卡片 + 最近会话表 + 当前环境卡（model、cwd、permission_mode、version、coordinator）。
  - `/chat` 对话：空状态（品牌 + 4 个建议提示词）或时间线（用户气泡、助手 Markdown + 代码块复制、**思考过程**折叠面板、**工具调用链**、流式光标、“思考中…”、token 用量、错误气泡、取消“已停止生成”）；底部自动增高输入框，Enter 发送 / Shift+Enter 换行，运行中变停止键（abort 后读到 `done`）；`?session=<id>` 用 `history.replaceState` 同步，刷新后从 `GET /api/sessions/{id}` 还原；`useSearchParams` 包在 `<Suspense>` 内。
  - 对话页新增（§11.7）：
    - **思考过程**（`thinking-panel.tsx`）：`thinking_delta` 流式追加，虚线卡片 + Brain 图标 + 字数 + 流式指示，边流边展开、文字开始后自动收起（用户手动切换优先）；历史里的 `thinking` 块折叠可展开；非流式网关用 `assistant_message.thinking` 补齐。**时间线作用域**：`RunState` 每次 `send` 递增 `runId`（并把旧项降为非 live），思考项带 `runId`，`applyThinkingDelta / findLiveThinkingIndex / stopTurnThinking` 只匹配当前 run——修复了"每条消息 turn 从 1 重新计数导致新消息思考并入上一条消息顶部面板"的错位问题，保证 `用户 → 思考(t1) → 文本/工具(t1) → … → 思考(t2) → 文本(t2)` 的对话顺序（实时、非流式、历史还原一致）。
    - **模型 + 推理等级选择**（`model-selector.tsx`、`lib/models.ts`）：composer 上方一行下拉（模型来自 `meta.models`，中文等级标签 无/低/中/高/超高/最高，按所选模型的 `reasoning_levels` 过滤并就近 clamp）；选择持久化 `localStorage`，每次发送带 `model` + `reasoning_effort`，运行中禁用；对话页头部/侧栏显示模型 + 推理等级徽标。
    - **调用链**（`tool-call-card.tsx`、`chat-transcript.tsx`）：同一轮的连续工具调用组成 `调用链 · N 步`——编号圆点 + 连接线 + 并行批次标记；`agent` 步骤为普通工具卡片（可展开输入/结果），带一行 `子 Agent · general-purpose · N 个子调用 · read → …` 摘要 + `查看对话` 按钮——**不再在主对话内联展开嵌套子链**。
    - **子 Agent 胶囊 + 弹出列表 + 对话抽屉**（`subagent-bar.tsx`、`subagent-sheet.tsx`、`lib/subagent.ts`、`ui/popover.tsx`）：输入框正上方居中胶囊 `N 个子智能体 [· M 个运行中] ⌄`（无子 Agent 时隐藏）；点开向上弹层列出全部子 Agent（同步 + 后台异步 + 历史）：每行左侧状态图标（运行中橙色 spinner / 完成绿勾 / 失败红叉 / 停止灰杠 / 未知灰点）、中间描述标题、右侧耗时（运行中 `<60s` 显示 `现在`、`<60min` 显示 `N分钟`、更长 `H小时M分`，每秒刷新；完成后 `<60s` 显示 `2.1s`、否则 `N分钟`）。点击行或 `agent` 卡片上的 `查看对话` 打开右侧 `Sheet`（540px，移动端全宽）：优先展示实时 `children.items`，否则凭 `agentId` 调 `GET /api/agents/{id}/transcript` 并用 `historyToTimeline` 渲染完整历史对话（思考/文本/工具链），404 → fallback工具结果；含抽屉内切换条、状态徽标、实时耗时、自动吸底。
      统一 entry 模型按 `agentId` 合并 timeline 的 `agent` 工具项、`/tasks` 任务与 `<task-notification>`：同步子 Agent 状态取工具步骤状态/耗时；异步子 Agent（`run_in_background`，结果以 `Async agent launched successfully…` 开头）状态/耗时由 `GET /api/sessions/{id}/tasks` 驱动（打开会话时、异步工具结果到达时、以及任一异步条目处于运行/未知期间每 1.2s 轮询），并以解析出的 `<task-notification>` 做历史兜底；历史还原时 `<task-notification>` 用户消息不再渲染为气泡。数据上 `SubagentChildren.items` 按事件顺序保存子时间线（thinking/text/tool）与 `startedAt/finishedAt/agentName/agentId`；子事件先于父 `tool_use_start` 到达时仍按 id 建占位节点再合并。
  - `/agents`、`/skills`、`/tools`：分别从 `/api/meta` 的 agents / skills / tools 渲染（卡片网格 / 卡片 / 表格 + 分类图标）。
  - `/mcp`、`/tasks`（历史状态）：v0.10 时为空状态占位页；当前均为真实页面（MCP 管理/任务看板，见 README 与 §16）。
  - `/settings`（历史状态）：v0.10 时只读环境信息；当前为可编辑设置页（调用 `/api/config`，支持热更新白名单字段与重启提示）。
- 静态导出下的客户端导航：`<Link prefetch={false}>` 可用（Next 生成 `<route>/index.txt` RSC 载荷，Rust `ServeDir` 正常返回）；`src/components/app-link.tsx` 集中封装，必要时可切回普通 `<a>` 整页跳转。
- 复用与历史还原：`src/lib/{api,types,history,stream,format}.ts` 沿用上一版框架无关逻辑（SSE 解析、时间线 reducer、`MessageParam` → 线性时间线、`tool_result` 按 `tool_use_id` 回填工具卡片）。

#### 11.5 验证

- Rust：`cargo test` **382** 用例通过（379 lib + 3 bin；含 web API / SSE / 静态托管 / 事件映射 / 思考与推理等级 / 子 Agent 嵌套事件 / 后台任务列表与子 Agent transcript 测试）。
- 前端：`npm run build:static` 产出 `web/out`（8 个路由页），`npx tsc --noEmit`、`biome check` 通过。
- 浏览器（Playwright 对 `http://127.0.0.1:8787` 上的 Rust 静态托管）：概览真实数据、侧栏 8 个路由客户端跳转与面包屑、⌘K 命令面板、历史会话（hello）时间线与工具卡片展开、亮/暗主题、移动端抽屉；0 console error（仅 Geist 字体 preload 警告）。另用浏览器级 mock SSE 覆盖流式输出、停止、409、删除与断线。
- 真实网关端到端（8787，推理等级选“高”）：`thinking_delta` → 折叠的思考过程面板（展开可见思考原文）；`read` 失败卡片（红色失败徽标 + 展开输入/结果）；`agent` 工具卡片折叠摘要 `子 Agent · 1 个子调用 · read`、展开可见嵌套 `read Cargo.toml → lines 1-5` 子步骤、子 Agent 输出与结果；头部模型/推理等级徽标与 composer 选择器；console 0 error。
- v0.9 真实网关复验（8787）：同一会话连续两条消息（推理等级高）各自出现独立思考面板且分别位于各自用户气泡之后（`用户→思考→391→用户→思考→399→用户→思考→…→agent 链→回答`），刷新后顺序不变；子 Agent 抽屉显示 `思考过程 137 字`、`bash` 步骤与带代码块的子输出；主对话中 `agent` 步骤仅保留摘要行 + `查看对话`；console 0 error。
- v0.10 真实网关复验（8787，后端 382 tests）：同一句里后台启动两个 `explore` 子 Agent（`run_in_background=true`）并 `task_output` 等待——运行中输入框上方胶囊显示 `2 个子智能体 · 1 个运行中`，`agent` 卡片摘要行实时显示子链（`explore · 22 个子调用 · glob → glob → …`）；完成后弹层两行 `List files in current directory 31.4s`、`Read first line of Cargo.toml 1.2s`（绿勾），点击第一行打开抽屉显示落盘完整对话（`思考过程 138 字`、多段 `思考过程 2562/2579 字`、`glob` 步骤链、25 个子调用、`后台运行` 标签、顶部切换条）；console 0 error。后端单独实测：异步子事件 53 个 `subagent_event` 与启动 tool_use id 一致、`/tasks` 观测到 `running → completed`（`duration_ms` 4186/16855）、同步/异步 `/transcript` 均 200。
- 后端单独实测（隔离端口 + 临时 OXSY_HOME）：`/api/meta` 返回 109 个网关模型 + `reasoning_effort`；`reasoning_effort=high/low` 的思考流与工具循环（含 thinking 块回放）正常；子 Agent 嵌套事件 `parent_tool_use_id` 与父 `agent` tool_use id 一致；模型覆盖 `deepseek/deepseek-flash` 可用，非法模型/等级 400。

#### 11.6 已知限制

- （历史 v0.10 限制，已过时）MCP / 任务已为真实页面，Web 已支持附件上传、会话重命名与搜索、项目化工作区、用量/漏洞看板等；权限审批 UI 已由 §16.44 补齐（Web 审批卡片 + CLI TTY 提示），`Ask` 不再由 `DenyPrompter` 一律拒绝。
- （已按后续实现修正）前端 SSE 断线后自动重连并按 `seq` 续传（`use-session-events`）；对话运行中切到其他页面/断开 SSE 只停止转发，不会取消后端运行；服务重启后运行中的任务丢失（磁盘 transcript 保留已完成部分）。
- 事件流状态同步规则（2026-12-29）：① `hello.epoch` 变化（后端重启）或任意 `hello.reset`（含首个 hello）都先 `GET /api/sessions/{id}` 对齐再重放——重启会清空内存中的运行态、子 Agent 与待审批，快照是唯一权威；对齐期间到达的事件缓冲，对齐后只应用 `seq > last_seq` 的部分。② 服务端 `running` 为权威：重连拿到快照为 `running:false` 时无条件纠正本地「运行中 / 停止中」（仅排除本地 POST 在途与对齐期间新到达的 `run_start`），避免 `done` 丢失后停止键常亮、自动续跑被抑制。③ `POST /messages` 返回 `accepted:"started"` 即本地标记运行中（与随后的 `run_start` 幂等），该窗口内的下一条消息判为「排队」而非再次「发送」。④ 对齐时把快照末尾属于当前 turn 的全部助手文本块（被思考块分隔的 `A` / `B`）一并打上 run/turn 标记，随后到达的 `assistant_message` 全文不再把 `B` 替换成 `A+B` 造成重复。⑤ 对齐缓冲溢出时保留 `permission_request` / `permission_resolved` / `run_start` / `done` / `error`（上限 200 条），恢复游标停在最早保留事件之前，保证其不被去重守卫丢弃；连续 3 次溢出后若仍有 ≥200 条待转发则追加一次快照对齐。纯逻辑回归测试见 `web/tests/`（`cd web && npm test`，Node 原生 `node:test`，无新增依赖）。
- （已按后续实现修正）LLM 流/重试可取消、并发工具 `abort_all`、前台 bash 可杀进程组；`DELETE` 现已清理 transcript/memory/meta/plan/topology/blackboard/coverage/附件/子 Agent 记录并停止该会话浏览器实例。
- （历史）前端历史时间线不还原工具耗时与运行中状态；子 Agent 内部事件不写入主 transcript（实时靠 `subagent_event`，刷新靠 `GET /api/agents/{id}/transcript`）。`bash` 已支持 `run_in_background`（后台命令分区已实现），`tasks`/`transcript` 状态在服务重启后丢失。
- 切换模型只更新 provider 与 `ctx.model`，不重建系统提示词里的 `Model:` 行；推理等级默认 `none`（不传 thinking 参数）；网关目录里超出 `none|low|medium|high|xhigh|max` 的等级值由前端过滤。

> 以上为 v0.10 已实现状态；下一阶段（后台子 Agent 与可插话对话、browser-use 浏览器能力、流量面板）的规划见 §12。

#### 11.7 模型思考、模型等级与嵌套调用链（新增）

**模型思考（reasoning / thinking）**
- 配置：settings `reasoning_effort` / 环境变量 `OXSY_REASONING_EFFORT`，取值 `none|low|medium|high|xhigh|max`，默认 `none`（非法值启动报错）。
- 请求构造（`src/providers/llm.rs::build_message_params`）：`none` → 不传 thinking / output_config；其余 → `thinking: {type:"enabled", budget_tokens: N}` + `output_config: {effort: <level>}`（预算 low=1024 / medium=2048 / high=4096 / xhigh=8192 / max=12000，并 clamp 到 `max_tokens` 以下）。
- 流式：SDK 的 `content_block_delta` → `ContentBlockDelta::Thinking(ThinkingDelta)` → 回调 → `AgentEvent::ThinkingDelta { turn, text }` → SSE `thinking_delta`；`AssistantTurn.thinking` 汇总本轮思考文本。assistant 消息（含 thinking 块）照常进入历史并经 `GET /api/sessions/{id}` 返回；已实测网关接受带 thinking 块的历史回放（多轮、工具循环、第二条用户消息），思考块保留。
- CLI：`EventPrinter` 忽略 `ThinkingDelta`，stdout 仍只输出正文。

**模型列表 + 推理等级**
- `src/providers/models.rs`：启动时 `GET {base_url}/v1/models`（`x-api-key`、`anthropic-version: 2023-06-01`，5s 超时，`reqwest`），映射为 `{id, display_name, reasoning_levels}`（取 `reasoning_levels`，fallback `supported_reasoning_levels[].effort`，否则 `["none"]`）；失败只记日志不阻塞启动；配置模型不在目录中时追加合成项（`["none","low","high","max"]`）。
- `WebState` 缓存目录并在 `/api/meta` 暴露；`POST /api/sessions/{id}/messages` 可带 `model` / `reasoning_effort`：校验（目录非空时未知模型 400；等级非法 400），模型变化时用 `llm_factory` 重建 provider 并更新 `ctx.model`，等级写入 `ctx.reasoning_effort`（子 Agent 继承）。

**子 Agent 嵌套调用链**
- `AgentEvent::SubagentEvent { parent_tool_use_id, agent_name, agent_id, event: Box<AgentEvent> }`。
- 编排器把父事件 `tx` 与当前 `tool_use` id 传入每次工具调用的 `ToolContext`（`subagent_event_tx` / `parent_tool_use_id`）；`agent` 工具把它们带入 `run_subagent` → `agents/runtime.rs::execute_subagent_loop` 在并发排空子事件时把 `ThinkingDelta / TextDelta / ToolUseStart / ToolResult` 包装为 `SubagentEvent` 发往父流（最终文本/用量/错误的内部统计不变）。
- SSE：`{"type":"subagent_event","parent_tool_use_id":"…","agent_name":"general-purpose","agent_id":"…","event":{…}}`；同步子 Agent 与后台异步子 Agent 都转发（异步在 `run_background_subagent` 中用同一 `SubagentEventForwarder` 接入 `execute_subagent_loop`；父运行结束后的发送失败被忽略）；嵌套深度上限仍为 1。
- 后台任务可观测性：`SessionSlot` 持有 `tasks: Arc<TaskRegistry>`（创建/重建 `AgentContext` 时注入 `ctx.tasks` / `ctx.tool_ctx.tasks`），因此运行中 `slot.ctx` 被移入循环任务时仍可经 `GET /api/sessions/{id}/tasks` 查询任务（`TaskState` → JSON）；`/api/agents/{agent_id}/transcript` 读取 `default_transcript_dir()`（受 `OXSY_HOME` 影响）下的 `<id>.jsonl` 消息与 `<id>.json` 元数据（校验 id 字符集；元数据缺失/损坏返回 `null`，坏行 500）。
- 子 Agent 对话记录的归属与级联删除：`persist_transcript` 在 `<id>.json` 中写入 `session_id` / `project_id`（取自子上下文；CLI 等无会话运行写 `null`）。读取接口按上表校验归属（硬约束 6）。`delete_session_core` 在会话文件删除后调用 `remove_session_derived_data`：删除元数据记录了**该会话**的 `<id>.jsonl|.json|.log`、该会话启动的后台命令清单与日志（`tasks::remove_bash_task_files(BashTaskOwner::Session)`）以及用量账本中该会话的条目（`UsageStore::remove_session`）；`DELETE /api/projects/{id}?purge=true` 另外删除仅归属该项目（无会话）的对话记录、无会话的后台命令记录与该项目用量条目（`UsageStore::remove_project`），普通删除（detach）保留这些数据。均为尽力而为，不阻塞删除。**旧记录处理**：写入归属之前落盘的 `<id>.json` 没有 `session_id`/`project_id`，无法证明属于任何会话/项目，因此读取接口不再提供（前端回退到 `agent` 工具结果文本），也不会被任何删除级联清掉，需人工清理 `~/.0xsy/agents/`。

---

#### 11.8 AI 输出视觉与动效改造（参考 Alma 风格，2026-12-28）

参考 `yetone/alma`（MIT）当前桌面/Web 设计规范（`desktop-native/internal/app` 的 `msg_classic_prose`、`activity-segment`、`w5_codeblock`、`w5_reasoning`、`motion_craft`、`m1_shimmer`、`mp_shimmer`、`mp_messages`、`loading-orb` 移植实现及其官方截图）。Alma 自 0.4.491 起前端已从 React 迁移至 Go+MyGo（WASM），本次提取其设计 token、字阶行距、动效曲线参数与交互 fallback，用纯 CSS/Tailwind 变量 + React + Radix（`Presence` / `--radix-collapsible-content-height`）实现，**未新增任何 npm 依赖**，未改动 SSE 数据层（`lib/stream.ts`）与 `components/ui/`。

- **用户气泡**：新增主题变量 `--chat-user-bg` / `--chat-user-fg`（浅 `oklch(0.945)` 柔灰、深 `oklch(0.235)` 暗灰，替换原 `bg-primary` 大黑/大白块），圆角 `24px 4px 24px 24px`，`max-w-[88%] sm:max-w-[80%]`。本地新发送（`status` 非空且无 `sourceMessageIndex`）播放一次 `userMessageFloatIn`（450ms `cubic-bezier(.22,1,.36,1)`，0%→70%→100% 三段 keyframe）与 `userMessageSheen`（120deg 斜向高光带，0.1s 延迟、0.9s、峰值不透明度 0.55）；用纯 `useState` 初始值锁存，历史加载与重连对账（`status` 为 `undefined`）绝不重播。
- **消息流布局与工具活动轨（ActivitySegment）**：去掉助手正文每条消息重复的 28px 头像与思考/工具块的 `sm:pl-10` 错位缩进，正文、思考、工具共享同一左边界。工具按「同一模型轮次（`turn`）或同一来源 assistant 消息（`sourceMessageIndex`）」聚合为一个活动段（`chat-transcript.tsx: buildBlocks`）：
  - 多工具（≥2）：折叠为一行摘要（动词+对象分类汇总，如「执行 1 条命令、读取 1 个文件 等」，错误附带柔和 `N 失败` 药丸与图标）；回合尾部活动段运行中（`live`）或有工具运行时保持展开（Alma `holdOpen`），头部显示当前运行工具的 shimmer 动词 + 单行宾语 + `RollText` 滚动时钟，回合结束后自动折叠；手动切换始终优先。
  - 单工具：直接渲染一行紧凑工具行，不套冗余外层摘要头。
  - 工具行（`ToolCallCard`）：去掉 `.glass` 毛玻璃卡片墙、编号圆圈与常驻鲜绿对勾，改为无框单行 `verb` + `object`（路径取后 3 段、命令折叠空白截 96 字、Alma 官方中文动词表「读取/正在读取」「执行/正在运行」「编辑/正在编辑」等）；运行中为 5px 暖琥珀（`#cba887`）2s 呼吸圆点，失败为柔和红（`--soft-red`）小叉；Edit/Write 行尾显示 `+N`/`-N` 增删行数；chevron 平时隐藏、悬停或展开淡入；动词变化带 160ms 淡入位移（`oxsy-label-swap`）。轨道为左侧 1px 竖线（`border-l border-border/70`）。截图缩略图与「子 Agent · 查看对话」入口仍常驻行下方可见，不藏进折叠区。
  - 工具详情（`tool-detail.tsx`）：Bash 为单一柔和终端面（`$ command` 在上、细分隔线、输出在下并支持「其他参数」展开与复制）；`edit` 展示行级 LCS diff（`computeLineDiff`，极淡红绿行底色）；普通工具标量参数用两列键值表、复杂值与结果用洗色代码块。
- **思考过程（`ThinkingPanel`）**：去虚线卡片框，改为轻文字行（Brain 小图标 + `思考过程`，保留「思考过程」文本以满足现有 e2e 选择器；流式中文字本身走 shimmer 渐变、右侧显示「思考中」+ 计时），展开体为左侧引导细线 + muted 正文并自动贴底。流式结束后延迟 **1000ms** 再自动收起并记住本次耗时（`· Ns`），展开/收起使用 Radix `Presence` + `--radix-collapsible-content-height` 的 240ms / 160ms 高度与不透明度动画（首挂载不动画、展开结束回到 auto 高度不打断流式增长）。
- **Markdown 阅读排版（`.chat-prose`）**：正文 14px（桌面 15px）/1.7，墨色为 `foreground` 86% 柔化浓度，`strong` 与标题恢复满色 600；标题尺寸 1.3/1.15/1.08/1.05em、上距 1.7em/下距 0.4em（贴近下文、远离上文）；段落去掉 `whitespace-pre-wrap`（软换行按 CommonMark 自然折行）；行内 code 去掉边框改前景 7%（浅）/10%（深）洗色；引用块去掉 `italic`（中文斜体难看）；表格去外框改细横线；列表 `pl-1` 拉开标记间距。
- **代码块**：Alma「一整块柔和面」（`bg-code-surface` 前景 3.5%/5% 洗色，无外框、无独立深色头栏），左上 11px 语言名；右上复制与自动换行按钮悬停/聚焦淡入（复制成功 2s 内显示柔和绿 `已复制` 与 Check 弹入）；纯 TS 零依赖分词器（`lib/highlight.ts`）提供 4 色低饱和语法高亮（关键字/函数 `#4f5394`/`#a7aade`、字符串 `#3f6f45`/`#9dbf98`、数字 `#83612a`/`#cfae74`、注释 `#64646d`/`#96969f`）。
- **流式动效**：
  - 平滑吐字 `hooks/use-smooth-reveal.ts`：仅作用于展示层，首挂载已有文本不重打，非追加替换（对账）立即全量同步，`streaming=false` 当帧同步最终全文；积压文本按移动平均到达间隔在 110–200ms 窗口内以约 40ms 节拍匀速放出，空闲无定时器。
  - 词级渐显：纯 CJK 字符 / 拉丁词切分，`key` 为源字符偏移，`opacity 0→1`、`320ms cubic-bezier(.23,1,.32,1)`，仅包裹纯字符串子节点（跳过 `code`/`pre`/`a`/`strong`），保持 `display:inline` 不破坏列表标记与中文换行；非流式不包裹 `span`。未闭合行内反引号在展示层临时闭合（`closeOpenInlineCodeForStream`，围栏代码块内不处理），避免流式中途露出半截反引号字符造成的闪烁。
  - 新出现的非段落块（标题/代码块/表格/`hr`）播放 4px 上浮淡入（500ms），列表仅淡入；去掉原 `step-end` 硬闪方块光标。思考等待指示器（`ThinkingRow`）改为 canvas 绘制的 **LoadingOrb 3D 点阵魔方球**（30 点、14 次切片转动、按深度调点半径与不透明度、DPR 高清、后台标签页暂停、跟随深/浅主题墨色）+ shimmer「正在思考」。
- **输入框（`ChatComposer`）与空状态/回到底部**：Composer 改为实色 `bg-card` 细发丝边 20px 圆角、textarea 居顶、单行底部工具栏（回形针 + 模型控制 + ContextMeter / 用量），发送按钮改为圆形 `rounded-full` 灰底禁用态，停止按钮改为柔和淡红底（`bg-destructive/10 text-destructive`），按下 `active:scale-90` 反馈；运行中外圈 1px 流光弧（conic-gradient 3s/圈，`@property` 驱动）。回到底部按钮改为输入框上方居中圆形浮钮（带 opacity/scale 平滑显隐、隐藏时 `tabIndex=-1` + `aria-hidden`）。空状态加 hero 淡入与建议药丸错峰上浮（140ms 起、每个间隔 70ms 阶梯），去掉 `text-white` 硬编码。顶栏面包屑「对话」补 `shrink-0 whitespace-nowrap` 修复 390px 竖排折行。
- **可访问性与降级**：所有新增 CSS 动画均提供 `@media (prefers-reduced-motion: reduce)` 静态降级（shimmer 退化为 45–55% 静态文字色、折叠/位移/词渐显关闭）；保留所有既有 `data-testid`、导出签名（`CopyIconButton`/`ToolCallCard`/`ToolChain`）与 `ToolCallCardProps` 字段；未改 `components/ui/`。
- **验收实测（不执行 `npm run build`/`build:static`，`web/out` 零改动）**：`npm run typecheck` 与 `npm run lint`（biome check 146 文件）通过；纯函数 Node 测试含 4000 组随机字符串分词无损还原 roundtrip、工具摘要与 diff 断言通过；用独立端口 `next dev` + 本地 Node mock API/SSE 服务器（不连真实模型/后端）+ 本机 Chrome Playwright 实测：深/浅主题下活动段折叠摘要、Bash `$` 详情、Edit diff、语法高亮、悬浮操作栏均符合预期；1280/768/390 × 深/浅 6 组组合页面横向溢出均为 0；390px 面包屑「对话」单行不折行；真实 SSE 流式测试（`POST messages` 触发脚本化 `thinking_delta`/`tool_use_start`/`tool_result`/`text_delta`/`done`）验证思考自动展开、运行中 Composer 流光与柔和停止键、词渐显 `.oxsy-word` 出现、结束后自动折叠且最终文本完整仅出现 1 次；全程 0 个 pageerror（console 仅有既有 `ui/sidebar.tsx` `SidebarMenuSkeleton` `Math.random()` 宽度导致的 SSR hydration 警告，本次未触碰该组件）。

复审与修复记录（独立只读审查 agent + 逐项复测）：审查 agent 对 `4d633c3..master` 做了合规核查（全部硬约束通过：`web/out` 零改动、`components/ui`/`package.json`/`lib/stream.ts` 未动、Tailwind v4 类名编译验证通过、Python 单测 79+11 通过）并报告了前端 1 个 P1、2 个 P2、3 个 P3，现已全部修复：

- P1-1（`useSmoothReveal` 定时器饿死）：原实现在依赖 `text` 的 effect 里建/清 `setTimeout`，当文本更新间隔持续小于 40ms 时在途 tick 被反复取消。改为自持定时循环（timer 引用只在循环内部自续、非追加 snap/非流式/卸载时才清理），到达 effect 只写 ref 并调 `loop.ensure()`。真实 Chrome + React 19 复测 reviewer 的 20ms 间隔到达原用例：修复前 t=320/620ms 均显示 0 字；修复后 t=150/320/620ms 显示 21/52/127 字（原文 155 字）平滑推进，`streaming=false` 当帧同步 155/155，非追加替换立即全量，空闲与卸载后残留 timer 均为 0。
- P2-1（`closeOpenInlineCodeForStream` 误污染正文/代码）：围栏跟踪改为 CommonMark 规则（≤3 前导空格、闭合标记同字符且长度 ≥ 开围栏、尾部仅空白、反引号围栏 info 不含反引号；未闭合围栏内一律原样返回）；行内反引号串按等长跨度配对（配对区间直接跨过内部反引号），仅当行内恰好剩 1 个未配对、未转义且长度为 1 的后有内容单反引号时才补闭合。`remark-parse` + `remark-gfm` AST 实测 13 个平衡样例（含 双反引号跨度内嵌单反引号样例、多段代码样例 ```` 围栏套反引号等）返回逐字节不变，reviewer 的 4 反引号围栏复现用例代码内容零污染，未闭合单反引号样例补全后 AST `inlineCode` 值精确。
- P2-2（`highlight.ts` 块注释 O(n²) 与大代码块开销）：重写为纯 `startsWith`/`indexOf`/字符扫描的线性分词器（无正则扫描，未闭合注释用一次 `indexOf` 跳完），并对 >20,000 字符代码直接回退纯文本（无损、1 个 token）。实测 18 KB 未闭合 `/*` 分词由 reviewer 测得的 ~377ms 降至 **0.04ms**、17.5 KB 未闭合 `<!--` 由 ~300ms 降至 **0.05ms**、105 KB 代码 `fallback` 回退耗时 **0.05ms**；5000 组随机对抗字符串分词 roundtrip 全部无损还原。
- P3-1/P3-2/P3-3：活动段摘要按钮去掉覆盖可见摘要的通用 `aria-label`（改为 `title` 提示，按钮可访问内容直接含摘要与失败数）；新增 `DotWave`、运行琥珀呼吸点及新增加载图标补 `motion-reduce:animate-none`；`browser` 的 `click`/`type`/`scroll` 行宾语不再重复英文动作词（如「正在点击 元素 #12」「输入 元素 #5 · "admin" ↵」）。
- 复审后整页端到端回归：独立端口 `next dev` + 本地 mock SSE + 本机 Chrome Playwright 共 35 项断言全部 PASS（深浅色、6 组宽度零横向溢出、390px 面包屑不折行、活动段可访问内容含摘要、Bash/diff/高亮、流式全流程文本零重复、0 pageerror、排除既有 `SidebarMenuSkeleton` 警告后 0 console.error）；`npm run typecheck` 与 `npm run lint` 均通过，`web/out` 始终零改动。


---

#### 11.9 设计变量与结构规范（结构化设计基础层，2026-12-29）

在 `web/src/app/globals.css` 建立结构化设计 token，并以 token 统一 `web/src/components/ui/` 的 25 个 shadcn 基础组件。总原则：**通过尺寸/间距/圆角档位与对齐提升秩序感，不新增任何渐变、玻璃、模糊、3D 或装饰性阴影**（既有 `.glass*` 类保留，仅把硬编码圆角/尺寸换成 token）。

**1. 原生 CSS 变量（`:root`，可用 `var()` 访问）**

| 类别 | 变量 | 数值 |
| --- | --- | --- |
| 尺寸档位 | `--size-16` / `--size-24` / `--size-32` / `--size-40` / `--size-48` | 16px / 24px / 32px / 40px / 48px |
| 图标容器 | `--size-icon` / `--size-icon-md` / `--size-icon-lg` / `--size-icon-xl` | `--size-16`(16) / `--size-24`(24) / `--size-32`(32) / `--size-40`(40) |
| 控件高度 | `--size-control-xs` / `--size-control-sm` / `--size-control` / `--size-control-lg` | `--size-24`(24) / `--size-32`(32) / `--size-40`(40) / `--size-48`(48) |
| 头像 | `--size-avatar-sm` / `--size-avatar-md` / `--size-avatar-lg` | 24px / 32px / 40px |
| 间距（4px 栅格，对应 Tailwind 1 单位 = 4px） | `--space-1` .. `--space-16` | 4 / 8 / 12 / 16 / 20 / 24 / 32 / 40 / 48 / 64 px |
| 圆角档位 | `--radius-inline` / `--radius-control` / `--radius-nested` / `--radius-card` / `--radius-overlay` / `--radius-full` | 4px / 8px / 12px / 16px / 24px / 9999px |
| 兼容 | `--radius` | `var(--radius-card)`（16px） |

**2. `@theme inline` 的 Tailwind 映射**

| Tailwind 类 | token | 结果 |
| --- | --- | --- |
| `size-icon` / `h-icon` / `w-icon` / `p-icon` / `gap-icon` 等 | `--spacing-icon: var(--size-icon)` | 16px |
| `*-icon-md` / `*-icon-lg` / `*-icon-xl` | `--spacing-icon-md|lg|xl` | 24 / 32 / 40px |
| `h-control-xs` / `h-control-sm` / `h-control` / `h-control-lg`（及 `size-control*`） | `--spacing-control-xs|sm|control|lg` | 24 / 32 / 40 / 48px |
| `size-avatar-sm|md|lg`（及 `h-*`/`w-*`） | `--spacing-avatar-sm|md|lg` | 24 / 32 / 40px |
| `rounded-xs` | `--radius-xs: var(--radius-inline)` | 4px |
| `rounded-sm` | `--radius-sm: var(--radius-control)` | 8px |
| `rounded-md` | `--radius-md: var(--radius-nested)` | 12px |
| `rounded-lg` | `--radius-lg: var(--radius-card)` | 16px |
| `rounded-xl` / `rounded-2xl` | `--radius-xl|2xl: var(--radius-overlay)` | 24px（`2xl` 为过渡别名，新代码用 `lg`/`xl`） |

**3. 工具类**

- `.icon-first-line`：`margin-block-start: max(0px, calc((1lh - var(--size-icon)) / 2))`，用于多行文本首行与 16px 行内图标垂直居中；父容器 `flex items-start`，图标 `size-icon shrink-0 icon-first-line`，单行直接用 `items-center`。
- `.icon-first-line-md`：同上，对应 24px 图标（`--size-icon-md`）。
- `.glass-panel` / `.glass` / `.glass-strong` 圆角由 18px 归到 `var(--radius-card)`（16px）；`.chat-prose code:not(pre code)` 圆角改为 `var(--radius-inline)`（4px）。

**4. 四条结构规则**

1. **尺寸**：图标/头像容器 16/24/32/40；控件高度 24/32/40/48。
2. **间距**：只用 4px 倍数；禁用 0.5/1.5/2.5/3.5 等半档，按最近 4px 档归位、平局向上（2→4、6→8、10→12、14→16）。
3. **圆角**：4/8/12/16/24 档；控件 8，嵌套 12，卡片 16，弹层/大容器 24，胶囊/头像 full；嵌套同心：内圆角 = max(0, 外圆角 - 内边距)（例：外层 16 + 内边距 8 → 内层 8；外层 16 + 内边距 4 → 内层 12；外层 24 + 内边距 8 → 内层 16；外层 24 + 内边距 16 → 内层 8）。
4. **对齐**：同级元素共用左对齐线；行内图标与文字首行垂直居中。

**5. 基础组件统一约定（`web/src/components/ui/`）**

- **Button**：尺寸 `xs`=24(`h-control-xs`)、`sm`=32(`h-control-sm`)、`default`=40(`h-control`)、`lg`=48(`h-control-lg`)；图标按钮 `icon`=40(`size-control`)、`icon-xs`=24、`icon-sm`=32、`icon-lg`=48；圆角 `rounded-sm`(8)；内隙 4px 倍数；`[&_svg]` 统一 `size-icon`(16)。
- **Input / Textarea / Select**：默认高度 40(`h-control`；Select `sm` 为 32)，Textarea 最小高度 40(`min-h-control`)；圆角 `rounded-sm`(8)；图标 16px；`px-3`、`py-1/2`。
- **Badge**：`h-control-xs`(24)、`rounded-full`、`gap-1`、`px-2`、图标 16px。
- **Card**：`rounded-lg`(16)，内部 `gap-6` / `px-6` / `py-6`（4px 倍数）。
- **Dialog / Sheet / Command**：大弹层 `rounded-xl`(24)；Dialog `p-6`，Sheet header/footer `p-4` / `gap-2`，Command 输入栏 `h-control`(40) / 命令面板输入与行 `h-control-lg`(48)。
- **DropdownMenu / SelectContent / Popover / ContextMenu**：内容 `rounded-md`(12)，内边距 `p-1`(4)，菜单项 `rounded-sm`(8)，满足 12-4=8 同心；菜单项/标签/分组标题 padding 归到 4px 倍数（`py-2`、`px-2`），图标 16px。Popover 内容 `p-4`(16)。
- **Tooltip / Kbd**：Tooltip 内容 `rounded-sm`(8)、`px-3 py-2`、箭头 `size-3 rounded-xs`；Kbd `rounded-xs`(4)、`h-5 min-w-5 px-1`。
- **Avatar**：`sm`=`size-avatar-sm`(24)、`default`=`size-avatar-md`(32)、`lg`=`size-avatar-lg`(40)；`rounded-full`；角标 8/12px，GroupCount 24/32/40 且同档。
- **Sidebar**：面板 `rounded-lg`(16)；菜单按钮统一采用控件档位（`default`=`h-control-sm`(32)、`sm`=`h-control-xs`(24)、`lg`=`h-control-lg`(48)），圆角 `rounded-sm`(8)，图标 `size-icon`，折叠态 `size-control-sm`(32)；子菜单按钮 `h-control-sm`(32)、`rounded-sm`(8)；分组标签/动作、角标归入对应控件档位并保持居中；`SidebarInput` 高 32。
- **Table / Empty / Breadcrumb**：表格头 `h-control`(40)、单元格 `p-2`；空状态 `rounded-lg`(16)、插画容器 `size-icon-xl`(40) + 内部图标 `size-icon-md`(24) + `rounded-md`(12)；面包屑间距 `gap-2`/`sm:gap-3`、分隔图标 16px、省略号容器 `size-control`(40)。
- **Switch**：轨道 default 20×32、sm 16×24，圆角 `rounded-full`；滑块 16/12px。
- **Skeleton**：`rounded-sm`(8)。
- 焦点环宽度（如 `focus-visible:ring-[3px]`）属于可访问性，保留不动；不引入任何新的渐变/玻璃/模糊/3D/装饰性阴影。
