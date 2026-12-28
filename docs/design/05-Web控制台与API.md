# Web 控制台与 HTTP/SSE 接口

> 本文件由《开发设计文档》拆分而来。对应原 §11。
> 拆分时间：2026-12-28；内容未改写，章节编号沿用原编号。

---

### 11. Web 控制台（已实现）

> **历史版本存档（v0.10 时期）**：§11.2–§11.6 的路由/请求响应契约、前端页面与已知限制已大面积过时。当前真实契约以 README 与 §16 为准，例如：`POST /api/sessions` 必须带 `project_id` 且立即写 `.meta.json`（不再是懒创建）；`POST /api/sessions/{id}/messages` 返回 JSON `{accepted:"started"|"queued"}`，SSE 走独立的 `GET /api/sessions/{id}/events`；`GET /api/sessions/{id}` 返回含 `messages/plan/topology/running/has_pending` 等字段的对象而非原始 `MessageParam` 数组；`/mcp`、`/tasks`、`/settings` 均为真实页面（设置页可编辑）；SSE 断线前端自动重连续传且断开不取消运行；`bash` 支持后台运行；`trim_trailing_user_messages` 已不存在（现为 `begin_user_turn` 合并修复）。仍成立：无权限审批 UI（`Ask` 在无 prompter 时由 `DenyPrompter` 拒绝）、无 OpenTelemetry。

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
| GET | `/api/agents/{agent_id}/transcript` | 读取任意子 Agent 落盘对话（同步/异步均可）：`{id, meta, messages:[raw MessageParam]}`；读取 `<transcript_dir>/<id>.jsonl` + `.json`；非法 id 400、缺失 404 |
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

- （历史 v0.10 限制，已过时）MCP / 任务已为真实页面，Web 已支持附件上传、会话重命名与搜索、项目化工作区、用量/漏洞看板等；仍无权限审批 UI（配置为 `ask` 时 `Ask` 仍由 `DenyPrompter` 直接拒绝，需要显式 allow 规则或 `bypassPermissions`）。
- （已按后续实现修正）前端 SSE 断线后自动重连并按 `seq` 续传（`use-session-events`）；对话运行中切到其他页面/断开 SSE 只停止转发，不会取消后端运行；服务重启后运行中的任务丢失（磁盘 transcript 保留已完成部分）。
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

---
