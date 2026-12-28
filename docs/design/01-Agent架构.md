# Agent 架构：主 Agent + 子 Agent

> 本文件由《开发设计文档》拆分而来。对应原 §2。
> 拆分时间：2026-12-28；内容未改写，章节编号沿用原编号。

---

### 2. Agent 架构：主 Agent + 子 Agent

#### 2.1 心智模型

```
主 Agent = AgentLoop + 主 AgentContext（完整对话历史 + 主工具池 + 主权限）
子 Agent = AgentLoop + 派生 AgentContext（独立/继承上下文 + 受限工具池 + 自己的权限）
```

两条正交的设计轴：

| 轴 | 取值 | 说明 |
|---|---|---|
| 上下文轴 | `fresh`（默认） | 子 Agent 从零开始，只拿到 prompt |
|  | `fork`（进阶） | 继承父的完整对话、system prompt、工具数组，用于共享 prompt cache / 继承理解 |
| 生命周期轴 | `sync`（默认） | 在父 agent 的当前 tool call 内同步等待结果，返回 `tool_result` |
|  | `async` | 立即返回 `async_launched`，完成后通过 `<task-notification>` 作为 user 消息回注父对话 |

复杂的部分全部围绕三件事：**上下文隔离 / 共享、结果回传、生命周期与清理**。

#### 2.2 核心数据模型

##### 2.2.1 AgentDefinition

```ts
type AgentDefinition = {
  name: string
  whenToUse: string                 // 给主 Agent 看的“何时用”
  systemPrompt: string | ((ctx) => string)
  tools?: '*' | string[]            // 白名单
  disallowedTools?: string[]
  model?: 'inherit' | string        // 默认 inherit 父模型
  effort?: number | string
  permissionMode?: PermissionMode
  maxTurns?: number
  skills?: string[]                 // 启动时预加载到上下文的 skill
  mcpServers?: McpServerSpec[]      // 私有 MCP，随 agent 生命周期
  hooks?: HooksConfig               // 会话级 hooks
  background?: boolean              // 定义级强制后台
  isolation?: 'worktree' | 'remote'
  memory?: 'user' | 'project' | 'local'
  omitClaudeMd?: boolean            // 只读探索类 agent 可省略 CLAUDE.md
  initialPrompt?: string
  color?: string
}
```

来源优先级（后者覆盖前者）：`built-in < plugin < user < project < flag < policy`。

内置 Agent 示例：

| Agent | 工具 | 模型 | 上下文特点 |
|---|---|---|---|
| `general-purpose` | `*` | 默认 inherit | 全功能子 Agent |
| `Explore` | 只读（禁止 Edit/Write/Agent） | 轻量模型（如 haiku）或 inherit | `omitClaudeMd: true`，省略 gitStatus，省 token |
| `Plan` | 只读 + 规划 | inherit | 输出“关键文件清单”，`omitClaudeMd: true` |
| `fork`（合成） | 父的 exact tools | inherit | 继承父完整历史 + 系统提示词字节 |

##### 2.2.2 AgentContext

单个 Agent 运行所需的全部上下文：

```ts
type AgentContext = {
  agentId: string
  parentId?: string
  definition: AgentDefinition

  // 对话与输入
  messages: Message[]               // 该 agent 自己的消息数组
  systemPrompt: SystemPrompt        // 分段数组，便于缓存切分

  // 能力
  tools: Tool[]
  model: string
  thinking: ThinkingConfig
  permissionMode: PermissionMode
  mcpClients: McpClient[]

  // 状态与生命周期
  abort: AbortController
  readFiles: FileStateCache         // 文件读取缓存（去重/未变桩）
  contentReplacementState?: ContentReplacementState // 工具结果预算
  queryTracking: { chainId: string; depth: number }

  // 访问全局状态
  getAppState(): AppState
  setAppState(fn: (prev: AppState) => AppState): void
  setAppStateForTasks(fn): void     // 直达根 store（任务注册/事件）

  // 运行限制
  maxTurns?: number
  querySource: QuerySource          // 归属：main / agent:builtin:<type> / agent:custom
}
```

##### 2.2.3 任务与通知

```ts
type TaskType =
  | 'local_bash' | 'local_agent' | 'remote_agent'
  | 'in_process_teammate' | 'local_workflow' | 'monitor_mcp' | 'dream'

type TaskStatus = 'pending' | 'running' | 'idle' | 'completed' | 'failed' | 'killed'

type TaskStateBase = {
  id: string                        // 带类型前缀：a=agent, b=bash, t=teammate...
  type: TaskType
  status: TaskStatus
  description: string
  toolUseId?: string
  startTime: number
  endTime?: number
  outputFile: string
  notified: boolean                 // 通知去重标志
}

type LocalAgentTaskState = TaskStateBase & {
  agentId: string
  agentType: string
  abortController?: AbortController
  result?: AgentToolResult
  progress?: { toolUseCount: number; tokenCount: number; lastActivity?: Activity; summary?: string }
  isBackgrounded: boolean           // false = 前台运行
  pendingMessages: string[]         // SendMessage 排队，tool-round 边界注入
  messages?: Message[]              // retain 时保留的 UI 流
}
```

##### 2.2.4 结果协议

**同步结果（tool_result）**：

```
<子 agent 最终 assistant 文本>
agentId: <id> (use SendMessage with to: '<id>' to continue this agent)
<usage>total_tokens: N
tool_uses: N
duration_ms: N</usage>
```

**异步结果（`<task-notification>`，作为 user 角色消息注入父对话）**：

```xml
<task-notification>
<task-id>{agentId}</task-id>
<tool-use-id>...</tool-use-id>
<output-file>...</output-file>
<status>completed|failed|killed</status>
<summary>Agent "desc" completed</summary>
<result>{finalText}</result>
<usage>
  <total_tokens>N</total_tokens>
  <tool_uses>N</tool_uses>
  <duration_ms>N</duration_ms>
</usage>
</task-notification>
```

#### 2.3 一次子 Agent 调用的完整时序

```
主 AgentLoop（query）
  │ 模型输出 tool_use: Agent{ description, prompt, subagent_type?, run_in_background?, model?, isolation? }
  ▼
ToolOrchestrator
  │ Agent 工具 isConcurrencySafe() === true → 同一轮多个 Agent 调用并行（默认上限 10）
  ▼
SpawnAgent.call()
  1. 选择 Agent
     - 团队队友（team_name + name）→ spawnTeammate()
     - 省略 subagent_type 且 fork 开启 → FORK_AGENT
     - 否则查 activeAgents（过滤拒绝规则、allowedAgentTypes）
     - 前置校验：requiredMcpServers、teammate 限制
  2. 判定生命周期 shouldRunAsync
     = run_in_background | agent.background | coordinator | fork | ...
  3. 构建输入
     - fresh：agent.getSystemPrompt() + env 详情 + user(prompt)
     - fork：父已渲染 system prompt 字节 + buildForkedMessages(...)
     - 工具池：assembleToolPool(workerPermissionContext) → resolveAgentTools()
     - 可选：worktree / cwd 隔离
  4. 生成 agentId，注册 TaskState 到 AppState.tasks
  5. 分支
     ├─ SYNC
     │    registerAgentForeground()
     │    for await msg of runAgent(): 转发 agent_progress 给父 UI
     │    finalizeAgentTool() → 取末条 assistant 文本 + usage
     │    → 返回 tool_result(status: 'completed')
     └─ ASYNC
          registerAsyncAgent() → runAsyncAgentLifecycle()（后台吞流）
          → 立即返回 tool_result(status: 'async_launched', agentId, outputFile)
          → 完成时：completeAgentTask() → enqueueAgentNotification() → <task-notification>
  ▼
AgentRuntime.runAgent()
  · deriveChildContext() 派生隔离上下文
  · 执行 SubagentStart hooks / 注册 frontmatter hooks
  · 预加载 skills；连接 agent 专属 MCP
  · 写入 sidechain transcript 初始消息 + agent metadata
  · for await (msg of agentLoop({ ... }))  —— 与主 Agent 同一循环
  · finally: 清理 MCP、hooks、缓存追踪、todos、该 agent 起的后台 shell 任务
```

#### 2.4 上下文派生：隔离 / 共享什么

这是设计主/子 Agent 最关键的一张表：

| 字段 | 同步子 Agent | 异步子 Agent | Fork 子 Agent |
|---|---|---|---|
| 初始消息 | 仅 `prompt` 一条 user 消息 | 仅 `prompt` | 父完整历史 + 占位 tool_result + directive |
| systemPrompt | agent 自己的 + env 详情 | 同左 | 父已渲染的**逐字节相同** |
| 工具池 | 用 worker 自己的 `permissionMode` 重新装配 + 按定义过滤 | 同左 + 异步白名单 | `useExactTools` 原样复用父的工具数组 |
| `abortController` | 共享父 | **新建独立**（父取消不连坐） | 同异步 |
| `setAppState` | 共享父 | **no-op** | 同异步 |
| `setAppStateForTasks` | 直通根 store | 直通根 store | 直通根 store |
| `readFileState` | 新缓存 | 新缓存 | 克隆父缓存 |
| model | `agent.model ?? inherit` | 同左 | 继承父，tool 的 model 参数忽略 |
| thinking | `disabled`（省输出 token） | 同左 | 继承父（request 前缀一致） |
| permissionMode | `agent.permissionMode ?? 父` | `acceptEdits` + `shouldAvoidPermissionPrompts` | `bubble`（权限询问冒泡回父） |
| isNonInteractive | 继承父 | `true` | 继承父 |
| MCP | 父 clients + agent 专属（结束清理） | 同左 | 同左 |
| hooks | `SubagentStart` + agent frontmatter hooks | 同左 | 同左 |
| querySource | `agent:builtin:<type>` / `agent:custom` | 同左 | `agent:builtin:fork` |
| queryTracking | 新 `chainId`，`depth + 1` | 同左 | 同左 |
| 持久化 | 独立 sidechain transcript + metadata | 同左 | 同左 |
| todos | 按 `agentId` 隔离 | 同左 | 同左 |

要点：

- **同步子 Agent 是“借父的状态”**（共享 `setAppState`、共享 abort），适合“需要立刻用结果”的短任务；
- **异步子 Agent 除了任务注册/事件外完全隔离**，适合长任务、并行任务；
- **Fork 子 Agent 刻意共享缓存前缀**，是“继承理解 + 省 cache 成本”的进阶模式。

#### 2.5 工具池与防递归

子 Agent 的工具池 = 用 worker 自己的权限模式重新 `assembleToolPool`，再按 `AgentDefinition` 过滤：

1. `ALL_AGENT_DISALLOWED_TOOLS`：`TaskOutput`、`ExitPlanMode`、`EnterPlanMode`、`Agent`、`AskUserQuestion`、`TaskStop`、`Workflow`
2. `ASYNC_AGENT_ALLOWED_TOOLS`：`Read`、`Grep`、`Glob`、`Bash`、`Edit`、`Write`、`NotebookEdit`、`WebSearch`、`WebFetch`、`TodoWrite`、`Skill`、`ToolSearch`、`Enter/ExitWorktree`
3. `CUSTOM_AGENT_DISALLOWED_TOOLS` 叠加
4. `Agent(x,y)` 权限规则可把可派生的类型限制为 `allowedAgentTypes`
5. 例外：in-process teammate 额外允许任务四件套 + `SendMessage`，且可同步 spawn 子 agent（禁止后台）

**防递归**三道保险：

- 默认 `Agent` 工具不在子 Agent 工具池中；
- fork 子 Agent 用 `querySource === 'agent:builtin:fork'` 检查（不会被压缩改写）；
- 消息里扫描 `<fork-boilerplate>` 标签（兜底）。

#### 2.6 生命周期：同步 / 异步 / 自动后台化 / 取消 / 清理

**同步**：

- 注册为前台任务（`isBackgrounded: false`），进 `AppState.tasks`；
- 主循环 `Promise.race([iterator.next(), backgroundSignal])`；
- 约 2 秒提示可转后台；默认 120 秒自动转后台（可配置）；
- 转后台：`iterator.return()` 触发前台清理 → 以相同参数重新启动 `runAgent({ isAsync: true })` → 立即向父返回 `async_launched`。

**异步**：

- 立即返回：
  ```
  Async agent launched successfully.
  agentId: <id> (use SendMessage with to: '<id>' to continue this agent)
  output_file: <path>
  ... Do not duplicate this agent's work ...
  ```
- 后台吞流、更新 progress、可选周期性摘要（fork 一个带 CacheSafeParams 的 query 生成 1-2 句进度摘要）；
- 结束顺序：**先把状态置为终态**（让 `TaskOutput(block=true)` 立即解除阻塞），再做安全分类、worktree 清理等可能挂起的事；
- 最后 `enqueueAgentNotification()`（原子 `notified` 去重）。

**取消 / 终止**：

- `TaskStop` → `abortController.abort()` → 状态 `killed` → 仍发一条带 partial result 的通知；
- 清理清单（`runAgent` 的 `finally`）：agent MCP、会话 hooks、prompt cache 追踪、`readFileState`、fork 初始消息引用、todos、该 agent 起的后台 shell 任务、monitor 任务、perfetto 注册、transcript 子目录映射。

**通知注入**：

- `<task-notification>` 进入消息队列（`mode: 'task-notification'`）；
- 父 `agentLoop` 的附件阶段把它转成 `queued_command`，作为 **user 角色消息** 注入；
- 队列按 `agentId` 路由：主线程只取 `agentId === undefined` 的；子 Agent 只取发给自己的 `task-notification`；
- 父 Agent 在下一个 turn / 下一个 tool-round 看到它。

#### 2.7 结果回传与续聊协议

| 操作 | 机制 |
|---|---|
| **续聊** | `SendMessage{to, message}`：`to` 可以是名称（`agentNameRegistry`）或 agentId。运行中 → `queuePendingMessage`，子 Agent 在下一个 tool-round 边界由 `getAgentPendingMessageAttachments()` 抽成 `queued_command` 注入；已停止或已被驱逐 → `resumeAgentBackground()` 从 sidechain transcript + metadata 重建并重启 |
| **查询** | `TaskOutput{task_id, block}`：`block=true` 等终态后返回输出；`block=false` 立即返回当前状态 |
| **停止** | `TaskStop{task_id}`：abort + 置 `killed` + 发 partial 通知 |
| **名字路由** | `Agent` 工具的 `name` 参数写入 `AppState.agentNameRegistry`（最新覆盖） |
| **输出文件** | `task.outputFile` 是指向 sidechain transcript 的符号链接；父可用 Read/Bash 查看，但提示词明确要求“别偷看” |

#### 2.8 Fork 模式（进阶，可选）

为 Prompt Cache 和“继承理解”设计：

- 触发：省略 `subagent_type` 且开关开启；
- 继承：父 `renderedSystemPrompt` 字节、父 exact 工具数组、父 thinking 配置、父完整消息历史；
- `buildForkedMessages()`：克隆父完整 assistant 消息（保留所有 tool_use/thinking），为每个 tool_use 配**完全相同**的占位 tool_result（`"Fork started — processing in background"`），最后追加每个子代各不相同的 directive → 所有 fork 共享字节一致的前缀；
- 子代收到 `<fork-boilerplate>` 规则卡：你是 fork、不要 spawn、直接用工具、少说话、≤500 字、以 `Scope:` 开头、固定输出格式（Scope / Result / Key files / Files changed / Issues）；
- 反递归：`querySource` + 消息扫描双保险；
- Fork 开关开启时所有 spawn 强制异步，统一 `<task-notification>` 交互模型；
- Fork + worktree 时注入路径翻译提示（`buildWorktreeNotice`）。

#### 2.9 多 Agent 扩展形态（按需裁剪）

**Coordinator 模式**：主 Agent 换成“协调者”提示词，工具只剩 `Agent / SendMessage / TaskStop / SyntheticOutput`。方法论写进 system prompt：

- 并行 fan-out（同一条消息多个 Agent tool_use）；
- 研究阶段并行、实现阶段按文件区写串行、验证可并行；
- **必须自己综合研究发现再写规格**（禁止 “based on your findings…”）；
- 按“上下文重叠度”决定 continue（SendMessage）还是 spawn fresh；
- 结果以 `<task-notification>` 自动送达，不要把 worker 当对话伙伴。

**Agent Teams / Swarm**：`TeamCreate/Delete` 建团队（`~/.0xsy/teams/<name>/config.json`）与共享任务板（`~/.0xsy/tasks/<name>/`）；`spawnTeammate` 支持 in-process（任务本地存储隔离）或 tmux 独立进程；文件邮箱 `inboxes/<name>.json` + 500ms idle 轮询；`shutdown_request/response`、`plan_approval_request/response` 协议；共享 `TaskCreate/Get/Update/List` 认领任务。

#### 2.10 设计约束与常见坑

| 问题 | 应对方案 |
|---|---|
| 子 Agent 无限递归 | 默认移除 `Agent` 工具 + fork 双保险 |
| 异步通知重复/丢失 | `notified` 原子 check-and-set；终态先置再发通知 |
| 父取消连坐子 Agent | 异步新建独立 `AbortController` |
| 子 Agent 泄漏资源 | `finally` 清理 MCP/hooks/子 shell/todos/cache |
| 子 Agent 权限泄漏 | 用 worker 自己的 `permissionMode` 重新装配工具池；父的 session allow 不继承 |
| 后台 Agent 无法弹权限窗 | `shouldAvoidPermissionPrompts` → fail-closed；`bubble` 模式冒泡 |
| 长任务阻塞主循环 | 自动后台化（2s 提示、120s 自动） |
| 同步子 Agent 结果过长 | 只回传最后一条 assistant 文本 + usage，不回传全量对话 |
| 恢复续聊 | sidechain transcript + metadata（agentType/description/worktreePath）+ `contentReplacementState` 重建 |
| 父偷看子 transcript | 提示词层面禁止，结果靠通知 |

---
