# MCP 与 Skill 体系

> 本文件由《开发设计文档》拆分而来。对应原 §6、§7。
> 拆分时间：2026-12-28；内容未改写，章节编号沿用原编号。

---

### 6. MCP 集成设计

#### 6.1 定位

MCP（Model Context Protocol）是外部能力的标准接入层。本项目把它拆成四类能力接入：

| MCP 能力 | 接入方式 |
|---|---|
| **Tools** | 转成统一 `Tool` 对象，名字 `mcp__<server>__<tool>`，进工具池（默认延迟加载） |
| **Resources** | 通过 `ListMcpResourcesTool` / `ReadMcpResourceTool` 读取，结果进 `appState.mcp.resources` |
| **Prompts** | 转成 `Command`，进 `appState.mcp.commands` |
| **Instructions** | server 连接后提供的使用说明，进系统提示词 `mcp_instructions` 段（或 `mcp_instructions_delta` 附件） |

#### 6.2 配置与作用域

- **配置作用域**（`ConfigScope`）：`local` / `user` / `project` / `dynamic` / `enterprise` / `managed`；
- **传输方式**（`Transport`）：`stdio`、`sse`、`sse-ide`、`http`、`ws`、`sdk`；
- 配置结构：stdio（command/args/env）、sse/http（url/headers/headersHelper/oauth）、OAuth（clientId/callbackPort/authServerMetadataUrl/xaa）、企业托管文件、云服务连接器；
- 组合：`getAllMcpConfigs()` 汇总各来源；插件 MCP、云端 MCP 去重（`dedupPluginMcpServers` / `dedupCloudMcpServers`）；策略过滤 `filterMcpServersByPolicy`；企业配置只允许托管 server 时 `shouldAllowManagedMcpServersOnly`；单 server 启用/禁用（`setMcpServerEnabled` / `isMcpServerDisabled`）；`--add-mcp` 等 CLI 参数解析 `parseMcpConfig`。

#### 6.3 连接生命周期

- `connectToServer`（memoize）建立连接；
- 连接状态：

| 状态 | 说明 |
|---|---|
| `pending` | 正在连接（工具搜索会提示“server 仍在连接”） |
| `connected` | 已连接：`client` + `capabilities` + `instructions` |
| `failed` | 连接失败（带错误） |
| `needs-auth` | 需要 OAuth：用 `McpAuthTool` 伪工具替代真实工具 |
| `disabled` | 被用户/策略禁用 |

- `ensureConnectedClient` 在 session 过期时重连；`isMcpSessionExpiredError` 判断；`reconnectMcpServerImpl` 重连并刷新工具/资源/命令；`clearServerCache` 清理；
- 资源预取：`getMcpToolsCommandsAndResources` / `prefetchAllMcpResources`；
- 状态汇总到 `AppState.mcp = { clients, tools, commands, resources }`，由连接管理器维护；
- 主循环每轮结束 `refreshTools()` 让新连接 server 的工具立即可用；
- MCP 指令增量：`mcp_instructions_delta` 附件（避免晚连 server 打破缓存）。

#### 6.4 工具适配（`mcp__server__tool`）

`fetchToolsForClient` 把 MCP `tools/list` 结果转成 `Tool`：

| 适配项 | 来源 |
|---|---|
| 名称 | `buildMcpToolName(server, tool)` → `mcp__<server>__<tool>`（SDK server 可设 `MCP_NO_PREFIX` 用原名） |
| 描述 / prompt | `tool.description`（超长截断 `MAX_MCP_DESCRIPTION_LENGTH`） |
| 输入 schema | `inputJSONSchema = tool.inputSchema`（不经 Zod） |
| 元数据 | `mcpInfo:{serverName, toolName}`、`isMcp:true` |
| `searchHint` | `_meta['anthropic/searchHint']`（压缩空白） |
| `alwaysLoad` | `_meta['anthropic/alwaysLoad'] === true` |
| 行为标注 | `annotations.readOnlyHint` → `isReadOnly` 与 `isConcurrencySafe`；`destructiveHint` → `isDestructive`；`openWorldHint` → `isOpenWorld`；`classifyMcpToolForCollapse` → `isSearchOrReadCommand` |
| 权限 | `checkPermissions` 返回 `passthrough` + 建议规则（allow 该 server 工具，写入本地设置） |
| 执行 | `call` → `callMCPToolWithUrlElicitationRetry`：带 `toolUseId` meta、`onProgress` 发 `mcp_progress`（started/…）、session 过期自动重连重试 1 次、URL elicitation 重试、`abortController.signal` 透传 |
| 结果 | `transformResultContent` / `transformMCPResult` 规整 content / structuredContent / 图片等；`MCPProgress` 进度类型 |

准入规则：

- MCP 工具对所有 Agent 默认放行（`filterToolsForAgent` 对 `mcp__` 前缀直接 `true`），但受 deny 规则、工具搜索（默认延迟）与权限系统约束；
- 权限规则可用 `mcp__server__tool` 或 `mcp__server` 前缀；
- Agent 定义可声明私有 `mcpServers`：字符串引用已有配置，或内联 `{ name: config }`；`initializeAgentMcpServers` 在 agent 启动时连接、结束时只清理“新建的”内联 client（引用的 memoized client 共享）；plugin-only 策略下仅受信任来源的 agent 可用 frontmatter MCP。

#### 6.5 资源、提示词、指令

- **Resources**：`fetchResourcesForClient` 读 `resources/list`；工具 `ListMcpResourcesTool`（可按 server 过滤）与 `ReadMcpResourceTool`（server + uri）；资源可被 `@` 提及成附件（`mcp_resources`）；
- **Prompts**：`fetchCommandsForClient` 转成 `Command` 放入 `appState.mcp.commands`，与内置 slash 命令/技能一起可用；
- **Instructions**：`getMcpInstructionsSection` 把每个连接 server 的 `instructions` 拼成 `# MCP Server Instructions` 放进系统提示词；增量模式下走 `mcp_instructions_delta` 附件。

#### 6.6 Elicitation 与认证

- **Elicitation**（server 主动向用户请求信息）：
  - 收到 `elicitation/create` 请求，支持 `form` 与 `url` 两种模式；
  - 工具调用因 `-32042`（URL elicitation required）失败时，`callMCPToolWithUrlElicitationRetry` 通过 `AgentContext.handleElicitation` 触发（交互模式走 UI 队列），用户完成后重试；
  - 前后有 `runElicitationHooks` / `runElicitationResultHooks` 可拦截。
- **认证**：
  - OAuth：`performMCPOAuthFlow`、回调端口、token 缓存与清理；
  - `needs-auth` server 暴露伪工具 `McpAuthTool`：调用后返回授权 URL，后台回调完成后 `reconnectMcpServerImpl` 并自动用真实工具替换伪工具；
  - XAA（Cross-App Access）配置；`McpAuthError`、session 过期检测；
  - 可选：channel 权限中继（Telegram/iMessage/Discord 回复审批）。

#### 6.7 0xSY-Agent MCP 模块设计（建议）

```ts
type McpTransport = 'stdio' | 'sse' | 'http' | 'ws' | 'sdk'
type McpServerConfig = {
  name: string
  transport: McpTransport
  command?: string; args?: string[]; env?: Record<string, string>
  url?: string; headers?: Record<string, string>
  oauth?: { clientId?: string; callbackPort?: number; authServerMetadataUrl?: string }
  enabled?: boolean
  scope: 'local' | 'user' | 'project' | 'dynamic' | 'managed'
}
type McpConnectionState = 'pending' | 'connected' | 'failed' | 'needs_auth' | 'disabled'

interface McpManager {
  connect(name: string): Promise<void>
  reconnect(name: string): Promise<void>
  disconnect(name: string): Promise<void>
  getState(name: string): McpConnectionState
  getTools(): Tool[]          // 已转成统一 Tool 的适配结果
  getResources(): ServerResource[]
  getCommands(): Command[]
  getInstructions(): string   // 供系统提示词/增量附件使用
}
```

最小实现顺序：配置与 stdio 连接 → 工具适配（`mcp__server__tool`）→ 指令注入 → 资源读取 → 延迟加载（工具搜索）→ OAuth/elicitation 等高级能力。

---

---

### 7. Skill 体系设计

#### 7.1 定位

Skill 是**以 Markdown 提示词为核心的可复用工作流**：

- 模型通过 `Skill` 工具调用（用户也可以 `/skill-name` 触发）；
- 本质是“把一段提示词在运行时展开进当前对话”，可带 frontmatter 配置工具白名单、模型、hooks、参数等；
- 可选 `context: fork` → 作为独立子 Agent 执行，不污染主上下文；
- 与 slash command 统一为 `Command`（`type: 'prompt' | 'local' | 'local-jsx'`），与 plugin / MCP / bundled skill 共用同一条加载与执行管线。

#### 7.2 定义与 frontmatter

frontmatter 解析字段：

| 字段 | 说明 |
|---|---|
| `name` / `description` | 名称与描述（缺省时从正文首段提取） |
| `when_to_use` | 额外匹配提示（拼进列表的 `description - whenToUse`） |
| `allowed-tools` | 允许的工具列表；内联执行时加入 context 的 `alwaysAllowRules.command` |
| `argument-hint` / `arguments` | 参数提示与命名参数（`$ARGUMENTS` / `$1`… 替换） |
| `model` | 覆盖执行模型（`inherit` → 不覆盖） |
| `effort` | 覆盖 effort |
| `disable-model-invocation` | true 时模型不能通过 Skill 工具调用 |
| `user-invocable` | 是否允许用户斜杠调用（默认 true） |
| `hooks` | skill 级 hooks（调用时注册到会话） |
| `context: fork` | 让 skill 以 fork 子 Agent 执行 |
| `agent` | fork 时使用的 agent 类型 |
| `version`、`shell`、`paths` | 版本、shell 类型、条件激活路径（只在匹配文件出现时激活） |

正文为 Markdown 提示词：支持参数替换、`!command` 嵌入式 shell 命令执行；磁盘 skill 以 `SKILL.md` 形式放在 `skills/<name>/` 目录（可带引用文件）；bundled skill 由代码注册（`registerBundledSkill`，可携带 `files` 首次调用时解压到磁盘，并在提示词前加 `Base directory for this skill: <dir>`）。

#### 7.3 加载与来源

`getSkillDirCommands(cwd)`（memoized）并行加载：

| 来源 | 位置 | source |
|---|---|---|
| 托管策略 | `<managed>/.0xsy/skills` | `policySettings` |
| 用户 | `~/.0xsy/skills` | `userSettings` |
| 项目 | 从 cwd 向上每一级的 `<dir>/skills` | `projectSettings` |
| 附加目录 | `--add-dir` 下的 `.0xsy/skills` | `projectSettings` |
| 旧 commands 目录 | `.0xsy/commands`（兼容） | — |
| 插件 | `plugin` | `plugin` |
| 内置 | `skills/bundled/*`（启动时注册） | `bundled` |
| MCP | MCP server 提供的 skill | `mcp` |

- 受设置源开关（`isSettingSourceEnabled`）、`plugin-only` 锁定、`--bare`（只加载 `--add-dir`）约束；`clearSkillCaches()` 清缓存；
- **动态/条件 skill**：`discoverSkillDirsForPaths(paths)` 在文件写入时发现新目录下的 skill；`addSkillDirectories`；`getDynamicSkills`；`activateConditionalSkillsForPaths`（frontmatter `paths` 匹配时激活）；`getConditionalSkillCount` 统计。

#### 7.4 上下文中的 Skill（发现与预算）

- **列表预算**：skill 列表只占上下文窗口的 **1%**（`SKILL_BUDGET_CONTEXT_PERCENT = 0.01`，`CHARS_PER_TOKEN = 4`，默认 8000 字符），每条描述截断 250 字符（`MAX_LISTING_DESC_CHARS`），bundled 条目永不截断；格式 `- name: description - whenToUse`；
- **附件**：`skill_listing`（全量/增量）、`skill_discovery`（后台预取：模型流式输出期间并行做 skill 检索，结果 `Skills relevant to your task: ...` 作为附件注入）、`dynamic_skill`；
- **发现工具**（实验性）：`DiscoverSkillsTool` + 本地/远程 skill 搜索，`discoveredSkillNames` 记录本会话已被发现的 skill（遥测与去重）；
- **预设**：Agent 定义里的 `skills` 字段在 `runAgent` 启动时预加载（`getPromptForCommand`）进初始消息，带 `command-message` 元数据。

#### 7.5 调用与执行（SkillTool）

Skill 工具调用流程：

- **输入**：`{ skill: string, args?: string }`（`skill` 可带前导 `/`）；
- **validateInput**：非空 → 去 `/` → 查找 command（含 MCP commands，实验性 remote canonical skill）→ 检查存在、`disableModelInvocation`、类型必须为 `prompt`；
- **checkPermissions**：
  - deny 规则（`Skill(name)`、`Skill(prefix:*)`）优先；
  - allow 规则；
  - **safe properties 白名单**：只有全部属性都属于安全集合的 skill 才自动允许（新增属性默认要求授权）；
  - 默认 `ask` + 建议规则（精确 `Skill(name)` 与 `Skill(name:*)`）。
- **call** 两种执行方式：

| 方式 | 流程 |
|---|---|
| **inline（默认）** | `processPromptSlashCommand` 展开：参数替换、`!` shell 命令执行、`registerSkillHooks`/`addInvokedSkill` → 返回 `newMessages`（用 `sourceToolUseID` 标记，随 tool 结果一起注入下文）+ `contextModifier`（追加 `allowed-tools` 到 `alwaysAllowRules.command`、覆盖 `model`、覆盖 `effort`）→ `tool_result` 为 `Launching skill: <name>`，真正的提示词作为后续 user 消息展开 |
| **fork（`context: fork`）** | `executeForkedSkill`：准备 fork 上下文（agent 类型取 `agent` 字段或内置 general、`modifiedGetAppState`、`promptMessages`、`skillContent`）→ 以 `querySource:'agent:custom'` 同步跑 `runAgent`（应用 skill 的 `model`/`effort`）→ 进度事件 `skill_progress` → 返回 `{status:'forked', agentId, result}` → `tool_result` 文本为结果摘要 |

- 结果映射：`mapToolResultToToolResultBlockParam` 分别处理 inline（`Launching skill: ...`）与 forked（`Skill "<name>" completed (forked execution). Result: ...`）；
- 权限：forked skill 以子 Agent 身份运行（独立上下文与 token 预算），inline skill 直接在当前 agent 上下文展开。

#### 7.6 Skill 与 Agent 的关系

| 维度 | inline skill | fork skill | Agent（`SpawnAgent`） |
|---|---|---|---|
| 上下文 | 主 Agent 当前上下文 | 独立子 Agent 上下文 | 独立/继承上下文 |
| token 成本 | 占用主上下文 | 独立预算 | 独立预算 |
| 触发 | `Skill` 工具 / `/skill` | `Skill` 工具 / `/skill` | `SpawnAgent` 工具 |
| 典型用途 | 工作流指令（commit、review、simplify） | 需要隔离的重任务 | 并行研究/实现/验证 |

此外：Agent 定义可以用 `skills: [...]` 预加载；skill 可以带自己的 hooks；skill 可以引用 agent（`agent` 字段）。

#### 7.7 0xSY-Agent Skill 模块设计（建议）

```ts
type SkillDefinition = {
  name: string
  description: string
  whenToUse?: string
  body: string                      // Markdown 提示词
  allowedTools?: string[]
  argumentHint?: string
  arguments?: string[]
  model?: 'inherit' | string
  effort?: number | string
  disableModelInvocation?: boolean
  userInvocable?: boolean
  hooks?: HooksConfig
  context?: 'inline' | 'fork'
  agent?: string
  paths?: string[]                  // 条件激活
  source: 'builtin' | 'plugin' | 'user' | 'project' | 'managed' | 'mcp'
  baseDir?: string                  // 引用文件目录
}

interface SkillLoader {
  load(cwd: string): Promise<SkillDefinition[]>      // 扫描各来源 + 去重 + 优先级
  discoverForPaths(paths: string[]): Promise<SkillDefinition[]>
}
```

落地顺序：SKILL.md 扫描与 frontmatter 解析 → 列表预算与 `skill_listing` 附件 → `Skill` 工具（inline 展开 + `allowed-tools`/`model`/`effort` contextModifier）→ `context: fork` 走子 Agent → hooks / 条件激活 / 动态发现。

---
