# AI Token 用量监测方案

> 状态：**已实现（2026-12-24 上线）**——Phase 1–4 全部落地（`src/usage.rs`、Provider 记录链路、各调用点接入、`/api/usage/*`、`/usage/` 页面），线上 18080 已运行；实现细节与验收见 `开发设计文档.md` §16.23。
> 目标：在 0xSY-Agent 中统一记录每一次模型调用的 Token 消耗，能回答「谁（项目 / 会话 / Agent）在什么时间、用什么模型、为了什么用途消耗了多少 Token」。

---

## 0. 实现与本文的差异

上线版本与下述设计的已知差异（以代码与 `开发设计文档.md` §16.23 为准）：

- `by_project.project_name` 与 `by_session.session_title` 允许为 `null`（项目/会话已删除或无归属时无快照可显示）。
- `/api/usage/filters` 的 `agents[]` 元素 JSON 字段为 `type`（`{"id": ..., "type": ...}`），不是 `agent_type`。
- `by_day` 按 **UTC+8** 切天（本文未规定时区）。
- 估算费用（§8）未做，页面不显示费用卡。
- `/api/usage/stream` 实时 SSE（§5.5）未做，看板走手动刷新 + 页面可见时 15s 轮询。
- 静态导出页面确为 14 → 15，测试数最终为 `cargo test` 922 lib + 3 bin = 925。

---

## 1. 需求与结论

### 1.1 用户要看什么

- 谁消耗最多：按**项目 / 会话 / Agent（主 Agent、子 Agent、自定义 Agent）/ 来源**排名
- 用了什么模型：按**模型 ID**拆出调用次数、输入、输出、缓存读/写、总 Token
- 什么时候消耗：今日 / 近 7 天 / 近 30 天 / 自定义时间范围 + 按天趋势
- 明细可追溯：每条调用记录能看到项目、会话、Agent、模型、来源、轮次、时间
- 可导出：CSV 导出，方便费用对账或做报表

### 1.2 本期范围（建议）

| 维度 | 取值 |
|---|---|
| 谁（当前无登录体系） | 项目 / 会话 / Agent（`main`、子 Agent `agent_id`、`agent_type`） |
| 模型 | 实际生效的模型 ID（包含 兜底 后的模型）+ provider |
| 来源 | 主对话、子 Agent、记忆提取、记忆整理、自动标题、上下文压缩 |
| Token | 输入（未缓存）、输出、缓存读、缓存写、总 Token、缓存命中率 |
| 时间 | 毫秒时间戳 + 按天聚合 |
| 成本 | 可选拓展：后续配置模型单价后展示估算费用；本期先不做硬编码价格 |

### 1.3 非目标

- 不做多用户账号/余额计费系统（当前单用户本地部署；保留 `actor_id` 字段为后续多用户准备）。
- 不追溯功能上线前的历史调用（旧数据没有统一的逐次模型调用记录，无法准确还原；上线后开始记录）。
- 不自动向网关查询账单；如果网关账单 API 后续可用，可作为对账数据源接入。

---

## 2. 现状与问题

目前 Token 数据是**分散且不持久**的：

1. 模型响应里已有 `Usage`（`input_tokens` / `output_tokens` / `cache_read_input_tokens` / `cache_creation_input_tokens`）。
2. `AgentEvent::AssistantMessage` / `TurnDone` 会把本轮 usage 发给前端，但只在当前运行事件里可见。
3. `TaskState` 只保存子 Agent 累计 `input_tokens` / `output_tokens`，没有模型和缓存拆分。
4. 记忆自动提取/整理、自动标题、自动压缩等模型调用不进入统一的持久化统计。
5. 没有按项目/会话/Agent/模型的历史汇总，也没有用量看板。

因此需要新增**统一的 Usage 记录层**，而不是继续在各个事件里临时累加。

---

## 3. 核心设计

### 3.1 统一记录点：Provider 层

在 `LlmTurnRequest` 增加可选 `usage: Option<&'a UsageMeta>`，每次**成功的模型响应**由 provider 写入 `UsageStore`。

```
LlmTurnRequest {
    system, messages, tools, reasoning_effort, on_retry,
    usage: Option<&UsageMeta>,   // 新增
}
```

- **只记录一次**：每个成功的 `stream_turn` / `stream_turn_cancellable` 调用记录一条，不按 delta 记录，不重复累加 `AssistantMessage` / `TurnDone`。
- **记录实际模型**：`LlmTurnResponse` 增加 `effective_model: String` 和 `provider: String`（`anthropic` / `openai`）。正常请求填当前模型；兜底 成功后填实际成功的 兜底 模型，避免把 兜底 消耗记到原模型上。
- **失败不记 Token**：重试/兜底 过程中失败的请求如果 provider 没有返回 usage，则不产生 Token 记录；只有最终成功的响应计入。调用次数 `calls` 也只统计成功响应（后续可选加 `failed_attempts`）。
- **测试/CLI 可选**：`UsageMeta` 为空时 provider 完全 no-op，不影响现有测试；Web 和 CLI 各自注入 `UsageStore`。

### 3.2 UsageMeta（每次调用的「谁」和「用途」）

```rust
pub struct UsageMeta {
    pub store: Arc<UsageStore>,
    pub source: UsageSource,          // 枚举，见下
    pub actor_id: Option<String>,     // 当前固定 None/local，预留多用户
    pub project_id: Option<String>,   // 来自 session meta / project cwd
    pub project_name: Option<String>, // 记录时快照，方便项目改名/删除后展示
    pub session_id: Option<String>,
    pub session_title: Option<String>,
    pub run_id: Option<String>,       // Web run id，便于把一次 run 的主/子 Agent 串起来
    pub agent_id: Option<String>,     // "main" 或 subagent task id
    pub agent_type: Option<String>,   // "main" / "general-purpose" / "explore" / "research" / 自定义 Agent 名
    pub parent_agent_id: Option<String>,
    pub task_id: Option<String>,      // 子 Agent 的后台 task id（= agent_id）
    pub turn: Option<u32>,            // 主循环的模型轮次
    pub requested_model: String,      // 请求时的配置模型
    pub provider_hint: Option<String>,
}
```

`UsageSource` 枚举：

- `chat.main` — 主对话 agent loop
- `chat.subagent` — 子 Agent agent loop
- `memory.extract` — 长期记忆提取
- `memory.consolidate` — 记忆整理 / Dream
- `title.auto` — 自动标题
- `context.compact` — 自动上下文压缩
- `other` — 后续扩展

### 3.3 UsageRecord（落盘记录）

```json
{
  "id": "uuid",
  "ts_ms": 1798119000000,
  "source": "chat.main",
  "actor_id": null,
  "project_id": "642b393a-...",
  "project_name": "默认项目",
  "session_id": "6b25d9e2-...",
  "session_title": "对127 9999 进行渗透测试，要全部打完",
  "run_id": "3",
  "agent_id": "main",
  "agent_type": "main",
  "parent_agent_id": null,
  "task_id": null,
  "turn": 3,
  "model": "remote-magpie/.../deepseek/deepseek-v4.1-flash",
  "requested_model": "remote-magpie/.../deepseek/deepseek-v4.1-flash",
  "provider": "anthropic",
  "input_tokens": 12345,
  "output_tokens": 456,
  "cache_read_input_tokens": 8000,
  "cache_creation_input_tokens": 0
}
```

说明：

- `model` 是**实际生效模型**；`requested_model` 用于识别 兜底。
- `input_tokens` 表示未缓存输入（与现有 `UsageTotals` 一致）；总 Token 统一定义为：
  `total_tokens = input_tokens + output_tokens + cache_read_input_tokens + cache_creation_input_tokens`
- 缓存命中率：
  `cache_hit_rate = cache_read_input_tokens / (input_tokens + cache_read_input_tokens + cache_creation_input_tokens)`（分母为 0 时返回 0）
- `project_name` / `session_title` 记录时快照；查询时如果当前项目/会话还在，优先显示当前名称，已删除时回退到快照或 `已删除` 占位。
- `agent_id="main"` 表示主 Agent；子 Agent 使用 `task_id`/`agent_id`；`agent_type` 取 `TaskState.agent_type` 或 `AgentDefinition.name`。

### 3.4 存储

新增 `src/usage.rs`：

- 路径：`<session_dir>/usage/usage.jsonl`（默认 `~/.0xsy/sessions/usage/usage.jsonl`；和 projects 一样放在 session_dir 下，测试 temp 目录天然隔离）。
- 每行一条 `UsageRecord`，追加写（append-only）+ 进程内锁。
- 启动时把文件加载进内存 `UsageStore { records: RwLock<Vec<UsageRecord>>, ... }`；单条记录很小，保留最近 200,000 条或 365 天（可配置），超限时按需压缩/截断旧记录。
- 提供：
  - `record(meta, effective_model, provider, usage)` — 写入内存 + 追加 JSONL；
  - `query(filters)` — 过滤 + 分页 + 排序；
  - `overview(filters)` — 聚合 totals / by_model / by_project / by_session / by_agent / by_source / by_day；
  - `filters()` — 返回当前记录中出现的项目/模型/来源/Agent 列表；
  - `export_csv(filters)` — CSV 文本。
- 记录失败（磁盘满/权限）只写 WARN，不阻断模型调用；`UsageStore` 写入用内存锁，避免影响 agent loop 主流程。

---

## 4. 各模型调用点接入

| 调用点 | 文件 | source | 归属 |
|---|---|---|---|
| 主 Agent 每轮模型调用 | `src/core/agent_loop.rs` | `chat.main` | `project_id`、`session_id`、`run_id`、`agent_id=main`、`agent_type=main`、`turn` |
| 子 Agent 每轮模型调用 | 同一 `agent_loop`（child context） | `chat.subagent` | 继承项目/会话/run_id，`agent_id=task_id`、`agent_type=def.name` |
| 记忆自动提取 | `src/memory_auto.rs::call_memory_model`（extract） | `memory.extract` | session/project、`agent_type="memory-extractor"` |
| Dream 记忆整理 | `src/memory_auto.rs::call_memory_model`（consolidate） | `memory.consolidate` | 同上，`agent_type="memory-consolidator"` |
| 自动标题 | `src/web/runner.rs::maybe_schedule_auto_title` | `title.auto` | session/project、`agent_type="system"` |
| 自动上下文压缩 | `src/context/compact.rs::autocompact` | `context.compact` | 通过 `UsageMeta` 传入当前会话/Agent 上下文 |

实现要点：

- `AgentContext` 增加可选字段：`usage_store: Option<Arc<UsageStore>>`、`agent_type: Option<String>`、`run_id: Option<String>`；`build_context` / `configure_ctx` 注入 store、run_id、agent_type。
- 子 Agent 派生上下文继承 `usage_store`、`project_id`、`session_id`、`run_id`；`agent_type` 设置为子 Agent 定义名；主 Agent 设置为 `"main"`。
- `autocompact` 增加参数 `usage: Option<&UsageMeta>`（或在 `AgentContext` 上构造后传入），确保压缩模型调用也进入同一条账本。
- `memory_auto` 的 `ExtractionJob` 增加 `usage_store/project_id/project_name/session_title`；`schedule_from_context` 从 `ctx` 读取 `tool_ctx.project_id`、`usage_store`、`session_id`。
- 自动标题任务当前用 `state.llm`，从 `state.usage` 构造 `UsageMeta`，并查 session meta 得 project/session 信息。
- 所有 `LlmTurnRequest` 测试构造点加 `usage: None`（机械更新）；Provider 层只有在 `usage.is_some()` 时记录。

---

## 5. API 设计

新增 `src/web/usage_api.rs`，挂载到 Web router：

### 5.1 `GET /api/usage/overview`

查询参数：

- `from` / `to`：unix 毫秒（可选；默认最近 30 天或全部？建议默认 `to=now`，`from=0` 全部，前端默认选「近 7 天」）
- `project_id`：可选，**不传 = 全部项目**；`unassigned=true` 可筛选无项目记录
- `session_id` / `agent_id` / `agent_type` / `model` / `source`：可选
- 返回值：

```json
{
  "ok": true,
  "totals": {
    "calls": 128,
    "input_tokens": 120000,
    "output_tokens": 15000,
    "cache_read_input_tokens": 300000,
    "cache_creation_input_tokens": 2000,
    "total_tokens": 437000,
    "cache_hit_rate": 0.7109
  },
  "by_model": [
    { "model": "...", "provider": "anthropic", "calls": 100, "input_tokens": 100000, "output_tokens": 12000, "cache_read_input_tokens": 250000, "cache_creation_input_tokens": 0, "total_tokens": 362000, "cache_hit_rate": 0.714, "last_ts_ms": 1798119000000 }
  ],
  "by_project": [
    { "project_id": "...", "project_name": "默认项目", "calls": ..., "total_tokens": ..., "last_ts_ms": ... }
  ],
  "by_session": [
    { "session_id": "...", "session_title": "...", "project_id": "...", "calls": ..., "total_tokens": ..., "models": [...], "last_ts_ms": ... }
  ],
  "by_agent": [
    { "agent_id": "...", "agent_type": "...", "parent_agent_id": null, "session_id": "...", "project_id": "...", "calls": ..., "total_tokens": ..., "models": [...] }
  ],
  "by_source": [
    { "source": "chat.main", "calls": ..., "total_tokens": ... }
  ],
  "by_day": [
    { "day": "2026-12-24", "calls": ..., "input_tokens": ..., "output_tokens": ..., "cache_read_input_tokens": ..., "cache_creation_input_tokens": ..., "total_tokens": ... }
  ]
}
```

- 每个 group 按 `total_tokens` 降序；`by_session`/`by_agent` 可限制 top 100，完整明细用 records 接口。
- `counts` 都基于过滤后的集合，不受分页影响。

### 5.2 `GET /api/usage/records`

支持同样的过滤参数 + `offset` / `limit`（默认 50，最大 500），按 `ts_ms` 倒序返回：

```json
{
  "ok": true,
  "items": [UsageRecord...],
  "total": 128,
  "offset": 0,
  "limit": 50
}
```

### 5.3 `GET /api/usage/filters`

返回下拉筛选项（从已有记录聚合）：

```json
{
  "ok": true,
  "projects": [{"id": "...", "name": "默认项目"}],
  "models": ["remote-magpie/.../deepseek-v4.1-flash", "opencode-go/kimi-k3.2-flash"],
  "sources": ["chat.main", "chat.subagent", "memory.extract", "memory.consolidate", "title.auto", "context.compact"],
  "agents": [{"id": "main", "type": "main"}, {"id": "a1b2...", "type": "general-purpose"}]
}
```

项目过滤可以复用现有 `GET /api/projects`；session/agent 过滤可由 records 或 filters 提供。

### 5.4 `GET /api/usage/export.csv`

同样过滤参数，返回 `text/csv`：

```text
ts_ms,project,session,agent_id,agent_type,source,model,provider,run_id,turn,input_tokens,output_tokens,cache_read_input_tokens,cache_creation_input_tokens,total_tokens
```

### 5.5 可选 SSE（二期）

`GET /api/usage/stream` 在每次成功记录后推送 `usage_updated`（只发摘要，不推整条记录）；前端看板可实时更新。v1 先提供手动刷新 + 页面可见时 15s 轮询。

---

## 6. 前端页面设计

### 6.1 路由与入口

- 新增静态页面 `/usage/`（`web/src/app/usage/page.tsx`），`NAV_ITEMS` 增加「用量」（建议放在「任务」附近，图标 `Gauge` / `ChartNoAxesColumn`）。
- 静态导出页面数 14 → 15。
- 页面标题：**AI 用量监测**；副标题说明「谁在用什么模型、消耗了多少 Token」。

### 6.2 顶部筛选栏

- 时间范围：今日 / 近 7 天 / 近 30 天 / 全部 / 自定义起止时间
- 项目筛选：复用 `ProjectFilter`，但用量页默认 **全部项目**（方便总览），选项：全部项目 / 未归属 / 具体项目
- 模型筛选：从 `/api/usage/filters` 或模型列表得到（多选或单选，先单选）
- 来源筛选：全部 / 主对话 / 子 Agent / 记忆提取 / 记忆整理 / 自动标题 / 上下文压缩
- 会话 / Agent 搜索（可选，输入 session id/title 或 agent id）
- 右侧「刷新」「导出 CSV」

### 6.3 KPI 卡片（顶部）

- 总 Token（`total_tokens`）
- 输入（`input_tokens`，注明未缓存）
- 输出（`output_tokens`）
- 缓存读 / 缓存写
- 模型调用次数
- 缓存命中率（百分比）
- 可选：估算费用（有 price 配置时显示，否则隐藏）

### 6.4 图表区

不引入新图表依赖（当前是 Next static export + shadcn）：

- **每日趋势**：用轻量 SVG/div 堆叠柱状图（输入/缓存读/输出），悬停显示当天明细。
- **模型占比**：横向条形图 + 百分比，按 `total_tokens` 排序。
- **项目/来源分布**：横向条形图或简单表格条形。

### 6.5 多视图表格

使用 Tab 或分区卡片：

1. **按模型**
   - 模型、provider、调用次数、输入、输出、缓存读、缓存写、总 Token、占比条、最后活跃时间
2. **按项目**
   - 项目名、会话数、调用次数、总 Token、主模型 top3、占比
3. **按会话**
   - 会话标题（可点击跳 `/chat/?project=...&session=...`）、项目、主模型、调用次数、总 Token、最后时间
4. **按 Agent**
   - `main` / 子 Agent 类型 / agent_id、所属会话、项目、模型、调用次数、总 Token
5. **按来源**
   - 主对话 / 子 Agent / 记忆提取 / 记忆整理 / 自动标题 / 上下文压缩 的 Token 占比
6. **调用明细**
   - 表格列：时间、项目、会话、Agent、来源、模型、输入、输出、缓存读、缓存写、总 Token、轮次
   - 分页 50 条/页；支持筛选和排序（至少按时间倒序）
   - 点击会话/项目可跳转对应页面

### 6.6 交互状态

- 首次加载 skeleton；无数据时显示「暂无用量记录，先在对话里发一条消息试试」
- 筛选变化重新请求 `/api/usage/overview` + `/api/usage/records`
- 失败显示错误 + 重试按钮
- 刷新按钮与自动轮询（页面可见时 15s，不可见暂停）
- 与现有页面一致的 shadcn Card / Table / Tabs / Select / Badge 风格

---

## 7. 「谁」的显示建议

当前单用户部署没有账号体系，因此「谁」按以下层次展示：

1. **项目**：默认项目 / 测试项目 / 自建项目
2. **会话**：会话标题 + session id 短码
3. **Agent**：
   - `main`：主 Agent
   - `subagent:<agent_id>` + `agent_type`：例如 `general-purpose`、`research`、自定义 Agent 名称
4. **来源**：主对话 / 子 Agent 任务 / 后台记忆 / 自动标题 / 压缩

如果后续加多用户，只需在 `UsageRecord` 增加 `actor_id`（当前预留），筛选与分组增加 `by_actor` 即可，不需要改 provider 记录链路。

---

## 8. 计费/成本（可选二期）

本期只做 Token 统计，不写死价格。后续可在 settings 增加可选价格表：

```json
{
  "usage": {
    "pricing": {
      "model-id": {
        "input_per_million": 1.0,
        "output_per_million": 4.0,
        "cache_read_per_million": 0.25,
        "cache_creation_per_million": 1.25
      }
    }
  }
}
```

前端按每次调用的模型 + token 拆分计算估算费用；没有价格配置的模型显示 `—`，不混入总额。这样不会因网关模型名或价格变化导致错误账目。

---

## 9. 边界与注意事项

1. **不重复计数**：只在 provider 成功返回后记录一次，不使用 `AssistantMessage` + `TurnDone` 两次累加。
2. **模型兜底**：记录 `effective_model`，不要只记录 `ctx.model`；兜底 成功后模型列应显示实际模型。
3. **失败/重试**：没有 usage 的失败请求不产生 Token 记录；如果后续 provider 在失败响应里也能给出 usage，单独加 `status=failed` 记录，当前先不混入成功统计。
4. **压缩/记忆/标题**：这些调用会消耗 Token，必须计入 `source`，否则总消耗会偏低。
5. **项目删除**：用量记录不随项目删除而删除，保留历史账本；用 `project_name` 快照显示，避免历史统计消失。
6. **数据量**：每条记录约 300–500 字节；10 万条约 40MB。设置保留上限（默认 365 天/20 万条），启动加载时裁剪，避免无限增长。
7. **并发写**：`UsageStore` 追加写用进程锁；Web 单进程足够；未来多进程部署需要文件锁或独立 usage 服务。
8. **测试隔离**：`UsageStore` 路径在 `session_dir/usage/usage.jsonl`；Web 测试注入 temp store 或 temp session_dir，不污染用户真实账本。
9. **静态前端**：不引入新依赖；趋势/占比图用纯 SVG/CSS 实现，保持 `build:static` 可导出。

---

## 10. 实施拆分（建议）

### Phase 1：UsageStore + Provider 记录链路

- 新增 `src/usage.rs`：`UsageRecord` / `UsageSource` / `UsageMeta` / `UsageStore`（JSONL 追加、加载、过滤、聚合、CSV）。
- `src/providers/llm.rs`：`LlmTurnRequest` 增加 `usage: Option<&UsageMeta>`；`LlmTurnResponse` 增加 `effective_model` / `provider`；`LlmClient::stream_turn` 成功时记录。
- `src/providers/openai.rs`：`OpenAiClient` 同样记录，actual model 从成功 attempt 取。
- `src/core/context.rs` / `agent_loop.rs` / `agents/runtime.rs`：注入 `usage_store`、`agent_type`、`run_id`，构造 `UsageMeta`；主/子 Agent 调用记录。
- `src/context/compact.rs`、`src/memory_auto.rs`、`src/web/runner.rs`：分别接入 compact / memory / auto-title 的 `UsageMeta`。
- 测试：UsageStore 持久化/过滤/聚合/CSV；provider 成功只记一条；兜底 记录实际模型；主/子 Agent 区分；记忆/标题/压缩来源覆盖。

### Phase 2：Web API

- 新增 `src/web/usage_api.rs`：
  - `GET /api/usage/overview`
  - `GET /api/usage/records`
  - `GET /api/usage/filters`
  - `GET /api/usage/export.csv`
- `WebState` 增加 `usage: Arc<UsageStore>`；`run_web`/`WebState::new` 初始化；router 注册。
- 查询参数校验（非法时间/负数/非法 source → 400）；默认分页/上限。
- 测试：按项目/会话/Agent/模型/来源/时间过滤；聚合 totals；CSV；未知参数；空数据。

### Phase 3：前端 `/usage/` 页面

- 新增 `web/src/app/usage/page.tsx`、`web/src/components/pages/usage-page.tsx`、`web/src/components/usage/*`、`web/src/lib/usage.ts`、`web/src/hooks/use-usage.ts`。
- `NAV_ITEMS` 增加「用量」；`lib/api.ts` 增加 usage API 函数与类型。
- KPI / 趋势图 / 按模型、项目、会话、Agent、来源表格 / 明细 + 分页 / CSV 导出 / 刷新与轮询 / 空状态/错误态。
- `tsc`、`biome`、`build:static`（15 页面）。

### Phase 4：联调与上线

- 全量 Rust 测试 + 前端构建。
- 线上 18080 实测：
  - 发一条主对话，`/api/usage/records` 出现 `chat.main` 记录，模型为实际模型；
  - 派一个后台子 Agent，出现 `chat.subagent` 记录和对应 `agent_id/agent_type`；
  - 触发记忆提取/自动标题/压缩（或单测）确认 `source` 记录；
  - 项目/会话/模型筛选、CSV 导出、页面 15 页构建均通过。
- 更新 README、开发设计文档、部署记录；推送 GitHub。

---

## 11. 需要确认的默认决策

| 决策 | 建议默认 |
|---|---|
| 用量页默认项目范围 | **全部项目**（总览优先），可切当前项目/未归属 |
| 是否记录自动标题/记忆/压缩 | **全部记录**，用 `source` 区分，避免总消耗漏算 |
| 是否记录 兜底 模型 | 记录 `effective_model`，同时保留 `requested_model` 便于对照 |
| 数据保留 | 365 天 / 200,000 条（超限裁剪旧记录） |
| 估算费用 | 本期不做；预留 pricing 配置和 UI 位置 |
| 历史数据 | 只从上线后开始精确记录，不追溯旧调用 |

确认后即可按 Phase 1–4 拆分派发子 Agent 实现。
