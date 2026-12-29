# HTTP API 参考

本页列出 `oxsy web` 暴露的全部 HTTP 接口。参数细节以各 `src/web/*_api.rs` 文件头的 `//!` 注释为准。

## 通用约定

- **鉴权**：配置访问令牌后，所有 `/api/*` 请求都要携带令牌（`Authorization: Bearer <token>`、`X-OXSY-Token`、`?token=` 或 `oxsy_token` Cookie）；`/api/health*` 与 OPTIONS 预检豁免。
- **同源**：默认只允许同源访问；跨源需配置 `OXSY_CORS_ORIGINS` 白名单。
- **错误格式**：`{"error": "<可读消息>"}`。
- **状态码**：400 参数错误、404 未找到、409 状态冲突、422 校验失败、500 内部错误。
- **项目隔离**：多数资源接口接受 `project_id` 查询参数；`unassigned=true` 表示只取未归属数据。
- **SSE**：事件流首帧为 `hello`，之后事件带递增 `seq`；支持 `?since=<seq>` 回放。

## 系统

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | 健康检查 |
| GET | `/api/health/live` | 存活探针 |
| GET | `/ping` | 存活探针 |
| GET | `/api/meta` | 平台元信息（模型目录、内置 Agent、权限模式、默认工作模式等） |
| GET | `/api/model-limits` | 各模型的上下文窗口与输出上限 |
| GET | `/api/config` | 当前生效配置 |
| PUT | `/api/config` | 更新配置（仅白名单字段，支持热更新；返回 runtime_updated、restart_required） |

### 危险操作拦截闸门配置

危险操作闸门（删除 / 移动 / 覆盖 / 磁盘 / 远程破坏，见 `docs/design/10-安全加固与近期批次.md` §16.47）**本次仅通过 `settings.json` 与环境变量配置**，未加入 `PUT /api/config` 白名单，也没有设置页界面。

`settings.json` 顶层键（项目层整体替换用户层）：

```json
"risk_gate": {
  "enabled": true,
  "level": "high_and_medium",
  "exempt_paths": ["/tmp/scratch", "/var/tmp/build"]
}
```

| 字段 / 环境变量 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `enabled` / `OXSY_RISK_GATE` | bool | `true` | 是否启用闸门；`false` 时行为与此前完全一致 |
| `level` / `OXSY_RISK_GATE_LEVEL` | `high` \| `high_and_medium` \| `all_writes` | `high_and_medium` | `high` 只拦高风险；`high_and_medium` 拦高+中（无法静态判断的命令不拦）；`all_writes` 另含无法判断的命令。**删除类命中（`delete`）不受 `level` 影响，任何级别下都弹窗** |
| `exempt_paths` / `OXSY_RISK_GATE_EXEMPT_PATHS` | 路径列表 | 空 | 目标位于这些目录（前缀匹配）下的 bash 移动 / 覆盖与 `write` / `edit` 覆盖不弹窗；**删除永不受豁免**，磁盘、远程、SQL、重放与「无法判断」类也不受豁免。环境变量用 `:`、`;` 或 `,` 分隔；条目自动归一为 `/` 分隔并补尾 `/` |

`permission_request` 事件字段**无变化**（`request_id`、`tool_name`、`reason`、`summary`、`expires_at_ms`）。闸门触发的请求 `reason` 形如「危险操作（高风险）：递归强制删除（-r -f），目标：/work/project/build」；其 `allow_session` 记忆的键为 `bash:risk:<level>:<category>:<target>`（例如 `bash:risk:high:delete:/work/project/build`），因此「本会话允许」只放开同级别、同类别、同目标的操作。网络类 bash 命令（`curl`、`wget`、`http`、`nc`、`ssh` 等）的会话键自本批次起形如 `bash:curl GET example.com`（方法 + 主机），对一条 `GET` 选择「本会话允许」后，`-X DELETE` 或更换目标主机仍会再次询问。

## 项目

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/projects` | 项目列表 |
| POST | `/api/projects` | 创建项目（可带 scope） |
| GET | `/api/projects/{id}` | 项目详情 |
| PATCH | `/api/projects/{id}` | 更新项目（scope 为 null 时清除） |
| DELETE | `/api/projects/{id}` | 删除项目（force 转为未归属，purge 物理删除；`purge=true` 另外删除仅归属该项目的子 Agent 对话记录、无会话的后台命令记录与项目用量条目，响应 `data` 增加 `transcripts`/`tasks`/`usage` 计数，非 purge 时为 0） |
| POST | `/api/projects/{id}/sessions` | 在项目下创建会话（mode 为 src 或 red_team） |

## 会话

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/sessions` | 会话列表（project_id、unassigned） |
| POST | `/api/sessions` | 创建会话（需 project_id；mode） |
| GET | `/api/sessions/search` | 搜索会话（q、project_id） |
| GET | `/api/sessions/{id}` | 会话详情（含 messages、plan、topology、running、has_pending、pending_approvals、output_schema、compact_threshold、corrupt/transcript_corrupt/warning 等；`compact_threshold` 优先用 slot 内上下文模型，无上下文时回退到 `SessionMeta.model` 或全局配置模型） |
| GET | `/api/sessions/{id}/topology` | 轻量读取会话拓扑，返回 `{"topology": <拓扑对象|null>}`（与 `GET /api/sessions/{id}` 顶层 `topology` 同构，不加载 transcript）；非法 id 返回 `400`，不存在或删除中返回 `404` |
| DELETE | `/api/sessions/{id}` | 删除会话（同时清理 transcript、meta、plan、topology、附件、precompact 归档、会话工具结果目录，并级联删除该会话拥有的子 Agent 对话记录、该会话的后台命令清单/日志与用量账本条目） |
| POST | `/api/sessions/{id}/messages` | 发送消息（mode 为 queue 或 interrupt，支持附件；可选 `model` 覆盖并持久化到会话 `SessionMeta.model`，模型等于当前全局默认模型时视为清除覆盖） |
| POST | `/api/sessions/{id}/abort` | 中止当前运行 |
| POST | `/api/sessions/{id}/continue` | 续跑（运行中返回 409） |
| POST | `/api/sessions/{id}/fork` | 分叉会话（继承原会话的模型覆盖等元数据） |
| POST | `/api/sessions/{id}/rename` | 重命名 |
| POST | `/api/sessions/{id}/permission` | 提交权限审批决定（allow、allow_session、deny） |
| GET | `/api/sessions/{id}/approvals` | 读取该会话仍待处理的权限审批卡片，返回 `{"session_id": "...", "pending_approvals": [...]}`；非法 id `400`，不存在 `404` |
| POST | `/api/sessions/{id}/attachments` | 上传附件 |
| GET | `/api/attachments/{session_id}/{file_id}` | 下载附件 |
| GET | `/api/sessions/{id}/events` | 会话事件流（SSE） |
| GET | `/api/sessions/{id}/blackboard` | 会话黑板（key 参数读取单条） |
| GET | `/api/sessions/{id}/tasks` | 会话任务列表 |
| GET | `/api/sessions/{id}/tasks/{task_id}/output` | 任务输出 |
| POST | `/api/sessions/{id}/tasks/{task_id}/stop` | 停止任务 |

## 任务与子 Agent

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/tasks` | 跨会话任务列表（支持 `kind`/`status`/`session_id`/`project_id`/`unassigned` 过滤；每行含 `agent_type`、`model`、`pid`、`elapsed_ms` 等字段，Bash 任务的 `turns`/`input_tokens`/`output_tokens` 为 `null`） |
| GET | `/api/tasks/{task_id}/output` | 任务输出 |
| POST | `/api/tasks/{task_id}/stop` | 停止任务 |
| GET | `/api/agents/{agent_id}/transcript?session_id=&project_id=` | 子 Agent 的对话记录；必须带调用方所在的 `session_id` 和/或 `project_id`，只返回归属匹配的记录（无归属信息的旧记录视为归属默认项目：带默认项目 id 可读，其他项目 404）；缺参数 400、归属不符或缺失 404 |

## 流量

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/traffic` | 流量列表（project_id、session_id、source、q、method、status、unassigned） |
| GET | `/api/traffic/stream` | 流量实时流（SSE）。支持与 `/api/traffic` 相同的过滤参数 `project_id`、`session_id`、`owner`、`unassigned`、`source`、`q`、`method`、`status`、`host`，服务端同时过滤实时事件与 `clear`/Lagged 快照重同步；非法参数返回 `400` |
| GET | `/api/traffic/export.har` | 导出 HAR |
| GET | `/api/traffic/{id}` | 流量详情。可选 `?project_id=` / `?session_id=` / `?unassigned=true` 归属范围：指定后条目必须属于该范围，否则与不存在同样返回 `404 traffic entry not found`（不暴露其它范围的条目是否存在） |
| GET | `/api/traffic/{id}/export` | 导出单条（cURL、Python 或 HAR）；同上支持可选归属范围 |
| POST | `/api/traffic/replay` | 重放请求 |
| DELETE | `/api/traffic` | 清空流量：必须显式指定 `project_id`、`session_id` 或 `all=true`（否则 `400`）；按范围删除匹配条目或全部清空，返回 `{"ok": true, "deleted": N}` |

## 漏洞库

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/vulns` | 漏洞列表（分页、筛选，返回 counts 与 categories 分面计数） |
| POST | `/api/vulns` | 新建漏洞（需 traffic_id 或 url） |
| DELETE | `/api/vulns` | 清空漏洞（需显式 project_id、session_id 或 all=true） |
| GET | `/api/vulns/stream` | 漏洞实时流（SSE）。支持归属过滤 `?project_id=`、`?session_id=`、`?unassigned=true`（语义同 `/api/vulns`，`unassigned` 优先于 `project_id`；非法值返回 `400`）。连接的 `hello` 计数、实时 `new`/`update` 与 Lagged 后的重同步快照均按范围在服务端过滤，订阅者不会收到其它项目记录的地址、参数、PoC 与备注；`delete`/`clear` 不携带记录内容，原样转发。追赶失败时先丢弃积压事件，再发送 `clear` + 每条匹配记录一个 `update`，推送快照期间持续排空广播环，慢客户端不会再触发循环重发 |
| POST | `/api/vulns/backfill-poc` | 为旧记录补生成 PoC |
| GET | `/api/vulns/{id}` | 漏洞详情。可选 `?project_id=` / `?session_id=` / `?unassigned=true` 归属范围：指定后记录必须属于该范围，否则与不存在同样返回 `404 vuln record not found`（与 `/api/sitemap/detail` 一致） |
| PATCH | `/api/vulns/{id}` | 修改漏洞。**必须带归属范围** `?project_id=` 和/或 `?session_id=`（或 `?unassigned=true`），缺少返回 `400`；记录不属于该范围返回 `404 vuln record not found`。`project_id` 创建后不可修改，请求体含该字段返回 `409 project_id_immutable` |
| DELETE | `/api/vulns/{id}` | 删除漏洞。归属范围规则同 `PATCH`（缺少 `400`，不匹配 `404`），匹配时返回 `{"ok": true, "deleted": bool}` |

## 站点地图

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/sitemap/overview` | 路径路线图概览 |
| GET | `/api/sitemap/children` | 下级节点（`limit` 默认 120、上限 500；`limit=0` 只返回 `total`/`has_more` 等分页元数据且 `nodes` 为空；非法数值返回 `400`） |
| GET | `/api/sitemap/tree` | 目录树（`limit` 默认 100、上限 500；`limit=0` 只返回 `total`/`entry_total`/`has_more` 等分页元数据且 `entries` 为空；非法数值返回 `400`） |
| GET | `/api/sitemap/detail` | 节点详情（`node_id`；可选 `project_id`、`session_id` 归属过滤，越权返回 `404`） |
| POST | `/api/sitemap/clear` | 清空站点地图 |
| GET | `/api/sitemap/stream` | 站点地图实时流（SSE） |

## 浏览器

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/browser/status` | 浏览器状态 |
| GET | `/api/browser/view/stream` | 实时投屏流（SSE） |
| POST | `/api/browser/view/action` | 投屏页面操作 |
| POST | `/api/browser/view/input` | 投屏键鼠输入 |
| POST | `/api/browser/takeover` | 进入或退出人机接管 |
| POST | `/api/browser/instances/stop` | 停止浏览器实例 |
| GET | `/api/tool-files/browser/{filename}` | 浏览器截图文件 |

## 项目文件

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/files/list` | 列出项目工作目录 |
| GET | `/api/files/read` | 读取文件（拒绝 ..、绝对路径与敏感文件） |

## MCP

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/mcp/servers` | MCP 服务器列表（脱敏状态，不含 headers/env） |
| POST | `/api/mcp/servers` | 新增服务器：`{"name": "...", "command"/"url", "args"?, "env"?, "headers"?, "transport"?, "disabled"?}`，写入用户 `settings.json` 并立即连接（`disabled: true` 则不连接）；名称重复返回 `409`，配置非法返回 `400` |
| GET | `/api/mcp/servers/{name}` | 读取服务器存储配置（供编辑表单预填）：`{"ok": true, "name", "scope": "project"\|"user"\|"runtime", "config": {...}, "server": <ServerJson>}`；`config` 含 `headers`/`env` 原值，未知服务器返回 `404` |
| PATCH | `/api/mcp/servers/{name}` | 部分更新服务器配置（`command`/`args`/`env`/`url`/`transport`/`headers`/`disabled`），只改提交的字段（`null` 或空字符串清除字段；不支持改名），保存后关闭旧连接并按新配置重连；项目层定义的服务器写回项目 `.0xsy/settings.json`，其余写回用户 `settings.json` |
| DELETE | `/api/mcp/servers/{name}` | 删除服务器：从用户与项目 `settings.json` 中移除对应条目，关闭连接并注销工具与 Prompts；未知服务器返回 `404` |
| POST | `/api/mcp/servers/{name}/reconnect` | 重连服务器 |
| POST | `/api/mcp/servers/{name}/toggle` | 启用或禁用服务器 |

## 用量

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/usage/overview` | 用量总览与分组聚合 |
| GET | `/api/usage/records` | 调用明细（分页） |
| GET | `/api/usage/filters` | 可用筛选项 |
| GET | `/api/usage/export.csv` | 导出 CSV |
