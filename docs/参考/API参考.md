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

## 项目

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/projects` | 项目列表 |
| POST | `/api/projects` | 创建项目（可带 scope） |
| GET | `/api/projects/{id}` | 项目详情 |
| PATCH | `/api/projects/{id}` | 更新项目（scope 为 null 时清除） |
| DELETE | `/api/projects/{id}` | 删除项目（force 转为未归属，purge 物理删除） |
| POST | `/api/projects/{id}/sessions` | 在项目下创建会话（mode 为 src 或 red_team） |

## 会话

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/sessions` | 会话列表（project_id、unassigned） |
| POST | `/api/sessions` | 创建会话（需 project_id；mode） |
| GET | `/api/sessions/search` | 搜索会话（q、project_id） |
| GET | `/api/sessions/{id}` | 会话详情（含 plan、topology、messages） |
| DELETE | `/api/sessions/{id}` | 删除会话 |
| POST | `/api/sessions/{id}/messages` | 发送消息（mode 为 queue 或 interrupt，支持附件） |
| POST | `/api/sessions/{id}/abort` | 中止当前运行 |
| POST | `/api/sessions/{id}/continue` | 续跑（运行中返回 409） |
| POST | `/api/sessions/{id}/fork` | 分叉会话 |
| POST | `/api/sessions/{id}/rename` | 重命名 |
| POST | `/api/sessions/{id}/permission` | 提交权限审批决定（allow、allow_session、deny） |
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
| GET | `/api/tasks` | 跨会话任务列表 |
| GET | `/api/tasks/{task_id}/output` | 任务输出 |
| POST | `/api/tasks/{task_id}/stop` | 停止任务 |
| GET | `/api/agents/{agent_id}/transcript` | 子 Agent 的对话记录 |

## 流量

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/traffic` | 流量列表（project_id、session_id、source、q、method、status、unassigned） |
| GET | `/api/traffic/stream` | 流量实时流（SSE） |
| GET | `/api/traffic/export.har` | 导出 HAR |
| GET | `/api/traffic/{id}` | 流量详情 |
| GET | `/api/traffic/{id}/export` | 导出单条（cURL 或 Python） |
| POST | `/api/traffic/replay` | 重放请求 |
| DELETE | `/api/traffic` | 清空流量。当前不带参数即清空全部项目，见 BUG文档 BUG-08 |

## 漏洞库

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/vulns` | 漏洞列表（分页、筛选，返回 counts 与 categories 分面计数） |
| POST | `/api/vulns` | 新建漏洞（需 traffic_id 或 url） |
| DELETE | `/api/vulns` | 清空漏洞（需显式 project_id、session_id 或 all=true） |
| GET | `/api/vulns/stream` | 漏洞实时流（SSE） |
| POST | `/api/vulns/backfill-poc` | 为旧记录补生成 PoC |
| GET | `/api/vulns/{id}` | 漏洞详情 |
| PATCH | `/api/vulns/{id}` | 修改漏洞 |
| DELETE | `/api/vulns/{id}` | 删除漏洞 |

## 站点地图

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/sitemap/overview` | 路径路线图概览 |
| GET | `/api/sitemap/children` | 下级节点 |
| GET | `/api/sitemap/tree` | 目录树 |
| GET | `/api/sitemap/detail` | 节点详情 |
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
| GET | `/api/mcp/servers` | MCP 服务器列表 |
| POST | `/api/mcp/servers/{name}/reconnect` | 重连服务器 |
| POST | `/api/mcp/servers/{name}/toggle` | 启用或禁用服务器 |

## 用量

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/usage/overview` | 用量总览与分组聚合 |
| GET | `/api/usage/records` | 调用明细（分页） |
| GET | `/api/usage/filters` | 可用筛选项 |
| GET | `/api/usage/export.csv` | 导出 CSV |
