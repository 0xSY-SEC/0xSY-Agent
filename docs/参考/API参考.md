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
| GET | `/api/config` | 当前生效配置；含 `log_retention_days`、`recon_base_url` 等配置（不回显凭据） |
| PUT | `/api/config` | 更新配置（仅白名单字段，支持热更新；返回 `saved`、`runtime_updated`，需要重启时带 `restart_required` 列表）。`log_retention_days` 为正整数；`recon_base_url` 须为无凭据、无 query/fragment 且非云元数据/链路本地/未指定/多播地址的 http(s) 基址（见《配置参考》）。首次保存自动创建 `settings.json` 并保留已有其他配置项，保存后立即生效 |

### 危险操作拦截闸门配置

危险操作闸门（删除 / 移动 / 覆盖 / 磁盘 / 远程破坏 / SQL / VCS / 权限 / 无法判断等类别，见 `docs/design/10-安全加固与近期批次.md` §16.47）可通过 `PUT /api/config` 的 `risk_gate` 字段或设置页配置，也支持 `settings.json` 与环境变量。闸门**在包括 `bypassPermissions` 在内的所有模式生效**（`bypassPermissions` 仅跳过普通工具级 `Ask`）：非安全方法重放（PUT/PATCH/DELETE/POST）、删除、覆盖、SQL 等仍弹审批卡片；`risk_gate.enabled=false` 会整体停用闸门（deny 规则、工具硬拒绝与 SRC 红线仍生效）；`plan` / `dontAsk` 直接拒绝被拦截操作。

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
| `enabled` / `OXSY_RISK_GATE` | bool | `true` | 闸门总开关；`false` 整体停用危险操作拦截（deny 规则、工具硬拒绝与 SRC 红线仍生效）。可在对话页独立的「危险拦截」按钮或设置页切换 |
| `level` / `OXSY_RISK_GATE_LEVEL` | `high` \| `high_and_medium` \| `all_writes` | `high_and_medium` | `high` 只拦高风险；`high_and_medium` 拦高+中（无法静态判断的命令不拦）；`all_writes` 另含无法判断的命令。**删除类命中（`delete`）不受 `level` 影响，启用闸门时任何级别下都弹窗** |
| `exempt_paths` / `OXSY_RISK_GATE_EXEMPT_PATHS` | 路径列表 | 空 | 目标位于这些目录（前缀匹配）下的 bash 移动 / 覆盖与 `write` / `edit` 覆盖不弹窗；**删除永不受豁免**，磁盘、远程、SQL、重放与「无法判断」类也不受豁免。环境变量用 `:`、`;` 或 `,` 分隔；条目自动归一为 `/` 分隔并补尾 `/` |

`permission_request` 事件字段**无变化**（`request_id`、`tool_name`、`reason`、`summary`、`expires_at_ms`）。闸门触发的请求 `reason` 形如「危险操作（高风险）：递归强制删除（-r -f），目标：/work/project/build」；其 `allow_session` 记忆的键为 `risk:<tool_name>:<level>:<category>:<target>:<16-hex>`，例如 `risk:bash:high:delete:/work/project/build:1a2b3c4d5e6f7081`（`<target>` 超过 60 字符时截断，目标为空时为 `#<16-hex>`；末尾 16 位十六进制摘要由工具名、级别、类别、项目目录、目标与完整输入共同计算），因此「本会话允许」只放开完全相同的操作，换目录、换目标或改参数都会再次询问。命中的目标或命令含变量/通配符（`$`、反引号、`*`、`?`、`{`、`}`、`[`、`]`、`~`，例如 `rm -rf $DIR`、`rm -rf build/*`）或无法确定目标时，会话键为空串，**不支持本会话允许**（每次都必须重新确认；Web 与 CLI 均忽略空键，不会记入会话放行）。网络类 bash 命令（`curl`、`wget`、`http`、`nc`、`ssh` 等）的会话键自本批次起形如 `bash:curl GET example.com`（方法 + 主机），对一条 `GET` 选择「本会话允许」后，`-X DELETE` 或更换目标主机仍会再次询问。

## 项目

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/projects` | 项目列表，返回 `{projects:[...]}`；每行含 `scope`、`session_count`、`vuln_count`、`traffic_count`、`env` 等字段 |
| POST | `/api/projects` | 创建项目：请求体 `{name, description?, color?, cwd?, scope?, env_enabled?}`。`scope` 可包含 `domains`、`exclude_domains`、`cidrs`、`ips`（**单个 IP 列表**）、`ports`、`allow_ip_direct`；`env_enabled` 为可选布尔值，控制是否为该项目启用容器环境（缺省/`true`/`false` 的行为见下文「项目容器环境」）。成功返回 200 `{ok:true, project}`，`project.env` 为项目环境状态对象 |
| GET | `/api/projects/{id}` | 项目详情（含 `scope`、`env` 等项目摘要字段） |
| PATCH | `/api/projects/{id}` | 更新项目 `name` / `description` / `color` / `cwd` / `scope`；`scope` 为 `null` 或空对象时清除，缺省不改；`cwd: null` 或空串重置为服务默认目录；不接受 `env_enabled`（仅创建时可指定）。成功返回 `{ok:true, project}`（含 `env`） |
| DELETE | `/api/projects/{id}` | 删除项目（force 转为未归属，purge 物理删除；`purge=true` 另外删除仅归属该项目的子 Agent 对话记录、无会话的后台命令记录与项目用量条目，响应 `data` 增加 `transcripts`/`tasks`/`usage` 计数，非 purge 时为 0）；同时尽力清理该项目的容器环境（容器、网络、iptables 规则与启用记录，清理失败只记日志不影响删除响应） |
| POST | `/api/projects/{id}/sessions` | 在项目下创建会话（mode 为 src 或 red_team） |

项目授权范围 `scope` 的字段：`domains`（域名 / Origin 字符串数组）、`exclude_domains`（排除域名，优先于 `domains`）、`cidrs`（IP/CIDR 数组）、`ips`（单个 IP 数组，与 CIDR 分开保存）、`ports`（端口数组）与 `allow_ip_direct`（是否允许裸 IP 直连，默认 false）。

### 项目容器环境

每个项目可拥有一个 Docker 容器环境：项目工作目录读写挂载到容器 `/workspace`，容器名为 `oxsy-project-<project_id>`，并创建隔离的 Docker 网络与 iptables 规则（有项目 Scope 时按 Scope 限制出网）；全局开关与基础镜像由 `settings.json` / 环境变量中的 `project_env_enabled`、`project_env_image`、`project_env_idle_minutes` 控制（见《配置参考》）。

**项目环境状态 `ProjectEnvStatus`**（`GET /api/projects/{id}/env` 直接返回该对象；`start` / `stop` / `restart` 返回 `{ok:true, env:<ProjectEnvStatus>}`；项目列表/详情/创建/更新响应中的 `project.env` 结构相同）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `project_id` | string | 所属项目 id |
| `enabled` | bool | 是否启用容器环境 |
| `status` | string | 枚举：`not_enabled`（未启用/已关闭）、`creating`（正在创建启动）、`running`、`paused`、`failed`（创建/启动/重启失败）、`unavailable`（Docker 不可用或基础镜像未构建） |
| `reason` | string \| null | 状态原因（例如禁用原因、Docker 不可用、基础镜像尚未构建或失败信息） |
| `container_name` | string \| null | 容器名，通常为 `oxsy-project-<project_id>`；项目 id 不合法等情况下可能为 null |
| `last_executed_at_ms` | integer \| null | 最近一次在该项目容器内执行命令的 Unix 毫秒时间戳，未执行过为 null |

**项目归属校验与通用错误码**：所有 `/api/projects/{id}/env*` 路由以路径 `{id}` 作为项目归属范围：`id` 须为 1–200 字符的 `[A-Za-z0-9_-]`（不能为 `.`/`..`），否则 400 `invalid project id`；项目不存在返回 404 `project not found: <id>`；容器环境管理器还会按容器命名规则校验 `id` 长度（≤128 字符）。这些接口只操作路径所指项目的容器环境，不读取其他项目状态；删除项目时会调用环境清理。`/api/project-env/status` 与 `/api/project-env/build*` 是全局接口（操作全局 Docker / 基础镜像），没有 `project_id` 参数，也不做项目归属校验。

错误响应统一为 `{"error":"<可读消息>"}`，`ProjectEnvError` 到 HTTP 状态码的映射为：`InvalidProjectId` → 400；`NotFound` / `MissingDockerfile` / `BuildNotFound` → 404；`NotEnabled` / `Conflict` / `Unavailable` / `BuildInProgress` → 409；`Failed` / `Internal` → 500。

**新建项目的 `env_enabled` 与 `env`**：
- 全局 `project_env_enabled=false` 时，无论 `env_enabled` 取何值，项目都记为 `enabled=false`、`status="not_enabled"`，`reason` 说明容器环境已在配置中关闭。
- `env_enabled=false` 时，项目为 `enabled=false`、`status="not_enabled"`，`reason` 为创建项目时未启用；之后调用 `start` / `restart` / `logs` 会返回 409。
- `env_enabled=true` 或省略时：后端探测 Docker 与基础镜像；两者可用则 `enabled=true`、`status="creating"` 并后台创建/启动容器（成功后 `running`，失败为 `failed`）；基础镜像不存在或 Docker 不可用时状态为 `unavailable` 并带 `reason`，其中仅显式 `env_enabled=true` 会保持 `enabled=true` 并持久化以便构建镜像后重试，省略时为 `enabled=false`。
- 环境注册失败不会导致项目创建失败（仅记录 warning），创建接口仍返回 200 及当前 `env` 状态；`env_enabled` 类型非法由 JSON 解析返回 400。
- 项目对象（列表、详情、创建、更新响应）都带 `env` 字段；`PATCH /api/projects/{id}` 不接受修改 `env_enabled`。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/projects/{id}/env` | 读取项目环境状态，返回 `ProjectEnvStatus`（`not_enabled` 也会正常返回状态对象）。错误：400 `invalid project id`、404 `project not found`；无其他业务错误 |
| POST | `/api/projects/{id}/env/start` | 启动项目环境（无请求体）。未启用返回 409（`NotEnabled`，错误信息含禁用原因）；已 `running` 时直接返回现有状态 200；否则创建/启动容器并应用网络规则，成功返回 `{ok:true, env}`。Docker 或镜像不可用返回 409 `Unavailable` 并记录 `unavailable`/`reason`；容器或网络操作失败返回 500 `Failed` 并记录 `failed`/`reason`；项目 id/归属错误 400/404 |
| POST | `/api/projects/{id}/env/stop` | 暂停项目容器（无请求体）。已 `paused` 直接返回 `{ok:true, env}`；非 `running` 状态返回 409 `Conflict`（错误信息含当前状态）；未启用 409 `NotEnabled`；Docker 暂停失败 500 `Failed`；成功返回 `{ok:true, env}`（`status="paused"`） |
| POST | `/api/projects/{id}/env/restart` | 重启项目环境（无请求体）。未启用 409 `NotEnabled`；Docker 探测失败或基础镜像未构建返回 409 `Unavailable`（镜像缺失会记录 `unavailable`/`reason`，Docker 探测失败直接返回错误）；否则按需复用/解冻/重启容器（容器不存在时创建启动）并重新应用网络规则，成功返回 `{ok:true, env}`（`status="running"`）；创建/重启/网络规则失败 500 `Failed`（记录 `failed`/`reason`） |
| GET | `/api/projects/{id}/env/logs` | 读取项目容器最近日志（无请求体/参数）：要求环境已启用，否则 409 `NotEnabled`；通过 `docker logs --tail 200` 读取 stdout/stderr 最后最多 200 行，返回 `{"project_id","container_name","lines":[...],"count":N}`（不包裹 `ok`）。Docker 不可用/读取失败 500 `Failed`，项目 id/存在性错误 400/404 |
| GET | `/api/project-env/status` | 全局容器环境状态（无参数），返回 `{"docker_available": bool, "reason": string\|null, "image": string, "image_built": bool, "enabled_projects": number}`；Docker 不可用或镜像未构建时 `reason` 给出原因，始终返回 200 |
| POST | `/api/project-env/build` | 触发基础镜像 `docker build`（无请求体）。成功返回 202 Accepted 与构建任务对象 `{"task_id","status":"running","output":[],"error":null,"started_at_ms","finished_at_ms":null}`；Docker 不可用 409 `Unavailable`；已有构建在运行 409 `BuildInProgress`；Dockerfile 缺失 404 `MissingDockerfile`；其他错误 500。构建在后台执行，结果通过任务查询获取 |
| GET | `/api/project-env/build/{task_id}` | 查询基础镜像构建任务，返回 `{"task_id","status":"running"\|"succeeded"\|"failed","output":[string],"error":string\|null,"started_at_ms","finished_at_ms":u64\|null}`；`output` 保留最后最多 200 行；未知或被新构建替换的 task_id 返回 404 `build task not found: <task_id>`。构建任务仅保存在内存中（服务重启后丢失），只保留最近一次构建 |

## 0xSY Recon 同步

后端通过 `recon_base_url`（默认 `http://127.0.0.1:18090`，可由 `OXSY_RECON_URL` 覆盖）代理 0xSY Recon 的项目、Scope 与资产同步。每次请求前都会重新校验 `recon_base_url`：允许 loopback 与 RFC1918/ULA 内网地址，拒绝带凭据、query/fragment、链路本地/云元数据/未指定/多播地址及 `metadata.google.internal` / `metadata` 主机名；配置非法时返回 `400` 且不发起上游请求。上游响应正文上限 8 MiB，单次同步（scope + 资产分页）整体 deadline 60 秒；非 2xx 仅返回固定文案 `recon returned HTTP <status>`，2xx 解析失败固定为 `invalid JSON response from recon`，上游响应正文不会回显到错误或日志。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/recon/projects` | 代理 Recon `GET /api/projects` 并归一化为 `{"projects":[{"id","name"}]}`。配置非法 400；不可达/超时/非 2xx/解析失败 502 `{"error":"recon unreachable: ..."}` |
| POST | `/api/projects/{id}/recon-sync` | 拉取 Recon 指定项目的 scope（可选并入资产），按 `mode` 合并/替换目标项目的 `domains`/`ips`/`cidrs` 并持久化。未知目标项目 404；参数/配置非法 400；空 `replace` 保护 409；Recon 失败/超时 502 |

`POST /api/projects/{id}/recon-sync` 请求体：

```json
{
  "recon_project_id": "recon-project-id",
  "mode": "merge",
  "include_assets": false,
  "include_private_ips": false,
  "allow_empty_scope": false
}
```

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `recon_project_id` | string | 必填 | Recon 项目 id（≤200 字符，允许字母数字与 `-_.:`，不能含空白/控制字符） |
| `mode` | `"merge"` \| `"replace"` | `"merge"` | `merge` 与现有 `domains`/`ips`/`cidrs` 取并集；`replace` 仅替换这三项，保留 `exclude_domains`/`ports`/`allow_ip_direct` |
| `include_assets` | bool | `false` | 缺省只同步 Recon 声明的 `scope`；显式 `true` 才拉取资产（仅 `domain`/`subdomain`/`ip`，按 `/api/sync/scope` 的 `counts.by_kind` 跳过数量为 0 的 kind；2000 条/页、整体最多 50 页） |
| `include_private_ips` | bool | `false` | `include_assets=true` 时是否把资产中的 RFC1918（`10/8`、`172.16/12`、`192.168/16`）与 ULA（`fc00::/7`）IP 并入 `scope.ips`；默认排除并计入 `ip_counts.private_excluded` |
| `allow_empty_scope` | bool | `false` | 显式允许 `replace` 把 `domains`/`ips`/`cidrs` 全部清空（会解除授权范围硬门，慎用）。缺省时若 `replace` 的结果三项全空返回 409 且不修改项目 |

**资产 IP 过滤**：`include_assets=true` 时，资产 IP 中 loopback（`127.0.0.0/8`、`::1`）、link-local（`169.254.0.0/16`、`fe80::/10`）、云元数据（`100.100.100.200`、`fd00:ec2::254`）、未指定（`0.0.0.0/8`、`::`）与多播（`224.0.0.0/4`、`ff00::/8`）始终排除并计入 `ip_counts.unsafe_excluded`；RFC1918/ULA 在 `include_private_ips=false` 时排除并计入 `ip_counts.private_excluded`；公开 IP 计入 `ip_counts.public` 并正常并入。被过滤的 IP 写入 `skipped_invalid`（`field: "scope.ips"`，`reason` 说明 private/unsafe），同时计入 `skipped_invalid_total`。

响应（200）：

```json
{
  "ok": true,
  "recon_project": {"id": "...", "name": "..."},
  "mode": "merge",
  "synced": {"domains": 0, "ips": 0, "cidrs": 0},
  "ip_counts": {"public": 0, "private_excluded": 0, "unsafe_excluded": 0},
  "over_limit": [{"field": "scope.domains", "count": 12}],
  "skipped_invalid": [{"field": "scope.ips", "value": "...", "reason": "..."}],
  "skipped_invalid_total": 0,
  "scope": {"domains": [], "exclude_domains": [], "cidrs": [], "ips": [], "ports": [], "allow_ip_direct": false}
}
```

- `synced`：本次 Recon 输入中最终进入对应 scope 字段的有效唯一条目数（含与现有 scope 重复但已存在的条目）。
- `ip_counts`：仅统计 `include_assets=true` 时的资产 IP：`public` 为并入的公开 IP 数，`private_excluded` / `unsafe_excluded` 为因私网策略/不安全地址被排除的数量。
- `over_limit`：达到单字段条目上限（`domains`/`ips` 各 200 条）而未能并入的**合法**条目，按字段聚合为 `{field, count}`；`field` 为 `scope.domains` / `scope.ips`（`cidrs` 无条数上限）。这些条目不计入 `skipped_invalid` / `skipped_invalid_total`。
- `skipped_invalid`：真正校验失败或被过滤的条目对象数组 `{field, value, reason}`，`field` 为 `scope.domains` / `scope.ips` / `scope.cidrs`；响应最多返回前 200 条，`skipped_invalid_total` 为截断前的真实总数。
- 空 `replace`：若 `mode="replace"` 且结果 `domains`/`ips`/`cidrs` 全空（`allow_empty_scope` 非 `true`），返回 `409 {"error":"Recon 项目 scope/资产为空，替换会清空授权范围，已中止"}`，项目保持不变。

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
| GET | `/api/files/list` | 列出项目工作目录。Query：`project_id`（可省略，默认项目）、`session_id`（可选，指定会话生效工作目录，与不匹配的 `project_id` 同用返回 400）、`path`（可选，相对根目录，默认根目录）。返回 `{ok:true, project_id, project_name, root, path, parent, entries:[{name, path, kind:"dir"\|"file", size, modified_ms, symlink}]}`，目录在前、按名称排序 |
| GET | `/api/files/read` | 读取文件（拒绝 `..`、反斜杠、绝对路径、盘符与敏感文件）。Query：`project_id`、`session_id`、`path`（必填，相对根目录的普通文件）、`limit`（可选，字节数，默认 262144，范围 1–1048576，越界钳制）。返回 `{ok:true, root, path, name, size, modified_ms, truncated, kind, content, limit_bytes}`；二进制/非 UTF-8 文件会标记并返回空或受限内容，目录/非常规文件 400，越界/符号链接逃逸 400，敏感路径 403，不存在 404 |
| POST | `/api/files/upload` | 上传文件（multipart/form-data，可多文件）。Query：`project_id`（可选，默认项目）、`session_id`（可选）、`path`（可选目标文件夹，相对根目录，默认根目录，须已存在且为目录；与不匹配的 `project_id` 同用 400）。Content-Type 必须为 `multipart/form-data; boundary=...`；只有带非空 `filename` 的文件 part 会被处理，空文件名 part 忽略。文件名须为纯文件名（拒绝 `/`、`\`、`:`、控制字符、`.`/`..`、超过 255 字节、保留前缀 `.oxsy-upload-` 与敏感名称），单文件上限 100 MB，同名普通文件原子覆盖（`overwritten:true`）；目标为目录/符号链接/非常规文件、文件写入或保存失败时记为该文件失败项（无法创建临时文件等请求级错误返回 500）。成功响应 200：`{"ok": bool, "project_id", "project_name", "root", "path", "uploaded", "failed", "files": [{"name", "ok", "size"?, "path"?, "overwritten"?, "error"?}]}`（`ok` 仅在全部成功时为 true；`files[].path` 为相对路径；失败项含 `name` 与 `error`，超限文件在单个文件项报错）。请求整体非法（非 multipart、boundary/body 缺失或畸形、无文件 part、项目/文件夹不存在或越权）返回 JSON `{error}` 400/403/404；上传内容按不可信数据处理，只落盘不解析、不执行 |
| GET | `/api/files/download` | 下载文件。Query：`project_id`（可选）、`session_id`（可选）、`path`（必填，相对根目录的普通文件）。成功返回 200 原始字节流：`Content-Type: application/octet-stream`、`Content-Disposition: attachment; filename="<ascii清理后名称>"; filename*=UTF-8''<百分号编码名称>`、`Content-Length`、`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: sandbox; default-src 'none'`。错误：缺少 `path` 或路径非法/目录/非常规文件 400，路径越界/指向根目录外的符号链接 400 `path escapes the project root: <path>`，敏感路径 403，不存在 404 `path not found: <path>`，项目/会话归属错误 400/404 |
| POST | `/api/files/mkdir` | 新建文件夹。JSON 体 `{"project_id"?, "session_id"?, "path"}`（请求体上限 64 KB）；`path` 必填且不能为项目根目录，自动创建中间目录；目标已存在（文件、目录或符号链接）409 `path already exists: <path>`；中间组件不是目录 409 `path is not a directory: <path>`；越界/非法/根路径 400、敏感路径 403；项目/会话归属错误 400/404。成功响应 200：`{"ok": true, "project_id", "project_name", "root", "path", "name"}`，并触发文件变更通知 |
| POST | `/api/files/rename` | 重命名文件或文件夹（仅在同一文件夹内）。JSON 体 `{"project_id"?, "session_id"?, "path", "new_name"}`（请求体上限 64 KB）：`path` 为当前相对路径（可以是文件或文件夹，不能是项目根目录）；`new_name` 为纯名称（拒绝路径分隔符、`.`/`..`、控制字符、`:`、超过 255 字节与敏感名称，非法 400、敏感 403）；目标已存在 409 `path already exists: <new relative path>`；路径越界或符号链接指向根目录外 400 `path escapes the project root: <path>`；敏感源路径 403；校验项目/会话归属。成功响应 200：`{"ok": true, "project_id", "project_name", "root", "path": "<重命名后的相对路径>", "name": "<new_name>"}`，并触发文件变更通知（删除旧路径、创建新路径） |
| DELETE | `/api/files` | 删除文件或文件夹（目录递归删除；符号链接只删除链接本身，不跟随到外部目标）。Query：`project_id`（可选）、`session_id`（可选）、`path`（必填）、`confirm=true`（必填，按大小写不敏感匹配 `true`，否则 400 `deletion is irreversible: pass confirm=true to delete a file or folder`）。不能删除项目根目录（400 `cannot delete the project root`），不能删除根目录外内容（父级符号链接逃逸或目标越界 400 `path escapes the project root: <path>`）；敏感路径 403、不存在 404 `path not found: <path>`、权限错误 403。成功响应 200：`{"ok": true, "project_id", "project_name", "root", "path", "kind": "file"\|"dir", "deleted": true}`，并触发文件变更通知 |
| GET | `/api/files/events` | 文件变更实时流（SSE）。Query：`project_id`（可选）、`session_id`（可选）；项目/会话参数非法、未知或冲突按 JSON 400/404 返回，根目录不存在 404。首帧 `data` 为 `{"type":"hello","project_id","project_name","root","debounce_ms":500,"max_paths":100}`；之后每次变化 `data` 为 `{"type":"files_changed","changes":[{"path":"<相对路径>","change":"create"\|"modify"\|"delete"}],"total":N,"truncated":bool,"at_ms":<毫秒时间戳>}`：500 ms 窗口内的多次变化合并为一条，`changes` 最多 100 条，`total` 为去重后的路径总数，超过 100 时 `truncated=true`，仅含相对路径不含文件内容。来源：上传 / 新建文件夹 / 重命名 / 删除接口，以及本项目会话 Agent 的 `write`、`edit`、`bash` 工具结束后的文件系统差异（含子 Agent）；临时上传文件前缀 `.oxsy-upload-` 会被忽略 |

以上接口的路径规则一致：`path` 相对项目或会话生效的根目录，拒绝 `..`、反斜杠、绝对路径与盘符，目标经 canonicalize 后必须仍在根目录内；敏感路径组件（`.env`、`.ssh`、`.aws`、`.git`、`.gnupg`、`.kube`、`.docker`、`.netrc`、`.npmrc`、`.pypirc`、`.git-credentials`、`id_rsa`、`id_ed25519`、`credentials.json`、`secrets.json` 等）返回 403。所有接口都会校验 `project_id` 与 `session_id` 的归属一致性：会话不属于指定项目返回 400 conflict，项目 id / session_id 格式非法返回 400，指定的项目不存在返回 404；省略 `project_id` 且无 `session_id` 时使用默认项目。上传内容按不可信数据处理，只落盘不解析、不执行。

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

## 日志

日志中心记录三类事件：`pentest`（工具调用、授权范围拒绝、危险操作拦截、审批）、`model`（模型调用 Token 用量与耗时，不保存模型完整正文）、`system`（服务启停、后台任务、浏览器启动失败）。日志写入前自动遮盖请求头、敏感参数名、URL 查询参数与常见令牌（保留前 4 位 + `****`）。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/logs` | 查询列表。参数：`project_id`、`session_id`、`task_id`、`category`（`pentest`/`model`/`system`）、`level`（`debug`/`info`/`warn`/`error`）、`event`、`q`（大小写不敏感匹配 `message` 与 `detail`）、`since`、`until`（毫秒时间戳，含边界）、`offset`、`limit`（默认 100，上限 1000）。返回 `{items, total, offset, limit, has_more}`，按时间倒序；每条记录含 `id`、`time`、`category`、`level`、`event`、`message`、`project_id`、`session_id`、`task_id`、`detail` |
| GET | `/api/logs/facets` | 返回 `{categories, levels, events}`；支持与列表相同的筛选参数 |
| GET | `/api/logs/export` | 按当前筛选条件导出 JSONL 文件流（`Content-Type: application/x-ndjson; charset=utf-8`，`Content-Disposition: attachment; filename="logs-YYYY-MM-DD-HHMMSS.jsonl"`），导出前再次遮盖敏感信息 |
| DELETE | `/api/logs` | 清空日志：必须带 `project_id`、`session_id` 或 `all=true`（否则 `400`）；`all=true` 不能与项目/会话同用；返回 `{ok, deleted}` |
| GET | `/api/logs/stream` | SSE 实时流，支持与列表相同的筛选参数；`data` 为 JSON：首帧 `{"type":"hello"}`，新日志 `{"type":"log","record":{...}}`，清空 `{"type":"clear"}` |

归属规则：`project_id` 必须存在（否则 `400`）；`session_id` 格式必须合法（否则 `400`）；同时提供时会话必须属于该项目（否则 `403`）。按项目/会话查询严格隔离，不会返回其他项目的日志。不带项目/会话范围时只返回系统类日志、未归属日志以及属于当前存在项目的日志（已删除项目的孤立日志不返回）。

存储：`<OXSY_HOME>/logs/<category>-YYYY-MM-DD.jsonl`（JSONL，按类别与 UTC 日期分文件），内存保留最近 2000 条供实时读取；写入异步非阻塞，失败只写服务日志。默认保留 30 天（`log_retention_days`），服务启动时清理一次，之后每 6 小时清理一次；启动时清理不覆盖内存中仍在使用的记录。
