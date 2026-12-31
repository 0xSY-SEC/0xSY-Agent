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
| GET | `/api/config` | 当前生效配置；平台 Key（`fofa_key`、`quake_key`、`yingtu_key`、`shodan_key`、`fengniao_key`）只返回 `{configured, hint}`（末 4 位），不返回明文；`fengniao_key` 状态在未保存时反映 `FN_API_KEY`。含 `log_retention_days`、`asset_rate_per_sec`、`auto_add_dictionary` 等配置 |
| PUT | `/api/config` | 更新配置（仅白名单字段，支持热更新；返回 `saved`、`runtime_updated`，需要重启时带 `restart_required` 列表）。平台 Key 传字符串保存/替换、传空字符串清除；`log_retention_days` / `asset_rate_per_sec` 为正整数，`auto_add_dictionary` 为布尔值。首次保存自动创建 `settings.json` 并保留已有其他配置项，保存后立即生效 |
| POST | `/api/config/providers/{provider}/test` | 用当前生效的 Key 测试平台连通性，`provider` 取 `fofa`/`quake`/`yingtu`/`shodan`/`fengniao`（`fengniao` 未保存 `fengniao_key` 时回退 `FN_API_KEY`）；返回 `{ok, latency_ms, error}`，未知 provider `404` |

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

### 平台 Key 配置

`GET /api/config` 与 `PUT /api/config` 支持五个 Key 字段：`fofa_key`、`quake_key`、`yingtu_key`、`shodan_key`、`fengniao_key`。

- 读取：`GET`（以及 `PUT` 响应）对这五项只返回 `{"configured": bool, "hint": "末 4 位"}`，绝不返回明文；未设置时 `hint` 为 `""`。`fengniao_key` 的状态反映实际生效凭证（保存的值优先，未保存时回退 `FN_API_KEY`）。
- 保存：`PUT` 请求体传字符串（去掉首尾空白），非空表示保存/替换，`""` 表示清除；非字符串或含控制字符返回 `400`，错误信息不回显传入值。写入 `~/.0xsy/settings.json`：文件或父目录不存在时自动创建，已存在时保留其他配置项，原子写入；保存后立即生效，无需重启。受现有访问令牌保护。
- 测试连接：`POST /api/config/providers/{provider}/test`（无请求体），`provider` 为 `fofa`、`quake`、`yingtu`、`shodan`、`fengniao`。用当前生效的 Key 发送一次最小查询，返回 `200`：

```json
{ "ok": true, "latency_ms": 123, "error": null }
```

失败时 `ok=false`、`error` 为已脱敏（不含 Key、查询参数与风鸟完整 URL）的错误说明；未配置 Key 时不发请求并返回 `ok=false` 的提示；未知 `provider` 返回 `404`。

`GET /api/assets/providers/status` 的 `providers` 列表包含 `fofa`、`quake`、`yingtu`、`shodan`、`fengniao` 五项，结构为 `{key, label, configured, config_error}`；其中 `fengniao` 的 `configured` 按「配置文件保存的 `fengniao_key` 优先，未设置时回退 `FN_API_KEY`」判断。

## 资产

资产数据层按项目/会话归属隔离。资产节点（`AssetNode`）字段：`id`（u64）、`kind`、`value`、`label`、`attributes`、`project_id`、`session_id`、`first_seen`、`last_seen`、`sources`（`[{source, detail, queried_at, summary}]`）。`kind` 取值：`domain`、`subdomain`、`ip`、`port_service`、`certificate`、`company`、`person`、`endpoint`、`virtual_host`、`due_diligence_report`。列表类接口的归属过滤语义一致：`unassigned=true` 只取 `project_id=null` 的记录且优先于 `project_id`。

### 资产列表、导出、状态与实时流

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/assets` | 资产列表（按 `last_seen` 倒序）。Query：`kind`（上述枚举，非法 400）、`project_id`、`session_id`、`unassigned`（布尔）、`q`（`value`/`label` 子串，不区分大小写）、`offset`（≥0，默认 0）、`limit`（默认 100，钳制 1–1000）。返回 `{assets, total, offset, limit, has_more}` |
| DELETE | `/api/assets` | 清空资产：必须带 `project_id`、`session_id` 或 `all=true`（否则 400）；`all=true` 不能与 `project_id`/`session_id` 同用（400）；未知 `project_id` 或非法 `session_id` 返回 400。返回 `{ok:true, deleted:N}`，并广播 SSE `clear` |
| GET | `/api/assets/summary` | 资产数量统计。Query：`project_id`、`session_id`、`unassigned`。返回 `{ok:true, total, by_kind}` |
| GET | `/api/assets/stream` | 资产变更 SSE 流。Query 过滤同列表（`project_id`、`session_id`、`unassigned`、`kind`）。`data` 为 JSON：`{"type":"asset","action":"hello"\|"new"\|"update"\|"delete"\|"clear","asset":{...}?}`；服务端按归属/类型过滤事件与重同步快照，广播滞后时先发 `clear` 再分块推送匹配的 `update` |
| GET | `/api/assets/{id}` | 单个资产节点及来源记录。`id` 须为无符号整数（否则 400）；可选 `project_id`、`session_id`、`unassigned` 归属范围，范围外与不存在同样返回 `404 asset not found` |
| GET | `/api/assets/providers/status` | 测绘平台 Key 配置状态：返回 `{providers:[{key,label,configured,config_error}]}`，固定包含 `fofa`、`quake`、`yingtu`、`shodan`、`fengniao`；不返回任何 Key 明文或长度细节 |
| GET | `/api/assets/export` | 导出资产。Query：`format=json\|csv`（默认 `json`，其他值 400）、`project_id`、`session_id`、`unassigned`、`kind`、`q`；`project_id`、`session_id`、`unassigned=true` 至少提供一个（否则 400）。JSON 返回附件 `assets-export-<ms>.json`，内容 `{ok, format:"json", exported_at, exported_at_iso, scope:{project_id,session_id,unassigned,kind}, total, assets}`；CSV 返回附件 `assets-export-<ms>.csv`，列为 `资产类型,标识值,来源,首次发现时间,最后确认时间`（RFC 4180 转义，UTC ISO-8601 时间） |

### 资产采集任务

启动类接口立即返回任务快照：`{id, status, progress:{done,total,percent,message}, domain, error, created_at, updated_at}`；`status` 为 `pending` / `running` / `completed` / `failed` / `cancelled`。尽调任务在需要选择企业时额外带 `candidates:[{name,entid}]`（`status="failed"`），一键全量收集任务额外带 `steps:[{name,label,status,round,started_at,finished_at,result_count,error,details}]`。

所有采集/查询/取消接口都必须提供 `project_id` 和/或 `session_id`（否则 400）：创建时 `project_id` 必须存在（400），`session_id` 必须格式合法（400），两者同时提供时会话必须属于该项目（否则 403）；只带 `session_id` 时会校验会话存在（400）并继承其所属项目。查询/取消时未知或越权任务返回 `404 task not found`。任务持久化在 `<session_dir>/asset_collect_tasks.json`（最多保留 200 条），服务重启后未完成任务标记为 `failed`，`error` 与 `progress.message` 为 `服务重启，任务中断`。采集速率由 `asset_rate_per_sec` / `OXSY_ASSET_RATE_PER_SEC` 决定，字典自动写入由 `auto_add_dictionary` 决定。

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/assets/collect/domain` | 启动域名收集任务。JSON 体 `{domain (必填, 纯域名), sources?: string[], status_probe?: bool=true, whois?: bool=true, project_id?, session_id?}`。返回任务快照；单任务测绘平台查询预算 100 次，用尽后任务失败并提示需用户确认 |
| GET | `/api/assets/collect/domain/{task_id}` | 查询域名收集任务快照。Query：`project_id` / `session_id` 归属校验（至少一个） |
| POST | `/api/assets/collect/domain/{task_id}/cancel` | 请求取消域名收集任务（同一归属校验）；返回任务快照，终态任务原样返回 |
| POST | `/api/assets/collect/full` | 一键全量收集。JSON 体 `{project_id (必填), targets?: string[], steps?: object, rate_per_sec?: number, concurrency?: int, timeout_ms?: int}`。`targets` 最多 1000 项（域名 / IP / CIDR），不传时使用项目授权范围（域名、单个 IP、CIDR）作为目标，无目标返回 400；`steps` 为各步骤开关（布尔，默认 true），可用短名 `sources` / `dictionary` / `brute` / `resolve` / `port_scan` / `certificate` / `js` 或对应全名 `source_query` / `dictionary_extraction` / `domain_brute` / `address_resolution` / `port_scan` / `certificate_query` / `js_endpoint_extraction`，未知键 400；`rate_per_sec` 可省略，省略时取 `asset_rate_per_sec` / `OXSY_ASSET_RATE_PER_SEC` 配置值；`concurrency` 1–32 默认 4；`timeout_ms` 1000–120000 默认 8000。返回带 `steps` 的任务快照；七个步骤依次为「来源查询、字典提取、域名爆破、地址解析、端口扫描、证书查询、JS 接口提取」，证书步骤发现新域名时最多再补充两轮来源/爆破/解析/扫描/证书查询 |
| GET | `/api/assets/collect/full/{task_id}` | 查询一键全量收集任务快照（含 `steps`）。Query：`project_id` / `session_id` 归属校验（该任务以 `project_id` 归属，通常传 `project_id`） |
| POST | `/api/assets/collect/full/{task_id}/cancel` | 请求取消一键全量收集任务；返回任务快照，终态任务原样返回（未开始步骤置为 `skipped`） |
| POST | `/api/assets/brute/domain` | 启动域名爆破任务。JSON 体 `{domain (必填), words?: string[] (≤200 项，每项 ≤200 字符), sources?: string[] (≤16 项，枚举 `roots`/`suffixes`/`permute`/`company`/`builtin`/`words`), status_probe?: bool=true, max_candidates?: int (1–5000，默认 300), project_id?, session_id?}`。返回任务快照 |
| GET | `/api/assets/brute/domain/{task_id}` | 查询域名爆破任务快照（`project_id` / `session_id` 归属校验，至少一个） |
| POST | `/api/assets/brute/domain/{task_id}/cancel` | 取消域名爆破任务；返回任务快照 |
| POST | `/api/assets/collide/host` | 启动 HOST 碰撞任务。JSON 体 `{targets (必填 string[]), hosts?: string[], ports?: int[] (1–65535，默认 80/443), paths?: string[] (默认 /、/admin、/login、/api), max_requests?: int (1–2000，默认 600), timeout_ms?: int (1000–120000，默认 8000), project_id?, session_id?}`。返回任务快照 |
| GET | `/api/assets/collide/host/{task_id}` | 查询 HOST 碰撞任务快照（`project_id` / `session_id` 归属校验，至少一个） |
| POST | `/api/assets/collide/host/{task_id}/cancel` | 取消 HOST 碰撞任务；返回任务快照 |
| POST | `/api/assets/scan/port` | 启动端口扫描任务（naabu）。JSON 体 `{mode (必填: import\|verify\|both), targets?: string[]\|string (≤1024 项；域名/IP/CIDR), ports?: string (如 "80,443,1000-2000"), max_hosts?: int (1–1024，默认 256), verify_out_of_scope?: bool=false, project_id?, session_id?}`。`verify_out_of_scope=true` 必须同时带请求头 `X-Asset-Confirm-Out-Of-Scope: true`（或 `1`），否则 400（该确认不能由模型/程序自行声明，每次启动都要重新确认）。返回任务快照；任务进度与取消复用 `GET/POST /api/assets/collect/domain/{task_id}[/cancel]`，无独立任务路径 |
| POST | `/api/assets/due-diligence` | 启动企业尽调任务。JSON 体 `{company (必填，中文企业名，≤100 字符且无控制字符), entid?: string (≤128 字符，仅 `[A-Za-z0-9._-]`), max_queries?: int (1–100，默认 50), project_id?, session_id?}`。凭证（`fengniao_key` 优先，未保存回退 `FN_API_KEY`）未配置时返回 400 且不创建任务；未传 `entid` 时接口最多等待 10 秒完成企业搜索再返回快照，多候选时快照 `status="failed"`、`error` 提示选择并附 `candidates`，用户选定后用 `entid` 重新启动；单任务查询预算默认 50 次 |
| GET | `/api/assets/due-diligence/tasks/{task_id}` | 查询尽调任务快照（`project_id` / `session_id` 归属校验，至少一个）；多候选任务快照含 `candidates` |
| POST | `/api/assets/due-diligence/tasks/{task_id}/cancel` | 取消尽调任务；返回任务快照 |
| GET | `/api/assets/due-diligence/{report_id}` | 读取尽调报告：`report_id` 可为报告 UUID 或数字资产 id；必须带 `project_id` / `session_id` / `unassigned=true` 之一（否则 400），范围外或不存在返回 `404 due diligence report not found`。返回报告 JSON，并补充 `ok:true`、`asset_id`、`project_id`、`session_id`、`markdown` |
| GET | `/api/assets/due-diligence/{report_id}/export` | 导出尽调报告 Markdown（同上的归属范围要求）。成功返回 `text/markdown; charset=utf-8` 附件 `due-diligence-<report_id>.md`；不存在/越权 404，报告缺少 Markdown 时 500 |

### 爆破字典

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/assets/dictionary` | 查询字典词条。Query：`scope`（`all` 默认 / `global` / `project`；`scope=project` 时 `project_id` 必填）、`project_id`（提供时必须为已知项目）、`q`（子串过滤）、`offset`（默认 0）、`limit`（默认 100，上限 1000）。返回 `{items, total, offset, limit}`，词条含 `word`、`count`、`first_seen`、`last_seen`、`scope`（`global`/`project`）、`sources:[{project_id?, channel, domain}]` |
| POST | `/api/assets/dictionary` | 手动添加词条。JSON 体 `{project_id?, words (string 或 string[]，必填)}`：字符串按 `,`、空格、换行、Tab、`;`、`；` 拆分，数组最多 2000 项；空词条 400；提供 `project_id` 写入项目字典（须为已知项目），否则写全局字典。返回 `{ok:true, added, updated, scope:"project"\|"global", project_id, total, items:[DictionaryEntry]}` |
| DELETE | `/api/assets/dictionary` | 删除词条。Query 或 JSON 体（body 可选）支持 `project_id`、`all`（布尔，必须提供 `project_id` 或 `all=true`，否则 400）、`word` / `words`（可选，仅删除指定词；不传则清空该范围）；返回 `{ok:true, deleted}`。`all=true` 时按指定词或清空全局及所有项目字典 |
| GET | `/api/assets/dictionary/extractions` | 查询字典提取记录。Query：`project_id`（可选，提供时校验项目存在）、`offset`（默认 0）、`limit`（默认 100，上限 1000）。返回 `{items, total, offset, limit}`；记录字段 `id`、`time`、`project_id`、`channel`、`root_domain`、`domains_processed`、`new_words`、`existing_words`、`auto_added`、`words:[{word, domains, is_new}]` |
| GET | `/api/assets/dictionary/export` | 导出字典为纯文本（每行一个词）。Query：`scope`（`all` 默认 / `global` / `project`；`scope=project` 时 `project_id` 必填）、`project_id`。返回 `text/plain; charset=utf-8` 附件，文件名分别为 `dictionary-global.txt`、`dictionary-project-<id>.txt` 或 `dictionary-all.txt` |

## 项目

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/projects` | 项目列表，返回 `{projects:[...]}`；每行含 `scope`、`session_count`、`vuln_count`、`traffic_count`、`env` 等字段 |
| POST | `/api/projects` | 创建项目：请求体 `{name, description?, color?, cwd?, scope?, env_enabled?}`。`scope` 可包含 `domains`、`exclude_domains`、`cidrs`、`ips`（**单个 IP 列表**）、`ports`、`allow_ip_direct`；`env_enabled` 为可选布尔值，控制是否为该项目启用容器环境（缺省/`true`/`false` 的行为见下文「项目容器环境」）。成功返回 200 `{ok:true, project}`，`project.env` 为项目环境状态对象 |
| GET | `/api/projects/{id}` | 项目详情（含 `scope`、`env` 等项目摘要字段） |
| PATCH | `/api/projects/{id}` | 更新项目 `name` / `description` / `color` / `cwd` / `scope`；`scope` 为 `null` 或空对象时清除，缺省不改；`cwd: null` 或空串重置为服务默认目录；不接受 `env_enabled`（仅创建时可指定）。成功返回 `{ok:true, project}`（含 `env`） |
| DELETE | `/api/projects/{id}` | 删除项目（force 转为未归属，purge 物理删除；`purge=true` 另外删除仅归属该项目的子 Agent 对话记录、无会话的后台命令记录与项目用量条目，响应 `data` 增加 `transcripts`/`tasks`/`usage` 计数，非 purge 时为 0）；同时尽力清理该项目的容器环境（容器、网络、iptables 规则与启用记录，清理失败只记日志不影响删除响应） |
| POST | `/api/projects/{id}/sessions` | 在项目下创建会话（mode 为 src 或 red_team） |

项目授权范围 `scope` 的字段：`domains`（域名 / Origin 字符串数组）、`exclude_domains`（排除域名，优先于 `domains`）、`cidrs`（IP/CIDR 数组）、`ips`（单个 IP 数组，与 CIDR 分开保存）、`ports`（端口数组）与 `allow_ip_direct`（是否允许裸 IP 直连，默认 false）。单 IP 字段 `ips` 也会同步写入资产库作为 `project_scope` 来源的 IP 资产，并作为一键全量收集的默认目标之一。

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

日志中心记录四类事件：`asset`（资产收集：来源查询、平台原始返回、字典提取、任务步骤与任务生命周期）、`pentest`（工具调用、授权范围拒绝、危险操作拦截、审批）、`model`（模型调用 Token 用量与耗时，不保存模型完整正文）、`system`（服务启停、后台任务、浏览器启动失败）。日志写入前自动遮盖请求头、敏感参数名（含五个平台 Key 字段名）、URL 查询参数与常见令牌（保留前 4 位 + `****`）。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/logs` | 查询列表。参数：`project_id`、`session_id`、`task_id`、`category`（`asset`/`pentest`/`model`/`system`）、`level`（`debug`/`info`/`warn`/`error`）、`event`、`q`（大小写不敏感匹配 `message` 与 `detail`）、`since`、`until`（毫秒时间戳，含边界）、`offset`、`limit`（默认 100，上限 1000）。返回 `{items, total, offset, limit, has_more}`，按时间倒序；每条记录含 `id`、`time`、`category`、`level`、`event`、`message`、`project_id`、`session_id`、`task_id`、`detail` |
| GET | `/api/logs/facets` | 返回 `{categories, levels, events}`；支持与列表相同的筛选参数 |
| GET | `/api/logs/export` | 按当前筛选条件导出 JSONL 文件流（`Content-Type: application/x-ndjson; charset=utf-8`，`Content-Disposition: attachment; filename="logs-YYYY-MM-DD-HHMMSS.jsonl"`），导出前再次遮盖敏感信息 |
| DELETE | `/api/logs` | 清空日志：必须带 `project_id`、`session_id` 或 `all=true`（否则 `400`）；`all=true` 不能与项目/会话同用；返回 `{ok, deleted}` |
| GET | `/api/logs/stream` | SSE 实时流，支持与列表相同的筛选参数；`data` 为 JSON：首帧 `{"type":"hello"}`，新日志 `{"type":"log","record":{...}}`，清空 `{"type":"clear"}` |

归属规则：`project_id` 必须存在（否则 `400`）；`session_id` 格式必须合法（否则 `400`）；同时提供时会话必须属于该项目（否则 `403`）。按项目/会话查询严格隔离，不会返回其他项目的日志。不带项目/会话范围时只返回系统类日志、未归属日志以及属于当前存在项目的日志（已删除项目的孤立日志不返回）。

存储：`<OXSY_HOME>/logs/<category>-YYYY-MM-DD.jsonl`（JSONL，按类别与 UTC 日期分文件），内存保留最近 2000 条供实时读取；写入异步非阻塞，失败只写服务日志。默认保留 30 天（`log_retention_days`），服务启动时清理一次，之后每 6 小时清理一次；启动时清理不覆盖内存中仍在使用的记录。
