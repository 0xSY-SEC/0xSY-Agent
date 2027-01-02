# 变更记录

本文件记录项目的重要变更，按日期倒序排列。来源为开发设计文档各批次记录与 README 的 Roadmap。

## 2027-01-01

- ULab OpenVPN 题目支持：`scripts/ulab_dispatch.py` 新增 `WindowsOpenVpnSession` 与 `--vpn-backend {windows,wsl}`（默认 `windows`），自动下载 getovpn 配置到 Windows 临时隔离目录（不打印/不入 journal）、调用预装 Windows OpenVPN GUI 连接、解析 PUSH_REPLY 路由过滤真正经 VPN 可达的 target_addresses 后创建项目/会话派发 SRC Agent，结束/失败时通过 GUI 命令/management SIGTERM 断开、删除配置并擦除私钥；保留 WSL OpenVPN 作为可选后端。实测 #22 简单越权漏洞之ID越权经 Windows OpenVPN 以 SRC 模式解出（`Accepted` +10，`released=true`）。
- SRC 模式写请求策略调整：移除 `traffic_replay` 在 SRC 模式下对 `PUT/PATCH/DELETE/POST` 的硬拒绝（单次与 `batch` 均放行），改由远程写操作风险闸门审批确认；SRC SQL 注入深度守卫保持硬拒绝，`bash`/`browser` 写动作仍走 SRC 红线确认。`scripts/ulab_dispatch.py` 派发默认模式改为 `src`，并在旧环境已释放（存在 `delete_request_id`）时自动开启新的幂等创建链路。
- 接入无境·U Lab 靶场（`scripts/ulab_dispatch.py`）：从受限本地 Key 文件（默认 `~/.ulab_key`，不写入仓库/日志）读取账号级 API Key，支持题目列表/详情/报价、按官方契约创建环境（持久化稳定 `Idempotency-Key` + journal）、轮询 `state` 租约与连接信息、根据 `connection` 自动生成 0xSY-Agent 项目 Scope（domains/ips/cidrs/ports）、创建会话派发平台 Agent 解题、自动处理审批卡片、解析真实 Flag 后提交判题并以 `expected_create_request_id` 校验安全回收环境。首题实测 ULab #154「SSRF初学专题一：入门基础」（1 积分）：自动建项目与红队会话，平台 Agent 自主找到 Flag，判题 `is_correct=true / judge_source=gc26 / Accepted`，环境 `released=true`。
- SRC 模式 SQL 注入深度守卫（`src/tools/sql_guard.rs` + `traffic_replay` / `bash` / `browser` / `web_fetch` 权限钩子）：SRC 下允许证明性 PoC（单引号报错、布尔 `AND 1=1/1=2`、`ORDER BY` 列数、字面量 `UNION SELECT 1,2,3`、≤5s 的 `SLEEP/pg_sleep/WAITFOR DELAY`），硬拒绝深入利用（`information_schema`/`sqlite_master`/`pg_catalog` 等元数据、`UNION SELECT ... FROM` 真实表、`group_concat` 等聚合导出、`LOAD_FILE`/`INTO OUTFILE`/`xp_cmdshell`/`COPY ... PROGRAM` 等文件与命令执行、堆叠 `DROP/DELETE/UPDATE/INSERT/ALTER`、>5s 延时/BENCHMARK、`sqlmap --dump/--dbs/--tables/--os-shell/--file-read` 等深入导出参数）；输入做 URL 百分号解码、大小写归一、`/**/` 注释折叠、base64 body 解码；红队模式不受该 SRC 守卫限制。在新增 `/vul/sqli` 回显接口的 8788 靶场实测 9 步：4 个证明请求全部放行并到达靶场，5 个深入/自动化请求全部在发出前被硬拒绝（靶场日志确认只收到证明请求）。Agent Rust 1976 lib + 6 bin（新增守卫单测）全绿。
- 权限模式体验修复与 Vulinbox 实测：对话页输入框底部新增两个独立控件：**权限模式选择**（全部放行 / 标准 / 自动编辑 / 仅规划 / 不询问，只管普通工具审批）与**危险拦截**（开关 + 拦截级别，单独管理删除/覆盖/SQL/PUT/PATCH/DELETE/POST 重放等危险操作），均通过 `PUT /api/config` 即时热更新、无需进设置页；`/api/meta` 与前端 `Meta` 暴露 `risk_gate` 快照。`bypassPermissions`（默认）跳过普通工具级 `Ask`（browser evaluate_js / Skill allowed-tools / MCP 等），但**恢复并保留危险操作拦截闸门**：删除、覆盖、SQL 与非安全方法重放（PUT/PATCH/DELETE/POST 等）在包括 bypass 在内的所有非 plan/dontAsk 模式下都会弹审批卡片；`risk_gate.enabled=false` 可整体关闭闸门（deny 规则、硬拒绝与 SRC 红线仍生效）。修复 `/projects?project=` 首屏 React #418 hydration 不一致（`focusProjectId` 挂载后再读 URL）。用 Vulinbox（127.0.0.1:8787）实测：红队（含权限修复后的补测）与 SRC 均已跑完，项目累计 20 条漏洞记录、163 条流量、路径图 17 个端点与拓扑/黑板数据；全量路由 Playwright 巡检 0 pageerror / 0 console error / 0 横向溢出，对话页计划、子 Agent 弹层、流量面板、路径图、黑板、文件面板与权限/风险拦截控件正常。测试：Agent Rust 1972 lib + 6 bin、前端 70 项全绿。
- 指挥与分级委派修复批次（审查跟进）：① `commander` 会话元数据贯穿 `GET /api/sessions`、`GET /api/sessions/{id}`、搜索响应与前端 `SessionSummary`/`SessionDetail`/`normalizeSession`/`getSession`/`searchSessions`；`/commander` 侧栏/搜索只列指挥会话、`/chat` 只列普通会话，跨路由打开会话按真实模式自动重定向；指挥空态无效建议改为“读取 0xSY Recon 项目 Scope 与资产概览”；删除已废弃的表单版 `/api/commander/recon/*` 代理（`src/web/commander_api.rs`）与前端 Commander Recon 封装。② 指挥主控硬工具白名单 `COMMANDER_MAIN_TOOL_NAMES`（`recon_platform`/`agent`/`task_output`/`task_stop`/`send_message`/`update_plan`/`update_topology`/`blackboard`/`coverage`/`structured_output`）：`agent_loop` 同时做请求工具可见性过滤与执行前拒绝（含并发批次与 structured_output 分支），派生子 Agent 仍继承完整工具池；`recon_platform` 增加基于 `ctx.scope()` 的 fail-closed Scope 校验（Recon 项目 scope 必须完全落入会话 Scope，`list_projects` 过滤、强制 `list_tasks` 带 `project_id`、任务归属缺失/越界拒绝、dispatch/assets/sites/summary 前置校验）。③ 红队/SRC 主 Agent 从“只派发不执行”改为分级委派：主 Agent 直接处理 1–3 个工具调用的小任务/快速核验、SRC 初始侦察与 1–4 条小批路径（直接 `traffic_annotate` + `coverage mark`），仅并行、批量、长耗时、上下文重或 5–10 条以上批次派发子 Agent；`AGENT_DESCRIPTION` 与 `coverage` 返回提示同步，单次短 worker 可用 `run_in_background:false`；coordinator 严格只调度模式保持不变。测试：Agent Rust 1970 lib + 6 bin 全绿，前端 70 项全绿；Recon Rust 211 lib + 3 bin 全绿（空间搜索固定分页 size 修复 FOFA/Quake 末页偏移回退/漏行，任务内跳过已失效/配额耗尽 Key）；已重建 `web/out` 与双端 release 二进制并重启 18080/18090，Playwright 验证指挥页面精简、跨路由重定向与 `/chat` 回归正常。
- 新增主控 Agent「指挥」与资产平台工具 `recon_platform`（第 26 个内置工具）：`src/tools/recon_platform.rs` 通过 `recon_base_url` 接入 0xSY Recon，支持 `list_projects`/`project_scope`/`dispatch_task`/`list_tasks`/`get_task`/`wait_task`/`cancel_task`/`list_assets`/`asset_summary`/`list_sites`（复用 Recon 客户端 SSRF 防护；Recon 侧 Scope 硬门继续生效）；内置子 Agent `指挥`（主控，白名单 `recon_platform`/`blackboard`/`update_topology`/`read`/`glob`/`grep`，50 轮，默认后台）负责查项目 Scope、下发收集任务、等待并拉取资产数据、写入黑板/拓扑并汇报；`/api/meta`、Agents 页面、README 与内置工具参考同步。测试基线 Agent Rust 1955 lib + 6 bin、前端 65 项全绿；已重建 `web/out` 并部署重启 18080。
- 独立「指挥」主控路由 `/commander` 重做为**对话式**（复用 `ChatPage`，`web/src/components/pages/commander-page.tsx` 表单页移除）：侧边栏「指挥」进入即是对指挥的对话界面（顶栏「指挥」徽标、指挥专用空态与建议指令、标题「指挥 · 0xSY Agent」）。会话元数据新增 `commander` 标记（`POST /api/projects/{id}/sessions`/`POST /api/sessions` 接受 `commander: true`，默认标题「指挥 · 新任务」）；主 Agent 在该会话中注入「指挥模式」主控提示词（`src/prompts/commander.rs`），通过对话直接使用 `recon_platform` 对接 0xSY Recon 下发/跟踪/拉取资产收集任务，并用 `agent` 派发渗透子 Agent、汇总回报；侧边栏新建对话/会话链接在 `/commander` 下保持本路由。保留 `/api/commander/recon/*` 代理接口；Rust 1957 lib + 6 bin、前端 65 项全绿，`web/out` 与二进制已重建部署（已用 Playwright 验证页面标题/空态/0 console error，并验证 commander 会话创建与删除）。
- 全量 BUG 修复批次（0xSY-Agent + 0xSY-Recon，依据 BUG文档.md 82 条）：Agent 侧修复核心循环/Provider/子 Agent 恢复、工具与权限闸门、浏览器/项目环境/搜索/抓包/MCP/Sitemap、Web API 与状态层、前端 SSE/设置/Recon 同步；Recon 侧修复空间搜索 Scope 门禁、采集器 panic 与边界、字典/聚合/任务调度/日志脱敏/SSE/Host-Origin 守卫、前端证书/字典/筛选/刷新等；修复跨平台 Recon 同步域名语义、DNS 固定、IP 分类与错误契约。新增/更新单测后基线：Agent Rust 1952 lib + 6 bin、web 65 项；Recon Rust 202 lib + 3 bin、web 64 项全绿；已重建 `web/out`、部署新二进制并重启 18080/18090，完成 4 路只读 Playwright 前端验收（含 Recon 详情页 hydration 与 404 冗余请求修复）。

## 2026-12-31

- 0xSY Recon 同步接入（REGU-30/31，后端 `src/recon.rs` / `src/web/recon_api.rs` / `src/config.rs` / `src/web/config_api.rs` 与前端项目页）：新增 `GET /api/recon/projects` 与 `POST /api/projects/{id}/recon-sync`，代理 Recon 项目列表、scope 与分页资产（2000 条/页、50 页上限）并按 `merge` / `replace` 同步项目 `domains` / `ips` / `cidrs`；配置项 `recon_base_url`（默认 `http://127.0.0.1:18090`，`OXSY_RECON_URL` 覆盖）加入 `/api/config` 白名单并热更新；前端项目设置新增 Recon 同步对话框与 `recon_base_url` 设置项。
- Recon 同步后端安全与健壮性修复（REGU-43，`src/recon.rs` / `src/web/recon_api.rs` / `src/projects.rs` / `src/config.rs` / `src/web/config_api.rs`）：空 `replace`（结果 `domains`/`ips`/`cidrs` 全空且未显式 `allow_empty_scope:true`）返回 409 且不改项目，保护授权范围硬门；新增 `ProjectStore::modify_project` 把「读取当前 scope → 合并校验 → 持久化」与 `PATCH /api/projects/{id}` 放进同一写锁临界区，修复并发 merge / 手工编辑丢更新；`recon_base_url` 拒绝任意用户名/密码凭据（含空用户名 + 密码）且 `GET /api/config` 不回显凭据；Recon base URL 允许 loopback 与 RFC1918/ULA 内网，阻断链路本地/云元数据/未指定/多播地址及 `metadata.google.internal`/`metadata` 主机名，并在配置校验与每次 Recon 请求前双重校验；上游非 2xx/解析失败/超限只返回固定文案不回显正文，单次响应上限 8 MiB，单次同步整体 deadline 60s（剩余时间传给各请求）；`include_assets` 缺省改为 `false`，显式 `true` 时按 `counts.by_kind` 仅分页拉取 `domain`/`subdomain`/`ip`，资产 IP 始终排除 loopback/link-local/元数据/未指定/多播，RFC1918/ULA 需 `include_private_ips=true` 才纳入，返回 `ip_counts`；`skipped_invalid` 截断为前 200 条并新增真实总数 `skipped_invalid_total`，超出字段条数上限的合法条目单独进入 `over_limit`（按 `{field,count}` 聚合）；`HttpReconClient::new()` 改为 `Result` fail-fast。同步更新 API 参考、配置参考、README 与单测；`cargo test --lib --bins --offline` 1895 lib + 6 bin 全绿、0 warning。
- Recon 同步前端与静态产物修复（REGU-44，`web/`）：① `web/out` 静态包全量纳入 Git 跟踪并重建（移除 `web/.gitignore` 对 `out/` 的忽略，新增 `npm run check:web-out` 校验 HTML 引用的 `/_next/static/*` 资源与 `web/src/app` 静态路由页面完整性）；② Recon 同步对话框对接后端新契约：`skipped_invalid` 对象 `{field, value, reason}`（兼容旧字符串）、`skipped_invalid_total` 截断提示「共 N 条，仅展示前 M 条」、`over_limit` 超限区域、`ip_counts` 公网 / 私网已排除 / 不安全地址已排除统计；③ `include_assets` 默认改为 false，开启后展示资产并入警告与默认关闭的 `include_private_ips` 私网开关；④ `recon_base_url` 校验对齐后端（拒绝凭据 / authority 含 `@`、原始输入空白或控制字符、`?`/`#`），尾随 `/` 不再标脏或提交，收紧 `recon_base_url` 后端错误映射，409 空替换直接展示后端文案，仅 `runtime_updated === false` 时提示重启且热更新字段不触发；⑤ Recon 同步替换 Scope 时重置 Scope 输入框本地草稿与错误；补充前端单测。
- 移除资产收集模块（后端 `src/assets`、7 个内置资产工具 `asset_query` / `domain_collect` / `company_query` / `domain_brute` / `host_collide` / `port_scan` / `due_diligence`、`/api/assets*` 接口、测绘平台 Key 设置与资产日志类别；前端 `/assets` 页面、组件、设置与日志类别；删除 `docs/plans/` 下 3 份相关施工方案文档）——资产收集后续另起项目。
- 移除过时的 BUG文档.md 并清理仓库内引用。
- 子 Agent 历史还原修复（`src/context/compact.rs`、`src/web/api.rs`、`src/agents/runtime.rs`）：microcompact 清理旧 `agent` 工具结果时保留列首身份 trailer（`agentId` / `<usage>` / worktree 路径与分支），报告正文仍清空、重复清理幂等，非 `agent` 工具结果与缩进报告行不会保留伪造身份；`GET /api/agents/{id}/transcript` 为无归属元数据的旧记录（及仅项目归属记录）增加安全回退——仅当请求会话自身持久化主记录中存在配对的 `agent` tool_result 且列首 `agentId` 精确匹配时放行，显式归属元数据与跨项目/跨会话仍严格校验。
- 路径图跨域端点按真实 origin 分站（REGU-10，`src/sitemap/index.rs`）：端点（JS 提取与真实请求）一律按 `resolved_origin` / 请求 origin 归属真实 origin 站点，不再挂在页面站点下；`cross_origin` 字段保留但对已归属自身站点的端点为 `false`；端点详情仍保留来源 JS 与代码片段，跨站端点落到目标站点时继承来源页面站点的项目/会话归属。脚本节点仍挂在页面站点下（保留 `third_party`/`hide_third_party` 语义），脚本归属按时间修正为：同 tab 且不晚于脚本的 Document → 脚本自身 origin（若在本实例/会话作为 Document 访问过）→ 实例在脚本之前的最近 Document → 脚本自身 origin（无 tab、自身 origin 未作为 Document 采集且同实例访问过多个站点时仍有回退歧义，见设计文档 §16.2）。旧快照加载时 `normalize_endpoint_sites` 自动把旧版混在页面站点里的跨域端点迁到真实 origin 站点并继承项目/会话归属，幂等。新增/更新单测覆盖跨站脚本与端点隔离、乱序回填脚本归属、跨站端点重提取/清理/项目作用域与旧快照迁移；`cargo test --lib --bins --offline` 2088 lib + 6 bin 通过。同步 `docs/plans/路线图方案.md`、`docs/design/06-浏览器与流量.md`。

## 2026-12-29

- 危险操作拦截闸门（新功能，`src/tools/risk.rs` 新增 + `src/permissions.rs` / `src/tools/contract.rs`）：权限判定顺序在 SRC 红线之后、`bypassPermissions` 与 allow 规则之前插入「危险操作闸门」（第 2c 步），`Tool::risk_assessment` 默认返回无风险、不改 `builtin.rs` 顺序；bash 命令按 `;`/`&&`/`||`/`|` 分段并剥离 `sudo`/`env`/`bash -c`/`eval` 等包装后分类——删除、移动/覆盖、磁盘/系统、远程破坏、SQL `DROP`/`TRUNCATE`/无 WHERE 的 `DELETE`/`UPDATE` 为高，工作目录内删除/移动、`cp`/`>` 覆盖已有文件、`git clean -f`/`reset --hard`/`push --force`、`chmod -R`、服务停止、`sed -i` 为中，无法静态判断的命令（`python -c`、`base64 -d | sh`、脚本文件、`$(...)`）按需确认处理；`memory delete`、`update_topology clear`/`remove_nodes`/`remove_edges`、`write`/`edit` 覆盖已有文件、`traffic_replay` 非安全方法、MCP `destructiveHint` 一并接入。默认 `bypassPermissions` 下也会弹出确认卡片，`allow` 规则与 Skill `allowed-tools` 不能跳过，Plan 拒绝、`dontAsk` 拒绝、deny 规则最优先；「本会话允许」按「级别 + 类别 + 目标」记忆。配置 `risk_gate`（`enabled` / `level` / `exempt_paths`）与环境变量 `OXSY_RISK_GATE`、`OXSY_RISK_GATE_LEVEL`、`OXSY_RISK_GATE_EXEMPT_PATHS`，本次无设置页界面。
- 危险操作闸门「凡删除必弹窗」收紧（`src/tools/risk.rs`、`src/permissions.rs`）：`RiskHit::prompts` 让 `delete` 类别在任何 `risk_gate.level`（含 `high`）下恒弹窗，`exempt_paths` 仅豁免移动/覆盖、不再豁免删除；识别器补齐 `shred`/`srm`/`wipe`/`trash-put`/`rmtrash`/`ri`/`gio trash|remove`、`git rm`/`git tag -d`（`git clean -f` 支持 `-df`/`-xdf` 并排除 `-n`/`-i`）、`git branch -d|-D`/`stash drop|clear` 归删除类，PowerShell `del`/`erase`/`rd`/`rmdir` 别名，SQL `DELETE`（带 WHERE 也拦），以及内联解释器代码（`python -c`/`node -e`/`perl -e`/`ruby -e`/`php -r`/`lua -e`）、`awk system()` 与 `$(...)`/反引号命令替换体中可见的删除 API / shell 删除调用（`echo $(rm -rf x)` 等不再只报 `Uncertain`）。README、API 参考、配置参考与设计文档 §16.47 同步。
- bash 去掉代理环境变量绕过授权范围改为硬拒绝（`src/scope.rs::check_bash_proxy_strip`）：Scope 强制时 `unset HTTP_PROXY` 系列、`env -u <proxy>`、`env -i`（后随命令）、`export -n <proxy>` 直接返回 scope 错误而不进入审批，`bash` 工具与普通命令同规则；README 与 API 参考如实写明 bash 下的 Scope 为尽力而为、无操作系统级网络隔离。
- 「本会话允许」对 bash 的网络命令按「命令 + HTTP 方法 + 目标主机」记忆（`network_command_key`）：`curl -X DELETE …`、换目标主机、`-d`/`--post-data` 等写方法不再被同主机同方法的先前放行覆盖；键不含路径/查询/请求头/凭据；非网络命令保持原有 `bash:git status` 形式。
- 技能内嵌 shell 与 `bash` 工具对齐（`src/skills/expansion.rs::run_embedded_shell_with_args`）：`` !`<command>` `` 执行前先过 `check_bash_command`；Scope 强制而本地代理启动失败时返回错误，不再无代理执行。
- 对话页事件流状态同步修复（`web/src/hooks/use-session-events.ts`、`components/chat/use-chat-session-stream.ts`、`use-chat-send.ts`、`lib/stream.ts`）：① 后端重启（`hello.epoch` 变化）或任意 `hello.reset` 后先拉会话快照对齐再重放，重启后该会话无新事件时界面不再停留在旧的「运行中」工具、子智能体与确认卡片；② 服务端 `running` 为权威——重连快照为 `running:false` 时无条件纠正本地运行态，`done` 丢失后停止键不再常亮、自动续跑不再被永久抑制（排除本地 POST 在途与对齐期间新到的 `run_start`）；③ `POST /messages` 返回 `accepted:"started"` 即本地标记运行中，发送后到 `run_start` 之间的第二条消息判为「排队」而非再次「发送」；④ 对齐时给快照末尾属于当前 turn 的全部助手文本块打标（`文本 A → 思考 → 文本 B`），重连后到达的 `assistant_message` 全文不再造成文本 A 重复；⑤ 对齐缓冲溢出时保留 `permission_request` / `permission_resolved` / `run_start` / `done` / `error` 并保证其不被去重丢弃，连续溢出后必要时追加一次快照对齐。`use-session-events` 的协议逻辑抽为无 React 依赖的 `createSessionEventStream` 以便单测；新增 `web/tests/`（`cd web && npm test`，Node 原生 `node:test`，零新增依赖）覆盖重启对齐、溢出保留关键事件、对齐文本去重与排队气泡状态，共 8 项通过。
- 子智能体列表弹窗核对与修复（`web/src/components/chat/subagent-bar.tsx`）：① 类型名不再被 `max-w-28` 硬截断（改为 `max-w-40` + 让位标题，`title` 保留完整文本）；② 每行状态图标旁显式渲染状态文字（运行中/已完成/失败/已终止/状态未知），不再出现「空心圆 + —」看不懂的状态列；③ 运行中的子智能体置顶（沿用上一轮 `groupSubagentEntries` 分组）；④ 弹窗底部不再裁掉半行：滚动区高度改为「整数行」或「整数行 + 完整『后台命令』区」二者取高，用 `offsetTop` 布局量而非 `getBoundingClientRect`（Radix 打开动画会缩放 portal 导致测量漂移）。真实会话核对发现：上下文压缩后旧 `tool_result` 被替换为 `[Old tool result content cleared]`，`agentId` 丢失导致 `buildSubagentEntries` 无法把 `<task-notification>` 配对回 agent 条目，18 条里 13 条落到 `unknown`——该根因在 `web/src/lib/subagent.ts` + 后端压缩策略，本轮未改，见报告。
- 流程视图（鱼骨/流程树）可读性（`web/src/components/sitemap/topology-flow-diagram.tsx`）：站点卡宽度随链内最长站点名自适应（240–360px，8px 栅格），`DC.de1ay.com (10.10.10.10)` 等长名称完整显示，LR/TB 共用链宽保证主轴笔直；「适配视图」仍可缩到 0.35 全览，但视口尺寸变化触发的自动重适配不低于可读下限 0.75，超出部分滚动，卡片文字不再默认缩到一半。
- 路径图浮窗 Esc 分层关闭（`web/src/components/sitemap/sitemap-workbench.tsx`）：浮窗内按 Esc 先关闭最内层（节点详情对话框 / 边图例弹层），无内层可关时才关闭浮窗；树节点与画布的 `aria-expanded` 展开态不算内层，不会导致浮窗关不掉。
- 漏洞与流量单条接口归属校验：`PATCH`/`DELETE /api/vulns/{id}` 改为**必须**带 `project_id` 或 `session_id`（或 `unassigned=true`，缺少返回 `400`）并校验记录属于该范围，不匹配时与不存在同样返回 `404 vuln record not found`（与 `/api/sitemap/detail` 一致，不再返回会暴露记录存在的 `403`）；`GET /api/vulns/{id}`、`GET /api/traffic/{id}`、`GET /api/traffic/{id}/export` 增加可选归属范围，指定后不匹配返回 `404`。前端漏洞页修改/删除按记录自身所属项目/会话带范围，流量详情与单条导出按条目自身归属带范围。
- 漏洞实时流按项目过滤：`/api/vulns/stream` 新增 `project_id`/`session_id`/`unassigned` 过滤，`hello` 计数、实时 `new`/`update` 与重同步快照均在服务端过滤（与 `/api/traffic/stream` 对齐），其它项目记录的地址、参数、PoC、备注不再推送到订阅者；前端漏洞页与流量页的漏洞订阅按当前项目范围连接。
- 漏洞实时流追赶失败修复：广播 Lagged 后先丢弃积压事件，再以 `clear` + 逐条 `update` 重同步匹配快照，推送期间持续排空广播环并对有界输出通道施加背压，慢客户端或大库不会再反复 Lagged 并循环重发全库。
- 子 Agent 对话记录归属与级联删除：`<agent_id>.json` 元数据新增 `session_id`/`project_id`；`GET /api/agents/{agent_id}/transcript` 必须带调用方 `session_id` 和/或 `project_id` 并校验归属（缺参数 400，归属不符/缺失统一 404）；无归属信息的旧记录视为归属默认项目：带默认项目 `project_id` 可读，带其他项目或仅带 `session_id` 仍 404；`DELETE /api/sessions/{id}` 级联删除该会话拥有的对话记录（`.jsonl/.json/.log`）、该会话的后台命令清单与日志、用量账本条目（新增 `UsageStore::remove_session` / `remove_project`）；`DELETE /api/projects/{id}?purge=true` 另外删除仅归属该项目的对话记录、无会话的后台命令记录与项目用量条目（响应 `data` 新增 `transcripts`/`tasks`/`usage` 计数），purge 默认项目时同时删除无归属的旧对话记录，非 purge 保留。
- 会话级 Scope 收窄：`apply_session_scope` 由「会话 scope 替换项目 scope」改为「只能在项目 scope 范围内收窄」（空对象不再关闭门禁；`allow_ip_direct`/端口/domain/CIDR 任一可能放宽即回退到项目 scope）；当前无写入会话级 scope 的 HTTP 路径，属防回归修正。
- 全量 BUG 收口：2026-12-28 审查批次的 P0/P1/P2/UI/P3 条目（BUG-01 ~ BUG-70、UI-1 ~ UI-6 与文档不符项）全部修复并验证，按「只记录当前仍然存在」原则从 `BUG文档.md` 移出，文档改为当前无已知 BUG 的状态说明与基线记录。
- 上下文窗口与压缩：移除 ZCode 内置规则 `.*` 兜底（未知模型不再伪造 1M 窗口，回落固定 `auto_compact_threshold_tokens`）；400 context overflow 本地截断重试（最多 3 次，`is_context_overflow_error`）；窗口 < 32k 禁用 autocompact 只留本地截断；压缩前原文归档为 `<session_id>.precompact-<ts>.jsonl` 并在摘要中给出归档路径；保留段从最新真实 user 消息起；压缩后估算补 system prompt 与工具 schema 开销；`request_messages` 的前置 user-context meta 由 provider 归一化移至尾部并与末条 user 消息合并；`run_web` 运行期经 `effective_model_limits_for` 合成目录/配置模型/备用模型链/Agent 定义模型的 limits（settings `model_limits` 优先，`PUT /api/config` 可清除覆盖）。
- 安全加固：浏览器 Scope 硬门下推 sidecar（`start.scope` / `set_policy` 携带 `ScopePolicy`，Python 等价匹配 + CDP `Fetch` 请求级拦截覆盖子导航/新标签/重定向/表单/iframe，Rust 复核回显 URL 与截图结果）；`web_fetch` 浏览器兜底接 Scope 并复核最终 URL；SRC 非破坏红线经 `Tool::src_redline` 进入权限决策（在 `bypassPermissions`/allow 规则之前：bash 写型命令与 browser 写动作 `Ask`，`traffic_replay` 非 GET/HEAD/OPTIONS 硬拒绝）；跨项目/跨会话归属闭环（`entry_accessible` 统一 traffic_query/get/annotate/replay 注解/`js_analyze`，manual traffic id 含 `project_id`，漏洞 `project_id` 不可变，replay annotate 校验原条目归属，coverage 禁止非领取者降级）；`js_analyze` 统一 `ctx.scope()` 且并发安全改为 false；`DELETE /api/traffic` 要求显式范围参数；`skill` inline `allowed-tools` 仅作用于当前 run；凭据掩码按长度分档脱敏（≤8 全遮，9–12/13–16/>16 分别保留 2/3/4 位）。
- 审批与事件流：同步 `decide()`/异步 `decide_async` 按 `request.session_key` 查会话白名单；`session_allows` 有界 LRU + 摘要/键脱敏与 bash 粗粒度键；待审批可通过 `GET /api/sessions/{id}`（`pending_approvals`）与新增 `GET /api/sessions/{id}/approvals` 恢复；控制面事件（`publish_control`）优先于流式 delta 保留，delta 缺口不触发 `hello.reset`；自动续跑次数上限（连续 16 次）与合成消息不触发续跑；子 Agent 续跑共享轮数预算；报告包装统一（同步/异步 `agent` 与 `task_output` 共用 `wrap_subagent_report`）+ `<task-notification>` XML 转义 + `[PARTIAL OUTPUT]` 缩进。
- 接口新增/变更：新增 `POST/PATCH/DELETE /api/mcp/servers` 与 `GET /api/mcp/servers/{name}`（MCP 服务器表单 CRUD）；新增 `GET /api/sessions/{id}/topology`（轻量拓扑读取，不加载 transcript）；`GET /api/sessions/{id}` 增加 `pending_approvals`、`corrupt`/`transcript_corrupt`/`warning`；会话级 `model` 覆盖持久化到 `SessionMeta`（切回全局默认即清除）；`/api/tasks` 行补齐 `agent_type`/`model`/`pid`/`elapsed_ms`；`/api/traffic/stream` 服务端支持 `project_id`/`owner`/`unassigned`/`source` 等过滤与分片重同步；`/api/sitemap/detail` 校验 project/session 归属，`children`/`tree` 支持 `limit=0` 仅返回分页元数据；站点地图 SSE 监听客户端断开；工具结果落盘改为会话目录 `<session_dir>/tool-results/<session_id>/` 并在删除会话时清理 + TTL 扫除。
- 前端设计系统与结构：`globals.css` 新增结构化设计变量（`--size-icon(-md/-lg/-xl)` 16/24/32/40、`--size-control(-xs/-sm/-lg)` 24/32/40/48、`--size-avatar-*`、`--space-1..16`、`--radius-inline/control/nested/card/overlay` 4/8/12/16/24、`.icon-first-line`）；`components/ui/` 与全部业务组件按尺寸/间距/圆角/对齐规则归位，不新增渐变/玻璃/模糊/3D/装饰性阴影；`chat-page.tsx` 从 3606 行拆分为 `hooks/use-chat-*.ts` 与 `components/chat/` 子组件（1118 行）；修复 `app-store` 并发刷新误报后端不可达。
- 前端修复与体验：`model_anomaly_warning` 事件展示、删除会话二次确认、settings 跨字段校验、损坏 transcript 警告条、待审批卡片刷新恢复、`user_message` 图片、`output_schema` 徽标与清除、`/traffic/?entry=` 深链保留、拓扑画布节点/详情键盘可达与方向位置记忆、拓扑共享会话 SSE + 轻量接口、`use-chat-traffic` 按需订阅、`resetBuffer` 上限、附件错误恢复、用量 KPI 卡片与任务表字段展示、列表页错误态与重试、拓扑术语/对比度/表头/单色 Chip 等。
- 测试基线（2026-12-29）：Rust `cargo test --lib --bins --offline` **1620 lib + 6 bin = 1626 全绿**；Python sidecar 单元测试 **92 通过**；前端 `tsc --noEmit` 通过、`biome check .` 0 error / 2 个既有 warning（`web-auth.ts` `useOptionalChain`）；`cargo clippy` 因 WSL 工具链未安装 clippy 组件未执行。
- 浏览器 sidecar 请求拦截收口（`browser/oxsy_browser/traffic.py` / `server.py`）：`set_policy` 改为异步并对所有已打开页面会话补发/确认 CDP `Fetch.enable`（覆盖 `start` 时无策略或此前启用失败的标签页；改回非强制策略时静默对称、不 disable）；`Fetch.enable` 按会话重试 3 次，仍失败记入未保护集合并**失败即关闭**——`set_policy` 返回 JSON-RPC 错误、`start` 在强制策略下直接失败、之后会触发请求的 `act` 动作被拒绝并给出明确错误（`get_state`/`tabs`/`screenshot`/`wait` 只读动作与人机接管通道不受影响）；新增 `InterceptionError` 与 4 个单元测试。

## 2026-12-28

- 对话页 AI 输出前端参考 Alma（`yetone/alma`）风格重做（零新增 npm 依赖）：助手正文无头像通栏阅读排版、用户柔和灰气泡（圆角 `24px 4px 24px 24px`）与仅本地新发送的 floatIn/sheen 入场、跨轮按消息分组的工具活动轨（自然语言摘要行 + 细竖轨单行动词/宾语工具行 + Bash `$` 详情 / Edit 行级 diff）、思考面板流光与延迟 1s 平滑收起、纯 TS 4 色低饱和代码高亮、流式平滑吐字与词级 320ms 渐显、LoadingOrb 3D 点阵球指示器、运行中 Composer 流光弧、居中圆形回到底部按钮；支持 `prefers-reduced-motion` 降级（详见 `docs/design/05-Web控制台与API.md`）。
- 浏览器外部 `cdp_url` discovery 加固（借鉴 Bloodwright 的外部 CDP 校验思路）：`/json/version` 禁止跟随重定向、响应上限 64 KiB；校验 `webSocketDebuggerUrl` 语法、同源 authority 一致性与 `https`→`wss` 约束；新增 `browser/test_cdp_discovery_unit.py`。
- 完成 Bloodwright 与现有 browser-use 0.13.14 sidecar 的对比评估：Bloodwright 为 pre-alpha Playwright 启动器/薄封装，缺少被动 HTTP/WS 抓包、多 Agent 标签隔离与 stale 保护、人机接管投屏、Scope/SSRF 策略硬门与密钥脱敏，不替换现有浏览器栈（详见 `docs/design/06-浏览器与流量.md`）。
- 提示词体系强化：统一授权渗透身份；主 Agent 与执行 Agent 提示词分流；子 Agent 报告加防伪造包装；上下文压缩改为 9 段摘要并保留尾部原文。
- 攻击面测绘与 JS 强化：
  - 项目与会话的授权范围（Scope）硬门。
  - `js_analyze` 工具（第 25 个内置工具）。
  - `traffic_replay` 批量探测。
  - `recon` 子 Agent 与 `js-attack-surface` Skill。
  - 路径图新增「JS 情报」视图。
- 安全加固：权限审批闭环（Web 审批卡片与 CLI 提示）、Web 访问令牌与强制令牌模式、CLI Ctrl-C 协作取消、导出警告与流量流重同步。
- 网络拓扑自动绘制与画布 v2。
- 采用窗口相对的压缩阈值（按模型目录解析上下文窗口与输出上限）。

## 2026-12-27

- 界面改为磨砂玻璃风格，适配移动端与平板。
- 全量 BUG、健壮性与安全审查及修复。

## 2026-12-26

- 双模式工作流：红队模式（默认）与 SRC 模式（逐路径安全评审，含覆盖台账）。
- 上下文压缩与计量修复。
- 漏洞库支持可直接复现的 PoC。

## 2026-12-25

- 主 Agent 任务计划（`update_plan`）与网络拓扑（`update_topology`）。
- 会话共享黑板（`blackboard`）。
- 后台子 Agent 实时状态；当前项目文件浏览（`/files/`）。
- Agent 流量接入流量库；前端流式渲染与投屏性能优化。
- 修复会话刷新与跨项目跳转后历史丢失的问题。
- 子 Agent 轮数可配置。

## 2026-12-24

- 项目化工作区：项目作为一等容器，数据按项目隔离与筛选。
- AI Token 用量监测（逐次调用账本与 `/usage/` 看板）。
- 长期记忆自动化。
- 模型异常兜底（空完成重试、重复调用提醒）。
- 漏洞标注支持无抓包记录的 url 模式。

## 2026-12-23

- JS URL 路径路线图（`src/sitemap/`）：从浏览器抓到的 JS 自动提取隐藏接口。
- 流量漏洞标注（`traffic_annotate`）与漏洞库页面。
- 联网搜索与网页抓取子系统。
- 主 Agent 默认只负责调度。
- 浏览器实时画面的地址栏与标签页管理。

## 2026-12-22 及更早

- Rust 主循环、子 Agent、工具编排、权限与 Hook、上下文压缩。
- Next.js 控制台。
- 浏览器 sidecar、多 Agent 标签隔离、人机接管。
- HTTP 抓包、Repeater、HAR 与 cURL 导出。
- 模型重试与故障切换、OpenAI 兼容通道、结构化输出。
- MCP（stdio 与 Streamable HTTP）、Skill、后台 Bash 与任务看板、附件上传。
