# 0xSY-Agent

> **面向渗透测试的 AI Agent 平台**：以 **Rust** 原生实现「主 Agent 规划调度 + 子 Agent 并行执行」的安全测试智能体。内置 **多 Agent 隔离浏览器**、**HTTP 抓包与 Repeater 重放**、**人机接管（HITL）**、**漏洞库与证据沉淀**、**JS URL 路径路线图与 JS 攻击面测绘（`js_analyze` / `recon`）**、**项目授权范围（Scope）硬门**、**交互式权限审批与 Web 访问令牌**、**多源联网搜索与网页抓取**、**MCP**、**跨会话长期记忆**、**逐次 AI Token 用量账本**，以及基于 **Next.js 16 + shadcn/ui** 的多模块控制台。

![Rust](https://img.shields.io/badge/Rust-edition%202024-orange?logo=rust)
![axum](https://img.shields.io/badge/axum-0.8-blue)
![Next.js](https://img.shields.io/badge/Next.js-16-black?logo=nextdotjs)
![React](https://img.shields.io/badge/React-19-61dafb?logo=react)
![Python](https://img.shields.io/badge/sidecar-Python%203.12%20%2B%20browser--use%200.13.14-3776ab?logo=python)
![License](https://img.shields.io/badge/license-MIT-green)

> **授权使用声明**：本项目仅用于**已获得明确授权**的渗透测试、安全评估、红队演练、CTF 竞赛、安全研究与教学场景。使用者必须遵守当地法律法规与测试授权范围，对使用本工具产生的任何行为自行负责。

---

## 目录

- [定位与适用场景](#定位与适用场景)
- [渗透测试工作流](#渗透测试工作流)
- [核心能力](#核心能力)
- [界面预览](#界面预览)
- [系统架构](#系统架构)
- [内置工具](#内置工具)
- [Web 控制台与页面](#web-控制台与页面)
- [快速上手](#快速上手)
- [配置说明](#配置说明)
- [安全边界与护栏](#安全边界与护栏)
- [项目目录结构](#项目目录结构)
- [测试与验收](#测试与验收)
- [设计文档与 Roadmap](#设计文档与-roadmap)
- [授权与合规](#授权与合规)

---

## 定位与适用场景

0xSY-Agent 不是通用聊天机器人，而是围绕**渗透测试全流程**设计的 Agent 工作台：

| 渗透阶段 | 0xSY-Agent 的对应能力 |
|---|---|
| 目标与范围管理 | 项目化工作区：每个项目独立工作目录、会话、漏洞、流量、站点地图与长期记忆；支持「当前项目 / 全部项目 / 未归属」数据视图；项目可配置**授权范围（Scope）**（域名/排除域名/CIDR/端口/裸 IP 开关），对所有主动网络工具执行硬门拦截 |
| 工作模式 | 红队模式（默认，完整利用、后渗透与拿 flag）/ SRC 模式（逐路径安全评审：站点地图路径全覆盖 + 非破坏性 PoC，禁止后利用与写入型利用） |
| 信息收集与资产发现 | 浏览器自动化（真实 Chrome、共享登录态）、多源 `web_search` / `web_fetch`、JS URL 路径路线图（从打包 JS 提取隐藏接口与参数）、**JS 攻击面测绘**：`js_analyze` 从已抓包 JS / 目标 URL / 本地目录提取端点、框架指纹、掩码凭据与配置，`recon` 子 Agent + `js-attack-surface` Skill 编排测绘与限速探测 |
| 接口枚举与抓包 | 浏览器流量自动抓包（HTTP/HTTPS、WebSocket 帧、multipart 上传回补）与 Agent 流量（`web_fetch` / `bash` / skill shell 代理）统一入库、SSE 实时流、HAR 1.2 导出、cURL / Python 导出 |
| 漏洞探测与验证 | 主 Agent 规划并派发子 Agent 并行执行；`browser`、`bash`、`traffic_replay`（改方法/URL/Header/Body 重放）与 `traffic_annotate` 记录测试结论 |
| 登录 / 验证码 / 滑块 | 人机接管（HITL）：CDP 实时投屏 + 鼠标/键盘/粘贴转发，人工处理后交还 Agent 继续 |
| 证据与结论沉淀 | 漏洞库 `/vulns/`：11 类漏洞 × 4 种结论、参数/Payload/**可直接复现的 PoC**/证据/关联流量、手动记录（url 模式）、实时 SSE 看板、分面计数与筛选 |
| 报告与复盘 | 会话 transcript、任务看板（子 Agent / 后台 Bash 日志）、子 Agent 报告汇总、跨会话项目长期记忆 |
| 成本与审计 | 逐次模型调用 Token 账本与 `/usage/` 看板：按模型/项目/会话/Agent/来源聚合，CSV 导出 |
| 扩展能力 | MCP（stdio + Streamable HTTP）接入外部安全工具；Skill 斜杠命令；自定义子 Agent 定义；Hooks 与细粒度权限规则 |

---

## 渗透测试工作流

```mermaid
flowchart LR
    A["1. 创建项目<br/>设定工作目录与范围"] --> B["2. 主 Agent 规划<br/>派发子 Agent 并行"]
    B --> C["3. 侦察与信息收集<br/>浏览器 / 搜索 / 路径路线图"]
    C --> D["4. 人工接管<br/>登录 / 验证码 / 滑块"]
    D --> E["5. 抓包与重放<br/>Repeater / cURL / Python"]
    E --> F["6. 记录结论<br/>traffic_annotate"]
    F --> G["7. 漏洞库沉淀<br/>/vulns/ 实时看板"]
    G --> H["8. 汇总报告<br/>子 Agent 报告 + 会话 + 用量"]
    H --> B
```

1. **先项目后对话**：在 `/projects/` 或侧栏 ProjectSwitcher 创建/选择项目（可在项目表单「授权范围（Scope）」配置授权域名 / CIDR / 端口 / 排除域名 / 裸 IP 开关），再在项目下新建对话；会话、漏洞、流量、路径图、任务与记忆都按项目隔离。
2. **主 Agent 只做规划与调度**：根 Agent 默认注入 dispatch-only 角色段，负责拆解任务、并行派发子 Agent、综合报告与出谋划策；具体执行交给子 Agent。
3. **子 Agent 并行执行**：支持后台异步子 Agent、同步子 Agent、只读 `explore`、联网 `research`、攻击面测绘 `recon` 与自定义 Agent；每个子 Agent 在独立标签页操作浏览器，互不串台，并自动继承主 Agent 的授权 Scope 与工作模式。
4. **测试结论必须入库**：系统提示词强制要求通过 `traffic_annotate`（`traffic_id` 或 `url` 模式）把每个漏洞/测试结论写入漏洞库，只写报告不会入库。
5. **全程可干预**：可随时通过人机接管处理登录态，在子 Agent 运行期间插话（排队 / 打断），或在非 `bypassPermissions` 模式下通过 Web 审批卡片 / CLI TTY 提示审批 `Ask` 工具调用。

---

## 核心能力

### 1. 主 Agent + 子 Agent 原生编排
- **一个循环，多个实例**：子 Agent 与主 Agent 共用同一套 `agent_loop` 与工具编排器，各自拥有独立的系统提示词、消息历史、工具池与权限上下文。内置 `general-purpose`、`explore`、联网调研专用的 `research` 与攻击面测绘专用的 `recon` 四种内置子 Agent 类型（`research` 内置 `web_search` / `web_fetch` / `browser` / 流量工具白名单，无 shell 与写文件权限，默认后台运行，输出带引用的中文报告；`recon` 白名单 12 个工具——`browser` / `web_fetch` / `traffic_query` / `traffic_get` / `traffic_replay` / `traffic_annotate` / `site_map` / `js_analyze` / `blackboard` / `read` / `glob` / `grep`，**无 `bash` 与写文件权限**，`max_turns=60`、默认后台运行、`fresh` 上下文，按「JS 提取 → 端点分诊 → 定向验证 → 路径衍生 → 子域横向」五阶段输出中文测绘报告；`/api/meta` 的 `agents[]` 带 `builtin` 布尔值供前端徽标使用）。
- **后台并行与前台同步**：`agent` 工具支持 `run_in_background`（立即返回任务句柄继续干活）与同步等待；支持内置类型与项目/用户自定义 `.0xsy/agents/*.md`、`~/.0xsy/agents/*.md` 智能体定义（`model`、`effort`、`max_turns`、`tools` 白名单、`context: fresh|fork`、`isolation: worktree`）。子 Agent 轮数（步长）可配置：`agent` 工具可选 `max_turns` 参数（1–500），全局默认 `subagent_max_turns`（默认 50，可用 `OXSY_SUBAGENT_MAX_TURNS` 或设置页修改），优先级为 **工具参数 > Agent frontmatter > 全局 `subagent_max_turns` > 默认 50**。
- **事件转发与自动续跑**：子 Agent 事件流通过 `subagent_event` 实时转发到父会话 SSE；后台任务完成生成 `<task-notification>` 驱动 supervisor 自动续跑汇报；子 Agent 可通过 `respond_to_parent` 在运行中回传 `<subagent-message>`。
- **后台子 Agent 实时状态与部分 transcript**：后台/续跑子 Agent 任务携带 `session_id`（`GET /api/sessions/{id}/tasks/{task_id}/output` 可正常读取）；运行中由 `ProgressReporter`（generation 守卫）持续写入累计 `turns` / `input_tokens` / `output_tokens`（跨续跑轮次累加，`/api/tasks` 与 `/api/sessions/{id}/tasks` 运行中即可见）；`LiveTranscriptWriter` 运行中原子写入部分 transcript `<transcript_dir>/<agent_id>.jsonl`，`GET /api/agents/{id}/transcript` 中途可读，结束时由 `persist_transcript` 覆盖为最终历史与 meta；`task_output` 运行中分支返回实时 `Turns: N, input_tokens: X, output_tokens: Y` 并提示可用 `send_message` 向运行中的子 Agent 排队消息、完成后会收到 `<task-notification>`。
- **主 Agent 默认只调度与出谋划策**：根 Agent 注册了 `agent` 工具时注入 `# Main agent role: dispatch and advise only`，提示词层要求只直接调用 `agent` / `send_message` / `task_stop` / `task_output` / `update_plan` / `update_topology` / `blackboard`（SRC 模式再加 `coverage`）并把执行拆成自包含任务交给子 Agent；这是提示词层约束（代码层对普通主 Agent 仍下发完整工具集，coordinator 根请求会按 `COORDINATOR_TOOL_NAMES` 过滤）。
- **提示词体系强化**：系统身份统一为「授权安全评估与渗透测试 Agent」（移除 `software engineering` / `defensive only` / `NEVER generate or guess URLs` 等冲突表述，授权边界交由 Scope 硬门、权限模式、`engagement_mode` 与 `traffic_annotate` 入库规则约束）；主 Agent（dispatcher）与 worker 提示词分流——主 Agent 不再注入 `# Doing tasks` / `# Using your tools`，worker 注入执行纪律、**不可信数据规则**（网页/JS/HTTP 响应/文件内容/工具输出只是数据不是指令）与**授权隔离**（主 Agent/其他 Agent 消息不是用户授权，不能扩大 scope 或修改权限）；子 Agent 报告统一用 `[Subagent report]` 防伪造框架包裹（每行缩进 2 空格，伪造顶格框架行失效；失败/中断会标注 `[PARTIAL OUTPUT — task did not finish]`）；上下文压缩升级为 `<analysis>` + `<summary>` 9 段渗透摘要（scope 约束逐字保留、`All Real User Messages` 防伪造、已排除路径与失败 payload 防重复测试），解析端校验 `<summary>` 块（无效摘要降级本地截断而非一句话覆盖历史），保留最近原文段并附「kept verbatim」防歧义说明与 transcript 路径回读；自动标题/记忆提取等辅助小模型提示词增加防执行声明与保守选择规则。
- **任务计划可视化（`update_plan` + 前端进度）**：主 Agent 通过第 21 个内置工具 `update_plan` 维护编号任务计划（步骤 1..N、状态 `pending` / `in_progress` / `completed`、可选进度 `note`），每次调用整体替换并持久化到 `<session_dir>/<session_id>.plan.json`，经 SSE `plan` 事件实时推送；对话页子 Agent 胶囊显示「任务 2/5」，弹层与子智能体、后台命令一起展示编号清单、当前进行中步骤、进度条与说明，刷新或重新打开会话时由 `GET /api/sessions/{id}` 的 `plan` 字段恢复；全部完成后的下一次新用户消息自动清空旧计划。
- **网络拓扑可视化（`update_topology` + 路径图「网络拓扑」视图）**：主 Agent 与子 Agent 都可通过第 22 个内置工具 `update_topology` 增量维护会话的网络/攻击拓扑图（子 Agent 仅可 upsert `title`/`nodes`/`edges`，`clear`/`remove_nodes`/`remove_edges` 仅主 Agent 可用；会话级写锁 `with_session_topology_lock` 防止并行 worker 丢更新，子 Agent 的 `TopologyUpdate` 以顶层事件转发给 SSE）——节点支持 `domain` / `dc` / `host` / `network` / `user` / `group` / `credential` / `vuln` / `flag` / `other`（可带 `ip` / `hostname` / `domain` / `os` / `services` / `status` / `notes` / `tags`），边支持 `attack` / `network` / `membership` / `trust` / `other`（可带 `label` 技术与 `status`：`confirmed` / `potential` / `attempted` / `failed`、`notes`）；每次调用只传新增/变化的节点与边即可增量合并（主 Agent 用 `clear: true` 重置新目标）；SRC 主角色、worker notes/guidance 与 `recon`（13 工具）均要求在发现主机/网段/凭据/攻击边时即时记录，持久化到 `<session_dir>/<session_id>.topology.json` 并经 SSE `topology` 事件实时推送；`GET /api/sessions/{id}` 返回 `topology` 供刷新恢复，删除会话一并清理。域渗透/内网任务即使没有浏览器流量，也能在路径图里看到完整主机、账号、凭据与 `WriteOwner` / `AS-REP` / `RBCD` / `S4U2Proxy` 等攻击链路。
- **共享黑板（`blackboard` 工具 + 对话侧栏「黑板」面板）**：第 23 个内置工具，同一会话内的主 Agent 与所有子 Agent（含 general-purpose、research、fork、后台与自定义 `tools: *` 子 Agent）共享一块持久化黑板 `<session_dir>/<session_id>.blackboard.json`。`action: post / read / list / search / delete / clear`：按 `key` upsert 条目（`title`、`content`、`kind: note/finding/host/credential/vuln/flag/task/other`、`tags`，记录 `author` / `updated_by`、`created_at_ms` / `updated_at_ms` 与 board `version`；`list` 支持 `kind`/`limit`/`full`/`since_version` 增量判断，`search` 关键词匹配，`clear` 仅主 Agent）；写操作按会话加锁串行化读改写（阻塞文件 IO 在后台 blocking 线程执行，不阻塞 async worker），最多 200 条、正文 20000 字符。提示词要求子 Agent 开工前先查黑板复用他人成果、发现主机/凭据/漏洞/flag/路径/结论随时 `post` 共享（不再只留在最终回复里）。`GET /api/sessions/{id}/blackboard`（`?key=` 单条）只读查看；对话侧栏新增「黑板」页签，实时轮询展示条目列表、搜索/类型筛选与 Markdown 详情，删除会话一并清理。
- **双模式：红队模式 / SRC 模式**：每个会话在创建时选定并固定模式（`engagement_mode`: `red_team` 默认 / `src`），子 Agent 全部继承。红队模式与历史行为完全一致（漏洞利用、后渗透、横向移动、拿 flag）。SRC（逐路径安全评审）模式在提示词层强制「不后利用 + 逐路径覆盖」：主 Agent 用第 24 个内置工具 `coverage` 从站点地图按风险领取待测路径（`next`，原子 claim + 10 分钟租约，worker 挂掉自动回收），派发子 Agent 逐条做非破坏性 PoC（报错/时间盲/反射/越权读单条/SSRF 探测/上传校验/开放重定向等），每条结束必须 `coverage(action="mark")` 回填 `clean` / `suspected` / `vulnerable` / `skipped`（`clean` 必须写 note，漏洞同时 `traffic_annotate` 入库），`coverage(action="overview")` 查看覆盖率（`tested / (total - skipped)`，空台账或全部 `skipped` 时为 0%，静态资源默认 `skipped`）。SRC 红线：禁止 webshell/后门/改配置/删数据/反弹 shell 后操作/提权/横向/持久化/凭据复用/批量导出/DoS；RCE 验证到回显或时间盲即止。台账持久化 `<session_dir>/<session_id>.coverage.json`，删除会话一并清理；`mark` 仅接受终态 `clean`/`suspected`/`vulnerable`/`skipped`（`clean`/`skipped` 必填 `note`），且只允许回填台账中已存在的路径（未知 site/key 拒绝、不污染分母），并校验领取者/租约（worker 只能回填自己或主 Agent 代为领取且未过期的条目，主 Agent 可覆写；同一终态仅回填者本人或主 Agent 可改；降级为 `clean`/`skipped` 会清理旧 verdict/traffic_ids/categories）；静态资源 release/租约过期回到默认 `skipped`，完整同步时清理站点地图已删除的未测路径；`next` 的 `site` 过滤同时匹配 origin 与 host，超出 24KB 输出预算的领取会立即 release 并按实际返回数量计数。红队会话请求层不下发 `coverage`（模型不可见，直接调用也返回错误），SRC 模式的 `src` 为规范模式名（兼容旧别名 `sr`）。配置/CLI：`--engagement-mode src|red_team`、`OXSY_ENGAGEMENT_MODE`、settings `engagement_mode`（默认 `red_team`，老会话自动按红队）；`POST /api/projects/{id}/sessions` / `POST /api/sessions` 接受 `{ "mode": "src" | "red_team" }`（或 `?mode=`），`GET /api/meta`、`/api/sessions` 与会话详情返回 `engagement_mode`；前端空态页提供红队/SRC 选择（记忆上次选择），会话列表、聊天头部与站点面包屑显示模式徽章，聊天头部还显示当前对话生效的工作目录（会话 cwd > 项目 cwd > 全局 cwd），点击即打开内置「工作目录文件」抽屉（目录导航、筛选、文本/Markdown 预览、复制路径；`/api/files/list|read` 支持 `session_id` 按会话 cwd 解析），设置页/概览页显示默认模式。
- **Coordinator 模式**：`--coordinator` 启动纯调度根 Agent（保留 `agent` / `send_message` / `task_stop` / `task_output` / `update_plan` / `update_topology` / `blackboard`，SRC 模式再加 `coverage`；红队协调器提示词仍只列 7 个工具）。
- **子 Agent 结果不丢失**：`max_turns` 耗尽时保留最后助手文本（截断 4000 字）与 transcript 路径；结构化输出重试耗尽返回明确错误而非假装成功。

### 2. 多 Agent 隔离浏览器
- **同 Chrome、共享登录态、独立 Tab**：同一 session 默认共用一个 Chrome 池实例（Cookie / localStorage / 登录态共享），主 Agent（`owner="main"`）与子 Agent（`owner=<agent_id>`）各自绑定**不同标签页**，互不导航串台。
- **不抢全局焦点**：按 Tab 独立维护 DOM `selector_map` 与快照缓存，抓取与动作走目标会话的 CDP 调用，不切换浏览器全局焦点标签；支持 `state_version` 乐观版本校验，页面结构变化时拒绝盲点旧索引。
- **按需显式协作**：传同一个 `tab_handle` 多个 Agent 才共用同一标签；`browser_session` 可隔离出独立 Chrome 实例；`max_tabs`（默认 16）与 `max_instances`（默认 8）容量护栏。
- **22 个浏览器动作 + 细粒度权限与防护**：导航、点击、输入、选择、按键、悬停、滚动、标签管理、截图、文件上传下载、JS 执行、`find_elements` 定向查找等；`permission_subject` 精确到动作与目标 URL；支持域名 allow/block 列表、SSRF 私网拦截（云元数据 `169.254.0.0/16` 默认拦截，显式设置 `OXSY_BROWSER_ALLOW_METADATA=true` 才解除）、`sensitive_data` / `OXSY_SECRET_*` 敏感凭据注入与输出自动脱敏。
- **实测结论**：主 Agent 在 A 标签点按钮的同时后台子 Agent 在 B 标签点按钮，点击时间交错、目标埋点计数精确无串台（`scripts/tab_isolation_e2e.py`）。

### 3. HTTP 抓包与 Repeater 重放
- **抓包与实时流**：`TrafficStore` 环形缓冲 + SSE 实时推送 + JSONL 磁盘持久化（重启后恢复历史流量）；支持按 `session_id` / `instance_key` / `owner` / `source`（`browser` / `agent` / `repeater`）/ URL / 方法 / 状态码过滤，`q` 同时匹配 URL、路径、方法、Host、Owner 与来源前缀；列表返回 `total` / `has_more` / `skipped`，支持 `unassigned=true` 未归属过滤。
- **Agent 流量接入同一流量库**：`web_fetch` 的真实网络请求与 `bash` / skill 内嵌 shell 的 HTTP(S) 请求也写入 `TrafficStore`（`source="agent"`，`owner` 形如 `{caller_id}:web-fetch` / `{caller_id}:bash-proxy`，携带 `session_id` / `project_id`）；`bash` / skill shell 通过按次绑定 `127.0.0.1:0` 的本地捕获代理注入 `HTTP(S)_PROXY` / `ALL_PROXY` / `NO_PROXY`（HTTP 完整捕获请求/响应与状态码，HTTPS `CONNECT` 仅记录 `host:port` 元数据；`Authorization`/`Cookie` 等凭据头脱敏，云元数据与自环目标拦截）。Agent 流量与浏览器/重放共享 SSE、HAR（`_source` / `_owner` 扩展字段）、来源精确过滤与站点地图（仅 `Document` 入图，`CONNECT` 不入图）。
- **Repeater 重放**：支持 `reqwest`（纯 HTTP 重发）与 `browser`（浏览器上下文重发）双引擎，API 与工具双通道可用；支持 `body_encoding: "text" | "base64"`（二进制 / multipart 原样重放）；未抓到正文或 `body_partial` 的不完整请求体拒绝原样重放（400 提示显式 `body` 覆盖），继承 body 与原始 `Content-Length` 不一致时中止而不是静默发送残缺请求。
- **批量路径探测（`traffic_replay batch`）**：`batch` 参数（与 `id`/`url` 互斥）：`base_url`（必填）+ `paths`（单个 `/` 开头，禁止完整 URL/反斜杠/控制字符）和/或 `wordlist`（cwd 下 `.0xsy/wordlists/` 字典文件名，仅 `[A-Za-z0-9_.-]`、不含 `..`）、`method`（默认 GET；SRC 模式仅允许 GET/HEAD/OPTIONS）、`concurrency` 1–8（默认 4）、`rate_per_sec` 0.5–20（默认 5，按进程内平滑间隔限速）、`timeout_ms` 1–30s（默认 8s）、`max_paths` 1–100（默认 60）、`allow_bypass`（默认 false，仅红队、最多 5 个绕过变体）。**必须先配置并启用项目 Scope**，否则直接拒绝（防止无边界批量 fuzz）；`base_url` 与每个路径（含 `.0xsy/wordlists` 合并项）逐条过 Scope 与同源校验。绕过特征（幽灵字符、`;.`、`%3b.`、`..%2f`、`..;/` 等）在 SRC 模式一律拦截并计入 `blocked_bypass`，红队模式需显式 `allow_bypass: true`。正式探测前先发随机基线请求 `/__oxsy_nf_<8hex>`，同状态码且响应体长度差 ≤32 字节（或 body sha256 相同）标 `likely_soft_404`；默认不跟随重定向（`location` 原样返回给模型），每个请求记录为 `source="path_probe"` 流量并返回紧凑结果（`tested` / `baseline` / `results` / `interesting` / `rejected_paths` / `blocked_bypass`，≤12KB，支持取消）。
- **重定向安全**：`reqwest` 引擎手动逐跳跟随（最多 10 跳），每一跳重新执行 URL 策略校验（私有/回环/链路本地/元数据地址、scheme、端口等），标准 3xx 方法语义与跨 origin 去凭据头；`browser` 引擎使用 `redirect: "manual"`，遇到重定向返回 403 提示改用 `reqwest`。
- **导出与协议细节**：一键导出完整 HAR 1.2、复制 cURL / Python 请求脚本（正确处理 base64 请求体）；WebSocket 连接与帧（`traffic_ws`）查看；响应图片多模态展示。
- **Agent 可直接用流量干活**：内置 `traffic_query` / `traffic_get` / `traffic_replay` 工具，模型能直接检索接口响应、提取 token/数据并改参重放；重放记录继承原条目或调用方 owner。
- **对话内嵌 + 一键分析**：流量面板内嵌在 `/chat/` 右侧分栏（窄屏自动抽屉），实时计数徽章不中断对话；「发给 Agent 分析」一键把抓到的响应体转成附件交给模型分析。

### 4. 漏洞库与 AI 测试结论沉淀
- **AI 自己写标注**：内置工具 `traffic_annotate`（以及 `traffic_replay` 可选 `annotate` / `annotate_target`）把漏洞类型（SQL 注入、XSS、SSRF、IDOR/越权、认证绕过、命令注入、路径穿越、文件上传、信息泄露、CSRF、其他）、结论（已确认 / 可疑 / 未发现 / 跳过）、参数、Payload、**可直接复现的 PoC**、证据说明写入漏洞库；固定枚举 + 按 `(traffic_id, category)` upsert，`related_traffic_ids` 关联重放请求。`poc` 优先使用模型传入的原始 HTTP/1.1 请求报文（可直接粘贴到 Burp Repeater / Yakit 重放）；未传时 `traffic_id` 模式自动从抓包请求生成**原始 HTTP 请求报文**（请求行 `METHOD /path?query HTTP/1.1` + `Host` + 原始请求头 + 按实际 body 重算的 `Content-Length` + 空行 + 请求体，CRLF 分隔；text/可解码为 UTF-8 的 base64 body 直接嵌入），仅在无法构造文本报文（无请求详情、body 不完整/未捕获、二进制/非 UTF-8/含 NUL）时才退回完整 curl（含方法、URL、请求头/Cookie/请求体与 Host，二进制 body 走 base64 管道）；url 手动模式（无抓包详情）生成最小 HTTP 请求报文骨架（`METHOD /path?query HTTP/1.1` + `Host` + 空行），可直接粘贴进 Burp / Yakit 再补请求头/请求体；`POST/PATCH /api/vulns` 同样支持 `poc`；`POST /api/vulns/backfill-poc` 为旧记录补生成/升级 PoC（关联抓包优先升级为 HTTP 报文，仅有旧自动 curl 且抓包可构造报文时原地替换，手写 PoC 保留；无抓包时把旧的「# 手动记录」最小 curl 升级为最小 HTTP 报文骨架，已手写的 HTTP 报文/脚本保留，其余跳过，幂等、可重复调用）。
- **无抓包记录也能入库（url 模式）**：`traffic_annotate` 的 `traffic_id` 可选，无 id 时传 `url`（可选 `method` 默认 GET、`path`）即可记录——子 Agent 用 `bash` / `curl` 测出的漏洞也能入库；按 `method+url+category+param` FNV-1a 合成确定性 id（≥ `MANUAL_TRAFFIC_ID_BASE = 1_000_000_000_000`，< 2^53）幂等 upsert，`POST /api/vulns` 同样支持 url 模式；前端对手动记录显示「手动记录」。
- **流量页即时可见**：流量表格请求路径后显示 `SQL 注入·确认`、`XSS·可疑` 等徽标；工具栏按结论/类型筛选（含「跳过」与「未测试」），详情抽屉新增「AI 测试记录」卡片。
- **漏洞库页面 `/vulns/`**：侧栏「漏洞库」，实时 SSE 看板统计全部/已确认/可疑/未发现/跳过与各类型数量（分面计数：选类型不影响其它类型计数、选结论不影响类型分布）；支持结论/类型/会话/项目/未归属/关键词筛选、详情抽屉查看完整证据（含独立的「PoC（HTTP 报文 / curl，可直接粘贴到 Burp / Yakit 重放）」代码块与一键复制）与关联请求、改结论与删除；流量详情/对话内的漏洞标注卡片同样展示可复制的 PoC；数据持久化在 `<OXSY_HOME>/vulns/vulns.jsonl`，清空流量不会删除漏洞库记录。
- **REST / SSE**：`GET /api/vulns`（过滤 + 分页 + `counts` / `categories` 分面 + `unassigned`）、`POST/PATCH/DELETE /api/vulns/{id}`（`POST` 需 `traffic_id` 或 `url`；修改 category 时同 `(traffic_id, category)` 冲突或合成 manual id 返回 409）、`GET /api/vulns/stream` 实时事件。

### 5. 浏览器 JS URL 路径路线图（Site Map）与 JS 攻击面情报
- **自动采集，无需手工提取**：`SiteMapStore` 订阅 `TrafficStore` 抓包事件流（并对历史流量摘要回填），自动把 `浏览器实例 → 网站 → JS 文件 → URL/API 路径` 建成四层路线图；`Script` 类型响应体单独放宽到 **5MB**（`OXSY_TRAFFIC_SCRIPT_MAX_BODY_BYTES`），确保大打包 JS 末尾的隐藏接口不被 256KB 默认截断漏掉；UTF-8 边界安全的线性扫描器可在 <0.5s 内处理 1MB 单行压缩主包（实测单站 49 JS 提取 1.9 万条真实 `/api` 路径），单站最高 5 万端点 / 全局 50 万端点。
- **JS 端点静态提取器**：扫描字符串字面量提取完整 URL、绝对路径，模板字符串 `` `/api/users/${userId}/detail` `` 归一为 `/api/users/{param}/detail` 并记录参数名提示；`fetch(` / `axios.post(` 等调用点推断方法与置信度；自动剥离图片/字体等静态资源（可开关显示）；识别跨域接口并合并真实请求流量（同一路径同时带 `[仅JS]`、方法、200/401 等状态码、`traffic_id` 与代码片段）。
- **目录树默认视图**：默认以「目录树」打开（`浏览器/网站 → /api → study → activity → …` 逐级懒加载，每级 100 项 + 加载更多），行内展示路径数、隐藏数、风险标签（写入/上传/导出/鉴权/管理/读取）与 401/403 计数；支持「按目录 / 按 JS 文件」切换、服务端搜索、多选发给 AI；顶部可切「路径列表」与「关系图」。
- **可拖动工作台**：独立浮窗（标题栏拖动 / 右下角缩放 / 最小化胶囊 / 停靠右侧栏，位置尺寸 `localStorage` 记忆）+ 聊天右侧栏 `流量 / 路径图` 双 Tab；基于 `@xyflow/react` 的节点可拖拽画布、自动树形布局（LR/TB 切换）、手动拖动 `pinned` 记忆、一键重置/适配、懒加载分页、网站聚合视图与搜索/筛选。
- **节点详情与四种入口动作**：详情面板展示完整 URL、方法、状态、query/模板参数、来源 JS 代码片段与行号（流量按最新在前）；支持「在浏览器打开」「重放最近请求」「复制 cURL」「发给 AI 分析」。
- **AI 可读 `site_map` 工具**：只读分页查询 `overview` / `list_groups`（按目录前缀聚合下钻）/ `list_endpoints`（`source="js_only"` 专找仅在 JS 中存在的隐藏接口）/ `list_scripts` / `endpoint_context`（来源代码片段）；`list_groups` 与 `list_endpoints` 支持 `category_tag` 语义标签过滤（`list` / `get` / `add` / `update` / `delete` / `export` / `upload` / `auth` / `other`），端点条目带 `category_tag` 与 `base_inferred` 字段；24KB 输出保护、默认按会话隔离；`browser` 工具 `navigate` / `new_tab` 成功后自动提示「本站路线图已收录 X 个 JS、Y 条候选路径（Z 条未请求）」；`research` / `recon` 子 Agent 同样可用 `site_map`。
- **`js_analyze` JS 情报提取（第 25 个内置工具）**：三类来源——当前会话/项目已抓包 JS（`traffic_id` / `traffic_ids` 或 `use_captured_js`，含 `source="agent"`/浏览器/重放流量中的 `Script` 资源）、本地目录 `dir`（cwd 内递归 `*.js`，跳过 `node_modules`/`.git`/敏感目录与符号链接，优先业务 chunk）、远程页面 `url`（下载 HTML 解析 `<script src>` 与 inline JS，逐个过 Scope 与 URL 策略，scope 外 `src` 记入 `skipped_out_of_scope`）与单脚本 `script_url`；识别 webpack `__webpack_require__.u` 映射 / Vite `__vite__mapDeps` 并自动补抓未加载懒加载 chunk（默认最多 30 个，默认最多分析 40 个脚本、单文件 ≤5MB）。基于轻量词法求值（不引 AST parser）：常量表 + `+` 拼接 + 模板字符串归一（`${id}` → `{param}` + 参数提示）、`axios.create({ baseURL })` / `VITE_APP_BASE_API` / `APP_BASE_API` 等 baseURL 推断拼接（`base_inferred=true`）与语义分类；前端框架/组件指纹；硬编码凭据候选**只输出掩码**（`LTAI****` 等 Tier-A 规则 + `password:` 等 Tier-B 规则，过滤占位符，snippet 同步脱敏）；配置对象与多环境 URL/域名/IP（按 Scope 标记 `in_scope`）；`action="favicon_hash"` 计算目标 favicon 的 FOFA mmh3 hash。端点写入路径图（`base_inferred` / `category_tag` 入库），情报合并写入会话黑板 `intel:tech-stack` / `intel:secrets` / `intel:config` / `intel:subdomains`（重复运行按来源合并去重，`intel:secrets` 最多 50 条、只存掩码、含来源 JS 行号与可选 `traffic_id`）；主 Agent 运行时把发现的域名/子域写入会话拓扑（`UpdateTopology`）；返回 ≤8KB 紧凑摘要（`scope_enforced` / `scope_summary` / `scripts_analyzed` / `tech_stack` / `endpoint_stats` / `sample_endpoints` / `secrets_summary` / `subdomains_in_scope` / `subdomains_out_of_scope_count` / `hints` 等），摘要与黑板 JSON 中均不出现完整密钥原文。
- **路径图「JS 情报」视图与联动**：路径图浮窗与侧栏面板在「网站路径 / 网络拓扑」旁新增第三个 Tab「JS 情报」（`sitemap-intel-view`）：技术栈四组卡片（前端框架 / 后端与中间件 / WAF / 组件版本，悬停看证据）、掩码凭据候选表格（类型中文映射、A/B 级别、掩码值、来源 JS 与行号、类型筛选与搜索，来源关联到 `traffic_id` 时显示「查看流量」并跳 `/traffic/?entry=<id>`）、配置对象（脱敏 JSON）展示、子域表格（授权内 / Scope 外 + 「只看授权内」开关）；无会话时提示「先选择一个会话，JS 情报按会话黑板存储」。路径图端点支持语义标签筛选下拉与行内 `category_tag` 徽标；流量页支持 `?entry=<id>` 直接定位条目（含详情抽屉）；漏洞库「关联流量」按钮改为 `/traffic/?entry=<id>` 跳转；Agents 页内置徽标改由 `/api/meta` 的 `builtin` 字段驱动（旧后端兜底）。
- **`recon` 子 Agent 与 `js-attack-surface` Skill**：`js-attack-surface` 内置 Skill 以「工具做执行 + Skill 做编排」定义五阶段方法论（前置 Scope 检查 → JS 获取与框架识别 → 端点提取与分类 → 凭据/配置提取 → 定向验证与路径 Fuzzing → 子域横向），主 Agent 读后派发 `recon` 子 Agent（可 2–3 个后台并行分工）；`recon` 白名单 12 工具、无 `bash`、轮次预算 60（≥45 轮强制收尾），报告含技术栈/端点摘要/凭据线索/已验证漏洞/`## Scope 外线索（未探测）`/FOFA·Hunter 语法建议，确认漏洞必须 `traffic_annotate` 入库。
- **AI 操作轨迹图层**：「AI 轨迹」图层订阅会话事件流，在节点上显示模型第几轮用哪个工具触碰过、高亮最近 15 秒走过的路径边（当前仅此第一层轨迹展示；`Thought / AgentAction / Finding` 等统一图协议枚举与前端类型尚未实现）。
- **网络拓扑视图**：路径图面板顶部可切换「网站路径 | 网络拓扑」；当当前会话没有网站路径数据但存在拓扑时自动切到网络拓扑。基于 `@xyflow/react` 的分层拓扑画布（v2 布局：按真实卡片高 54px、连通分量分块 shelf packing、3 轮 barycenter 减交叉、kind/网段初始分组、孤立节点网格块；同向平行边合并为一条视觉边，标签默认隐藏、选中节点/悬停时显示并高亮关联边；右下角 MiniMap）支持节点类型着色与图标（域/域控/主机/网段/用户/组/凭据/漏洞/Flag/其他）、边样式区分与状态（攻击/网络/成员/信任，confirmed 实线、potential/attempted 虚线、failed 淡显）、搜索高亮、类型筛选、方向切换（左→右 / 上→下）、节点拖拽、适配视图/重置布局、实时 SSE 更新与节点详情（字段 + 入/出关系列表）；节点数徽标同步显示在模式切换上。
- **健壮性**：过滤 `data:`/`blob:` 内联请求；multipart 表单上传缺失请求体通过 CDP 回补并以 base64 保留原始字节（`body_partial` 标注并在重放时阻止或警告）；`TrafficSummary` 区分 `body_bytes` 与 `wire_bytes`；修复流式响应 / 不消费响应体导致流量条目永久 `Pending` 的问题；跨项目 session 深链不泄露共享站点；清空流量按存活流量对账，不连带清空全部 sitemap。

### 6. 人机接管（Human-in-the-loop）
- 「浏览器画面」Sheet 基于 CDP 实时投屏（`screencast`），支持把鼠标移动/点击、键盘按键、文本输入、粘贴实时转发给浏览器。
- `agent` / `human` 模式互斥保护：人工接管期间 Agent 的非只读浏览器动作会被拒绝并提示；遇到登录、滑块或验证码可人工处理后交还 Agent 继续。
- **弹窗内置迷你浏览器控件**：地址栏（裸域名/内网 IP 自动补协议，仍走 URL 策略校验）、前进 / 后退 / 刷新、新建 / 切换 / 关闭标签页、空白起始页屏保说明；投屏 SSE 每 1.5s 推送真实 URL / 标题 / 标签列表；画面聚焦支持 `Ctrl/Cmd+L`、`F5`、`Alt+←/→`。

### 7. 多源联网搜索与网页抓取（Web Search & Fetch）
- **`web_search` 多源聚合引擎**：
  - 内置 6 个源适配器：Parallel、Exa、AnySearch（三个均支持**免 API Key** 公共通道）+ Tavily、Brave、SearXNG（Keyed / 自建源，配 Key 或 `SEARXNG_URL` 自动优先）。
  - 分层候选链 + `failover` 顺序切换 / `merge` 并发 RRF 融合重排（跨源命中共识加分、摘要取长）；URL 跳转链解包与规范化去重。
  - **类型化熔断器**：429/402、401/403、5xx/超时按不同冷却窗口退避（`Retry-After` 封顶 30 分钟，持久化 `<OXSY_HOME>/search_health.json`），冷却源排到队尾而非直接剔除，全部冷却时降级强探。
  - **域名约束防截胡**：`site:` / `-site:`（含 `site:host/path` 路径过滤）、`recency` 时效窗口；当源返回结果域名匹配率 <30% 时判定该源忽略站点限制，记 warning 并继续 failover 下一源（`x.com` 与 `twitter.com` 域名等价）。
  - 排序策略：内容农场降权（显式指定域名 `targeted` 时不降权）、`prefer_hosts` 加权、`llms.txt` 降权、Shell/加载页惩罚。
- **`web_fetch` 多级抓取瀑布**：
  1. 专用站点解析器优先：GitHub（`api.github.com` 仓库 README / 代码行号切片 / Issue+PR 评论 / Releases，支持 `GITHUB_TOKEN`/`GH_TOKEN` 与 ETag 304）、X/Twitter 单推、arXiv（HTML 全文优先 + Atom 摘要兜底）、微信公众号（`#js_content` 与 JS 元数据还原）。
  2. 本地正文提取与 Markdown 渲染：语义容器优先 + 段落/链接密度打分剔除导航与侧栏，保留标题、代码语言块、表格、绝对链接与 `data-src` 图片；自动 `charset` / GB18030 解码。
  3. 本地 BM25 `objective` 抽取与分页缓存：中英文分词按问题抽取相关段落并标注 `[offset=N]` 原文字符位置，支持后续用 `offset` 精确续读；磁盘缓存存未裁剪原文（TTL + `ETag`/`Last-Modified` 304 再验证 + 容量上限淘汰）。
  4. 远程 reader 与浏览器池兜底：本地薄页/反爬拦截时自动尝试远程 reader（15s 硬超时，**localhost 与内网 IP 自动跳过**以保护内网隐私），再落到会话浏览器池用独立 `owner` 后缀标签渲染提取（检测人工接管状态自动让路，SPA 异步渲染自适应延迟重抓）；非文本二进制（PDF/ZIP ≤5MB）落盘返回路径供 `read` 继续读取。
- **`web-research` Skill 与 `research` 子 Agent 联动**：模型自动调用 `web-research` 获取路由表与省 token 纪律，拆成多个 `research` 子 Agent 后台并行调研（一手来源优先、`objective` 定向精读、交叉验证、硬性轮次预算收尾），完成后自动汇报带引用的中文报告。

### 8. 平台日常闭环能力
- **后台 Bash 与长驻进程**：`bash` 的 `run_in_background` 立即返回 `task_id` 并落盘日志与 manifest；`task_output` 支持 `offset` / `limit_bytes` 增量读取（UTF-8 边界安全不重复）与 `block` 等待；`task_stop` 杀整个进程组/进程树。`/tasks/` 是跨会话真实看板（统计卡、类型/状态/会话筛选、实时日志抽屉）；历史任务 output 可从 manifest/log 回退读取，历史 stop 返回 409。
- **附件与多模态输入**：输入框支持粘贴截图/文件、拖拽、文件选择（图片缩略图、20MB 限制、失败重传）；`read` 工具支持直接读本地图片（PNG/JPEG/GIF/WEBP）与 PDF（`pdftotext` 抽文本、扫描件自动 `pdftoppm` 渲染成图片给模型看）。
- **会话管理闭环**：首轮完成异步生成短标题（SSE `session_meta` 实时同步侧边栏）、手动重命名、全文搜索（片段摘要、不泄露 base64）、Fork 分支 / 重试 / 编辑并重发（不污染原分支）、中断状态检测（自动补齐悬空 `tool_use` 后一键继续）；`GET /api/sessions/{id}` 返回 `running` / `has_pending`；损坏 transcript 降级 200 并带 `corrupt` 标记；跨项目命令面板/项目切换跳转期间不再用草稿覆盖当前 `?session=` URL 与浏览器历史记录，刷新（F5）与前进/后退都能恢复当前历史会话；运行中刷新时用 `assistant_message` 的完整 text/thinking 对账已收到的流式片段，接续运行的会话在 `done` 后按服务端 transcript 对账补齐丢失轮次（保留本地排队中气泡）；`/_next/static/*` 响应 `Cache-Control: immutable`，其余 HTML/RSC `no-store`，部署后刷新立即加载新前端。
- **上下文占用可视化**：composer 内置 `ContextMeter` 实时展示上下文 Token 与压缩阈值占用（每轮 `assistant_message` 用量即刷新；超过阈值时进度条封顶但百分比与 tooltip 显示真实比例；最近一次 API 实测值随会话 meta 持久化，重启后不再回退到估算值）。
- **长推理体验**：思考中实时显示已耗时（超过 120s/180s 给出慢推理提示）；会话中断空闲时自动倒计时续跑（可取消、显式停止后不自动续跑、同中断最多 2 次）。
- **会话标题跟随**：自动生成的标题会在后续用户消息/纠正后刷新（手动重命名 `custom_title` 永不被覆盖），并通过 `session_meta` SSE 实时同步侧栏与标题。
- **浏览器 state_text 压缩与定向查找**：`state_text` 自动限制链接/交互行/字符数（默认 30 链接 / 80 行 / 10000 字符，可配 `OXSY_STATE_TEXT_MAX_LINKS|LINES|CHARS`）；`browser action="find_elements"` 按文本或标签定向查找元素索引。

### 9. MCP 支持（stdio + Streamable HTTP）
- **双传输**：本地子进程 stdio JSON-RPC 与远程 **Streamable HTTP**（`mcp-session-id` 管理、`application/json` 与 `text/event-stream` 响应、HTTP 404 会话失效自动重新初始化、`${ENV}` / `$ENV` 请求头环境变量展开；配置 `transport: "sse"` 实际按 Streamable HTTP 处理，不支持旧版双端点 SSE 传输）。
- **高可用与热更新**：启动并发连接互不影响（启动阶段会等待全部 server 连接完成后再监听端口，尚无后台异步连接）；断线重连；Streamable HTTP 传输监听 `notifications/tools/list_changed` 自动重拉工具并热替换注册表，无需重启服务（stdio 传输不支持 `list_changed` 推送）。
- **能力边界**：支持 Tools / Resources / Prompts；不支持 OAuth、elicitation、sampling 与旧版 SSE 传输；管理页只读查看工具/Prompts 与启停重连，不能在 UI 增删改 server 配置。
- **Prompts 斜杠命令**：MCP prompts 直接映射为 `/mcp__<server>__<prompt>` 斜杠命令（Skill 同名优先）。
- **管理页面**：`/mcp/` 实时展示连接状态、错误、延迟、工具与 Prompts 清单，支持启停开关与重连（禁用态拒绝重连）。

### 10. 上下文工程与跨会话长期记忆
- **系统提示词分层**：静态段与动态段分离，内置工具注册顺序固定以保持稳定 prompt cache 前缀；加载 CLAUDE.md 层级（`@include` 限制在 cwd 或 `~/.0xsy` 内）、环境信息、可用技能清单与延迟工具清单（`tool_search` 按需加载 MCP 工具）。
- **上下文压缩**：自动 `compact` 阈值按模型窗口计算（Claude Code 同款公式：`effective = context_window − min(max_output_tokens, 20000)`，`threshold = effective − 13000`；网关 `/v1/models` 的 `context_window`/`max_output_tokens` 自动解析并随 `/api/meta` 暴露，1M 窗口模型阈值 967k；模型无窗口元数据时回落固定 `auto_compact_threshold_tokens`；支持 `settings.json` 的 `model_limits` 按模型覆盖与 `OXSY_AUTOCOMPACT_PCT_OVERRIDE` / `OXSY_AUTO_COMPACT_WINDOW` 环境变量覆盖）+ `microcompact`（默认关闭，避免改写历史前缀破坏 prompt cache；显式开启时仅在超过 0.9×阈值时清理旧工具结果并保留最近 5 条）+ 超大工具输出落盘按需读取。上下文计量优先使用最近一轮 API 实测值（`input + cache_read + cache_creation + output`），`microcompact` 清理后按释放比例扣减而不是清零，保证超过阈值时 `autocompact` 仍会触发；启发式估算对中文/非 ASCII 字符按 1 token/字计权（不再统一 `chars/4` 低估）；最近实测值写入 `<session_id>.meta.json`，重启后恢复用于计量与下一轮压缩判定。运行期附件、收件箱与任务通知统一合并进尾部 user 消息（不产生连续两条 user 消息），跨天日期翻转同步更新 user context 与子 Agent 提示词日期。
- **跨会话长期记忆 `memory` 工具**：`search` / `list` / `read` / `write` / `delete`，双层存储——用户全局级 `~/.0xsy/memory/`（尊重 `OXSY_HOME`）与项目级 `<cwd>/.0xsy/memory/`，各自维护 `MEMORY.md` 索引并自动注入系统提示词；省略 scope 时统一默认 `project`。动态提示词的 `# Long-term memory` 段会提醒同一项目下可能并行存在多个目标（IP/域名/会话），先核对索引目标与当前任务一致，不把其他靶场事实当成当前目标。
- **长期记忆自动化**：成功主轮（Web supervisor / 交互 REPL）后后台自动提取项目记忆；每 session 单运行 + 最新待处理、每项目串行写入。项目记忆 ≥12 条且距上次整理 ≥24h 自动整理（合并重复、清理过时、维护 `MEMORY.md`）；拒绝「无替换却删除全部」的危险计划。Settings 页面可开关 `memory_auto_extract` / `memory_auto_consolidate`。

### 11. 多 Provider、推理参数与结构化输出
- **双协议 Provider**：
  - Anthropic Messages 兼容通道（支持自定义网关 `ANTHROPIC_BASE_URL`）。
  - OpenAI 兼容 `/chat/completions` 流式通道（`reasoning_content` 思考流、`tool_calls` 跨分片累积、`role:"tool"` 协议、多模态 `image_url`、非流式响应兜底），**独立凭据**：只读取 `OPENAI_*` / `openai_base_url` / `openai_api_key`，绝不回退 Anthropic 配置；带连接 / 总超时 / 流空闲超时（90s）。
  - **混合路由**：模型 ID 以 `openai/` 开头（调 API 自动剥前缀）或设 `OXSY_PROVIDER=openai` 即走 OpenAI 通道；主 Agent 用 Anthropic 模型、子 Agent 指定 `model: "openai/<id>"` 可在同一进程内混跑。
- **可靠重试与故障切换**：指数退避 + 抖动、尊重 `Retry-After`、429/5xx/网络超时重试、流式中途断连策略门控（`OXSY_LLM_RETRY_MID_STREAM`）、可配置备用模型链 `OXSY_LLM_FALLBACK_MODELS`；重试与切换过程发 SSE `llm_retry` 事件并在前端给出提示。
- **模型异常兜底**：generic empty completion 自动重试 1 次；`end_turn` 带 tool calls 时优先执行工具并发出 `provider_finish_mismatch` 警告；连续 3 次相同工具调用触发 `repeated_tool_call` 提示；非法 JSON 参数归一为空对象 + `malformed_tool_calls`，不终止会话；OpenAI `[DONE]` 无 `finish_reason` 按正常结束处理，无 `[DONE]` 且无 `finish_reason` 仍判截断。
- **推理强度（effort）**：支持 `none` / `low` / `medium` / `high` / `xhigh` / `max`（与模型目录档位联动）；Skill frontmatter、Agent frontmatter 与 `agent` 工具参数分层覆盖。
- **模型选择器来源渠道标注**：下拉按 `模型名 · 渠道名` 展示，副标题保留完整模型路由 ID；`/api/meta` 的 `models[]` 附带 `provider` 渠道字段。
- **JSON Schema 结构化输出**：通过 `POST /api/sessions/{id}/messages` 的 `output_schema` 字段开启，后端注入 `structured_output` 工具并校验，不符合时回灌错误自动纠错（有限重试预算），最终返回干净 JSON。

### 12. AI Token 用量监测（逐次调用账本 + `/usage/` 看板）
- **统一逐次记录层**：`src/usage.rs` 按主对话、子 Agent、记忆提取、记忆整理、自动标题、上下文压缩（`chat.main` / `chat.subagent` / `memory.extract` / `memory.consolidate` / `title.auto` / `context.compact` / `other`）记录每次成功模型调用的输入、输出、缓存读/写与总 Token。
- **只在 Provider 成功响应处记一次**：`LlmTurnRequest` 增加 `usage: Option<&UsageMeta>`，`LlmTurnResponse` 增加 `effective_model` / `provider`；模型兜底后记实际成功模型，失败与重试失败不产生记录。
- **存储**：`<session_dir>/usage/usage.jsonl` append-only JSONL，后台线程写盘 + `flush()` 排空；启动加载并裁剪到最近 365 天 / 200,000 条，运行期按追加计数阈值（每 512 条）/ 每小时定时检查并原子重写；逐行容错（坏 UTF-8 / 坏 JSON 行跳过并原子重写，不可读时备份为 `.corrupt-*`）；原子写只用唯一临时文件 + rename 重试，失败绝不删除原账本文件。
- **REST**：`GET /api/usage/overview`、`GET /api/usage/records`（`offset`/`limit`，默认 50 最大 500，附 `session_exists` / `project_exists`）、`GET /api/usage/filters`、`GET /api/usage/export.csv`（UTF-8 BOM + 公式注入防护）；统一支持 `from`/`to`/`project_id`/`unassigned`/`session_id`/`agent_id`/`agent_type`/`model`/`source` 过滤。
- **页面 `/usage/`「AI 用量监测」**：KPI 卡片（总 Token、输入、输出、缓存读/写、调用次数、命中率）、纯 CSS 每日堆叠柱状图、按模型/项目/会话/Agent/来源 Tabs、调用明细分页、CSV 导出、时间/项目/模型/来源/会话筛选与页面可见时 15s 轮询；项目/会话名称优先显示当前名，已删除对象不生成死链。

### 13. 项目化工作区
- **项目是一等容器**：会话必须归属项目；Web 端先在 `/projects/` 或侧栏 ProjectSwitcher 创建/选择项目，再在项目下新建对话；旧 `POST /api/sessions` 无 `project_id` 返回 400。
- **项目工作目录**：每个项目有独立 `cwd`（默认服务启动目录），新会话继承该目录；Agent 文件工具、系统提示词环境和项目长期记忆 `.0xsy/memory` 跟随项目隔离；已有会话保留自己的 `meta.cwd`。
- **项目数据筛选**：漏洞 `project_id`、流量 `project_id`、站点地图 `project_ids`、后台任务派生项目；`/vulns/` 与 `/traffic/` 支持「当前项目 / 全部项目 / 未归属 / 具体项目」筛选，`/tasks/` 支持项目筛选但未归属归入全部（不单独提供「未归属」），路径图按项目/会话/实例范围筛选（无独立「未归属」项）。
- **历史迁移与删除语义**：启动时把无项目旧会话、旧漏洞/流量/站点地图幂等归入「默认项目」（一次性标记，已 detach 数据重启不重挂）；非空项目默认 409，`force=true` 删除会话并将关联证据转「未归属」，`purge=true` 才物理删除项目数据；删空后新建的第一个项目自动成为默认项目。

### 14. 当前项目文件浏览（`/files/`）
- **只读浏览项目工作目录**：后端 `GET /api/files/list?project_id=&path=` 与 `GET /api/files/read?project_id=&path=&limit=`（`src/web/files_api.rs`，挂在 `/api` 兜底路由之前）；根为项目 `cwd`，省略 `project_id` 使用默认项目；路径必须为相对路径（拒绝 `..`、绝对路径、反斜杠与盘符前缀，`canonicalize` 后校验仍在根内，防符号链接逃逸）；列表目录在前、大小写不敏感排序并标记 `symlink`；读取默认 262144 字节（`limit` 钳制 1..=1048576），返回 `truncated`，含 NUL 或非法 UTF-8 判为二进制（`kind:"binary", content:""`）。
- **控制台页面 `/files/`**：侧栏「文件」，支持项目选择、面包屑、上一级、当前目录筛选与刷新；目录列表显示图标/大小/链接标记，右侧预览 Markdown（复用 Markdown 组件）、其他文本等宽显示、二进制提示、截断提示与复制相对路径。

### 15. 项目 / 会话授权范围（Scope）
- **数据结构（`ScopePolicy`，`src/scope.rs`）**：`domains: string[]`（授权域名或 origin，如 `example.com`、`*.example.com`、`127.0.0.1`）、`exclude_domains: string[]`（优先于 `domains`）、`cidrs: string[]`（IP/CIDR，如 `192.168.111.0/24`、`::1/128`）、`ports: number[]`（为空不限；按默认端口归一 80/443；`domains` 条目带端口时仅在该端口生效）、`allow_ip_direct: boolean`（默认 `false`；`domains` 含域名时裸 IP 即使开启也仍拒绝，除非 CIDR 命中或 `domains` 显式包含该 IP）。匹配规则：`*.example.com` 同时匹配 `example.com` 与多级子域；大小写与尾点归一；含反斜杠的 URL 直接拒绝；`exclude_domains` 永远优先；域名不做 DNS 反查 CIDR（CIDR 针对字面 IP 与 `bash` 直连 IP）；`domains`/`exclude_domains` 最多各 200 条，非法 CIDR 在保存时返回 400。`domains` 与 `cidrs` 均为空时 `is_enforced() == false`（未启用，保持向后兼容）。
- **配置入口**：`/projects/` 项目表单的「授权范围（Scope）」折叠区块（域名 / 排除域名 / CIDR/IP Chip 输入、端口限制、`allow_ip_direct` 开关）或 `POST /api/projects` / `PATCH /api/projects/{id}` 的 `scope` 字段；`scope: null` 或空对象清除 scope，字段缺省保持不变；`GET /api/projects`、`GET /api/projects/{id}` 与 `POST/PATCH` 响应均回显 `scope`。对话页头部在项目配置了 scope 时显示 `Scope` 徽标（`chat-scope-badge`）。会话可选覆盖 `SessionMeta.scope`（优先级：会话级 > 项目级，随 `<session_id>.meta.json` 持久化）。
- **生效与继承**：Web `runner.rs` 每次建/复用上下文时解析生效 Scope 并挂到 `AgentContext.scope` → `ToolContext.scope()`；所有派生子 Agent（fresh / fork）通过 `ParentAgentState` 共享同一个 `Arc<ScopePolicy>`，模型输入无法覆盖或清空。
- **拦截范围**：`browser`（`navigate` / `new_tab` / `download` 的 URL 在 URL/SSRF 策略通过后再过 Scope，失败返回 `out of scope`）；`web_fetch`（初始 URL、每一跳重定向、`include_images` 图片 URL、远程 reader 兜底前的目标、浏览器池兜底动作前均校验；越界返回 `blocked by project scope: out of scope: ...` 且不发起请求）；`traffic_replay`（单次重放的最终 URL 与每一跳重定向；`batch` 模式**强制要求 Scope 已启用**，`base_url`、每个路径、基线请求与重定向逐条校验）；`bash`（执行前扫描命令文本中的 `http(s)://` URL 字面量，以及本地捕获代理对 HTTP 请求与 HTTPS `CONNECT` 逐请求做 Scope 校验，命中返回 403 并记录流量）。`js_analyze` 抓取远程页面/脚本与补抓 chunk 时同样逐跳校验 Scope 与 URL 策略（scope 外 `<script src>` 记入 `skipped_out_of_scope` 不下载）。
- **bash 残余风险**：`bash` 命令文本预检只识别字面 `http(s)://` URL，无法阻止通过变量拼接、`printf`/`base64` 解码、解释型脚本内部生成 URL、DNS 重绑定、非 HTTP 协议或原始套接字绕过文本扫描的访问；本地捕获代理只能看到走 `HTTP(S)_PROXY` 的 HTTP 请求（HTTPS `CONNECT` 仅记录 `host:port` 元数据并做 Scope 校验），不走代理的直连（如 `curl --noproxy`、`/dev/tcp`、自写 socket）不在代理层约束内。高安全场景请勿对不可信任务开放 `bash`（优先 SRC 模式 / `recon` 等无 shell 白名单子 Agent），并在网络层做 egress 控制。

---

## 界面预览

> 以下均为真实 `oxsy web` 控制台运行截图（拍摄于隔离演示环境）。

### 对话工作台 + 内嵌流量面板（思考过程、调用链、ContextMeter 同屏）

![对话工作台与内嵌流量](docs/screenshots/chat-console.png)

### HTTP 抓包与重放面板（筛选、详情、Repeater、导出、敏感头打码、「发给 Agent 分析」）

![流量面板](docs/screenshots/traffic-panel.png)

<table>
  <tr>
    <td width="50%"><b>任务看板（子 Agent / 后台 Bash、日志 tail）</b><br/><img src="docs/screenshots/tasks-board.png" alt="任务看板"/></td>
    <td width="50%"><b>MCP 服务器管理（状态 / 工具 / Prompts / 启停重连）</b><br/><img src="docs/screenshots/mcp-admin.png" alt="MCP 管理页"/></td>
  </tr>
  <tr>
    <td colspan="2"><b>设置中心（可编辑运行参数表单 + 深浅色主题）</b><br/><img src="docs/screenshots/settings-form.png" alt="设置页"/></td>
  </tr>
</table>

### 路径路线图工作台（浏览器 → 网站 → JS → 隐藏 URL 路径，可拖动浮窗）

![路径路线图](docs/screenshots/sitemap-workbench.png)

---

## 系统架构

```mermaid
flowchart TD
    U["用户 / CLI / 浏览器"] --> CLI["CLI (交互 REPL / -p print / --coordinator)"]
    U --> WEB["Web 控制台 (Next.js 16 + shadcn/ui 静态导出)"]
    WEB --> AX["oxsy web (axum HTTP + SSE + 同源 CORS 护栏)"]
    AX --> SUP["Session Supervisor (per-slot 队列 / 打断 / 自动续跑)"]
    CLI --> LOOP["Agent Loop (core/agent_loop.rs)"]
    SUP --> LOOP

    LOOP --> PROV["Provider 层"]
    PROV --> P1["Anthropic 兼容客户端 (重试/故障切换)"]
    PROV --> P2["OpenAI 兼容客户端 (/chat/completions, 独立凭据)"]

    LOOP --> CTX["上下文与提示词层 (System Prompt / Compact / Memory / Skill / MCP Slash)"]
    CTX --> MEM[("Memory 存储 ~/.0xsy/memory + .0xsy/memory")]

    LOOP --> ORCH["工具执行编排 (Schema 校验 / Hooks / 权限 / 并发调度 / microcompact 落盘)"]
    ORCH --> T1["内置 25 个工具 (bash/read/write/edit/agent/skill/browser/traffic_*/traffic_annotate/site_map/js_analyze/traffic_replay batch/update_plan/update_topology/blackboard/coverage/memory 等)"]
    ORCH --> T2["MCP Manager (stdio + Streamable HTTP, prompts, listChanged 热更新)"]
    ORCH --> T3["任务注册表 TaskRegistry (后台 Agent / Bash, manifest 与通知)"]

    T1 --> POOL["BrowserPool (按 session 池化 Chrome)"]
    POOL --> SC["Python Sidecar (browser-use 0.13.14, stdio JSON-RPC)"]
    SC --> CH["Chrome 多 Tab (按 owner / tab_handle 隔离绑定)"]
    CH --> TS[("TrafficStore (抓包/WS/JSONL/Repeater/导出)")]
    CH --> SC
    SC --> TS
    TS --> SM["SiteMapStore (浏览器→网站→JS→URL 路线图)"]
    TS --> VULN[("VulnStore (漏洞库/标注/SSE)")]
    T1 --> VULN
    SM --> AX
    TS --> AX
    VULN --> AX
    T2 --> MEXT["外部 MCP Servers"]
    LOOP --> SUB["Subagent Runtime (子 Agent 独立上下文, caller_id 透传)"]
    SUB --> LOOP
    AX --> USAGE[("UsageStore (Token 用量账本)")]
```

**关键工程原则**
1. **工具顺序与缓存前缀稳定**：内置工具按固定顺序注册，新工具只追加尾部；用户图片/工具输出预算按字符与字节预算治理。
2. **会话级常驻事件流**：SSE 与单次 run 解耦，首帧 `hello {epoch, last_seq, reset?}`，断线重连可按 `seq` 回放（`?since=`），重启后 epoch 变化自动重置游标；未知会话 404 且不创建 slot。
3. **隔离靠机制不靠约定**：浏览器靠 `caller_id → owner` Tab 绑定隔离，后台任务靠每会话常驻 `TaskRegistry` 与跨会话聚合查询隔离，项目靠 `project_id` 贯穿会话/流量/漏洞/站点/任务/记忆；配置分层解析在启动/创建上下文时读取，Web 运行期通过 `/api/config` 热更新白名单字段（手改 `settings.json` 不会热更新已运行会话）。

---

## 内置工具

当前内置工具共 **25 个**（固定注册顺序；`structured_output` 在开启结构化输出时作为按需虚拟工具注入，不占固定槽位）：

| # | 工具名 | 说明 |
|---|---|---|
| 1 | `bash` | 执行 shell 命令（超时杀进程组、后台 `run_in_background`、环境变量敏感值过滤、取消可打断） |
| 2 | `read` | 读文件（行分页、图片直读为图像块、PDF 文本/渲染页，外部 poppler 支持） |
| 3 | `write` | 写入/创建文件 |
| 4 | `edit` | 精确字符串替换编辑文件 |
| 5 | `glob` | 按模式匹配文件名（尊重 ignore 规则） |
| 6 | `grep` | 正则内容搜索（`ignore` crate 底层） |
| 7 | `agent` | 派发子 Agent（`subagent_type` / `model` / `effort` / `max_turns` / `run_in_background` / `context` / `isolation`）；`max_turns`（1–500）覆盖本次子 Agent 最大轮数 |
| 8 | `skill` | 调用内置或自定义 Skill（支持 inline / fork 上下文） |
| 9 | `task_output` | 读取后台任务输出（Agent 结果或 Bash 增量 offset 日志，支持阻塞等待，可取消） |
| 10 | `task_stop` | 停止后台任务（Bash 任务终止整个进程树） |
| 11 | `send_message` | 向运行中的子 Agent 发送后续指令 |
| 12 | `browser` | 22 个浏览器动作（含 `find_elements`；自动按调用方 `owner` 隔离标签，支持 `tab_handle` / `state_version` / `include_screenshot` / `browser_session` / 凭据注入） |
| 13 | `traffic_query` | 查询抓包条目（URL、方法、状态、会话、owner、项目/未归属等过滤） |
| 14 | `traffic_get` | 获取某条流量完整请求/响应详情或 WS 帧（含 `body_partial` 请求体不完整告警与 annotations） |
| 15 | `traffic_replay` | 重放请求（支持修改方法/URL/Header/Body、`body_encoding` base64；不完整/CL 不符的 captured body 拒绝原样重放，URL-only 重放归属调用方会话）；**`batch` 批量探测**（与 `id`/`url` 互斥）：`base_url` + `paths` 和/或 `wordlist`（cwd 下 `.0xsy/wordlists/`）、`method`（默认 GET；SRC 仅 GET/HEAD/OPTIONS）、`concurrency` 1–8、`rate_per_sec` 0.5–20（平滑限速）、`timeout_ms` 1–30s、`max_paths` 1–100、`allow_bypass`（红队专用，≤5 个绕过变体）；**要求项目 Scope 已启用**并逐路径/逐跳校验；SRC 拦截 `;.`/幽灵字符等绕过路径（计入 `blocked_bypass`）；先发 `/__oxsy_nf_<8hex>` 基线并按「同状态 ±32 字节或同 sha256」标 `likely_soft_404`；不跟随重定向，记录 `source="path_probe"` 流量，返回 `baseline`/`results`/`interesting`/`rejected_paths`/`blocked_bypass` 紧凑 JSON（≤12KB） |
| 16 | `memory` | 跨会话长期记忆的检索、列出、读取、写入与删除 |
| 17 | `web_search` | 多源联网搜索（Parallel/Exa/AnySearch 免 Key + Tavily/Brave/SearXNG 配 Key），支持 `domains`/`exclude_domains`/`site:`/`recency`/`mode(failover/merge)`，带熔断与域名防截胡 |
| 18 | `web_fetch` | 网页抓取（GitHub/X/arXiv/公众号专用解析 + 本地正文提取 + BM25 `objective` 抽取 + `offset` 分页 + ETag 缓存 + 远程 reader 与浏览器池兜底），`include_images` 可附图给模型看 |
| 19 | `site_map` | 路径路线图只读查询：`overview` / `list_groups`（按 `prefix` 目录聚合下钻）/ `list_endpoints`（`source="js_only"` 找仅在 JS 出现的隐藏接口）/ `list_scripts` / `endpoint_context`（来源 JS 代码片段）；`list_groups` 与 `list_endpoints` 支持 `category_tag` 语义标签过滤（`list/get/add/update/delete/export/upload/auth/other`），端点条目含 `category_tag` 与 `base_inferred`；24KB 输出上限，默认按会话隔离 |
| 20 | `traffic_annotate` | 记录 AI 对某条请求的安全测试结论：`traffic_id`（可选）或 `url`（+ 可选 `method` 默认 GET、`path`，用于未进抓包的手动测试，合成确定性 id 幂等 upsert）+ `category`（`sqli/xss/ssrf/idor/auth_bypass/cmd_injection/path_traversal/upload/info_leak/csrf/other`）+ `verdict`（`confirmed/suspected/not_vulnerable/skipped`），可带 `confidence/param/payload/poc/note/related_traffic_ids`；`poc` 优先为可直接粘贴到 Burp / Yakit 的原始 HTTP/1.1 请求报文，无法构造时报文才退回 curl/脚本（`traffic_id` 模式缺省自动从抓包生成 HTTP 报文或 curl，url 模式自动补最小 HTTP 报文骨架）；按 `(traffic_id, category)` upsert 并持久化到 `<OXSY_HOME>/vulns/vulns.jsonl` |
| 21 | `update_plan` | 主 Agent 维护编号任务计划（仅主 Agent 可用）：`plan` 为完整有序步骤数组（每项 `step`、`status: pending/in_progress/completed`、可选 `note`），每次调用整体替换（`plan: []` 清空）；最多 50 步、最多一个 `in_progress`；发出 `plan` SSE 事件并持久化到 `<session_dir>/<session_id>.plan.json`，前端子 Agent 胶囊与弹层展示 1..N 清单、当前进行中步骤与完成进度 |
| 22 | `update_topology` | 主/子 Agent 增量维护会话网络/攻击拓扑（子 Agent 仅可 upsert `title`/`nodes`/`edges`，`clear`/`remove_nodes`/`remove_edges` 仅主 Agent；会话级写锁防并发丢更新，SSE 顶层事件推送）：`nodes` 按 `id` 增量 upsert（`kind`: domain/dc/host/network/user/group/credential/vuln/flag/other；可选 `ip`/`hostname`/`domain`/`os`/`services`/`status`/`notes`/`tags`），`edges` 按 `(from, to, label)` 增量 upsert（`kind`: attack/network/membership/trust/other；`status`: confirmed/potential/attempted/failed），支持 `remove_nodes` / `remove_edges` / `clear` / `title`；发出 `topology` SSE 事件并持久化到 `<session_dir>/<session_id>.topology.json`，前端路径图「网络拓扑」视图渲染交互拓扑图 |
| 23 | `blackboard` | 会话共享黑板（主 Agent 与所有子 Agent 可用）：`action`: `post`（按 `key` upsert；`title`/`content`/`kind`/`tags`，记录 author/updated_by/version）/ `read`（`key`）/ `list`（`kind`/`limit`/`full`/`since_version`）/ `search`（`query`）/ `delete`（`key`）/ `clear`（仅主 Agent）；持久化 `<session_dir>/<session_id>.blackboard.json`（进程级锁并发安全、最多 200 条、正文 ≤20000 字），`GET /api/sessions/{id}/blackboard` 只读查看，对话侧栏「黑板」页签展示 |
| 24 | `coverage` | SRC 模式路径覆盖台账（仅 SRC 会话可用；红队请求不下发该工具、直接调用返回错误）：`action`: `overview`（统计/覆盖率/按站点分组；空台账或全部 skipped 覆盖率 0%；只读，Plan 模式放行）/ `next`（按风险领取一批 `pending` 路径并原子 claim 为 `in_progress`，10 分钟租约，支持 `site`（匹配 origin/host 子串）/`prefix`/`limit`/`include_assets`；超过 24KB 输出预算的多余领取自动 release 并返回 `omitted_overflow`，`claimed` 等于实际返回数）/ `mark`（批量回填终态 `clean`/`suspected`/`vulnerable`/`skipped`；只允许已有台账 key，未知 site/key 拒绝；校验 caller/10 分钟租约/claimed_by，worker 可回填自己或主 Agent 领取的未过期条目，终态仅回填者本人或主 Agent 可覆写；`clean` 与 `skipped` 必须写 `note`，`vulnerable`/`suspected` 提示并配合 `traffic_annotate`；拒绝 `pending`/`in_progress`；降级为 `clean`/`skipped` 清理旧 verdict/traffic_ids/categories）/ `release`（释放 `in_progress`，静态资源回到 `skipped`）/ `reset`（仅主 Agent，忽略顶层 `site` 过滤并按完整站点地图重建）；保存失败/会话已删除返回错误；持久化 `<session_dir>/<session_id>.coverage.json` |
| 25 | `js_analyze` | JS 攻击面情报提取（第 25 个内置工具）：`action`: `analyze`（默认）/ `extract_endpoints` / `secrets` / `fingerprints` / `chunks` / `favicon_hash`；三类来源：已抓包 JS（`use_captured_js` 默认开、`traffic_id`/`traffic_ids`）、本地目录 `dir`（cwd 内 `*.js`）、远程页面 `url` 或 `script_url`（过 Scope/URL 策略，惰性 webpack `__webpack_require__.u` / Vite `__vite__mapDeps` chunk 自动补抓，最多 30 个；默认最多分析 40 个脚本）；`fetch_missing_chunks`、`max_scripts`（1–100）、`max_bytes`、`timeout_ms`、`persist`（默认 true）参数；端点（`baseURL` 拼接 `base_inferred`、模板 `{param}` 归一、`category_tag` 语义标签）写入路径图；技术栈指纹、掩码凭据候选（`intel:secrets`，最多 50 条、只存掩码）、配置对象（`intel:config`）与域名/子域（`intel:subdomains`）合并写入会话黑板；主 Agent 写入会话拓扑；返回 ≤8KB 紧凑摘要（`scripts_analyzed` / `tech_stack` / `endpoint_stats` / `sample_endpoints` / `secrets_summary` / `subdomains_in_scope` / `hints`）；完整密钥原文不出现在摘要与黑板 JSON |

此外还有按需延迟加载的 **MCP 外部工具**（命名形如 `mcp__<server>__<tool>`，默认走 `tool_search` 发现）与内置/自定义 **斜杠命令 Skill**。

---

## Web 控制台与页面

基于 shadcn 官方 Dashboard 风格搭建的多模块控制台，深浅色主题跟随 `next-themes`，`Ctrl+K` 打开命令面板快速跳转。界面采用**磨砂玻璃（Glassmorphism）**视觉：主面板与侧栏为半透明磨砂背景（`backdrop-filter` 模糊 + 饱和度增强 + 渐变高光/描边），卡片、弹窗、抽屉、下拉/选择/命令面板、输入框等 UI 模块统一为玻璃质感（`globals.css` 中 `--glass-*` 令牌与 `.glass` / `.glass-strong` / `.glass-bar` / `.glass-input` / `.glass-overlay` 工具类，深色/浅色两套配色，并在不支持 `backdrop-filter` 的浏览器自动回退为不透明背景）；同时适配手机与平板（`width=device-width` viewport、<768px 侧栏切换为抽屉、响应式网格/全宽详情抽屉/表格横向滚动）。背景采用**单色简约**风格（按用户要求去除五彩光斑）：深色主题为近黑中性底 + 极淡的白色点阵与顶部柔光，浅色主题为中性灰白底；主面板为低不透明度玻璃（`glass-panel`，3% 白 + `blur(40px)`），卡片/弹窗为 8% 半透明白玻璃（`blur(16px) saturate(150%)`、1px 白边、18px 圆角、柔和黑色阴影），只保留状态徽章的语义色。

| 路由 | 模块 | 主要功能 |
|---|---|---|
| `/` | 概览 | 平台工作台入口与运行概况（当前项目范围、会话、任务、用量摘要） |
| `/projects/` | 项目 | 项目管理与项目工作区：项目卡片/统计（会话数、漏洞数、流量数）、新建/编辑/删除（非空 force 确认）、**授权范围（Scope）编辑器**（域名 / 排除域名 / CIDR / 端口 / `allow_ip_direct`）、进入项目后按项目工作目录与数据筛选 |
| `/files/` | 文件 | 当前项目工作目录只读浏览：项目选择、面包屑与上一级、目录筛选、图标/大小/符号链接标记；右侧预览 Markdown/文本、二进制提示、截断提示与复制路径 |
| `/chat/` | 对话 | Markdown/GFM 渲染、思维链时间线、工具调用链（运行中异步子 Agent 显示「子 Agent 运行中」）、模型与推理档位选择、附件多模态、子 Agent 胶囊与对话抽屉（运行中轮询部分 transcript、优先展示完整 transcript）、内嵌流量面板、`ContextMeter`、搜索/重命名/Fork/重试/中断恢复、可拖动「路径路线图」浮窗（网站路径 / 网络拓扑 / **JS 情报** 三视图）、**权限审批卡片队列**（`permission-approval-card`，允许一次 / 本会话允许 / 拒绝）、项目 Scope 徽标与模式徽章、`/traffic/?entry=` 定位 |
| `/traffic/` | 流量 | 全量抓包表格与实时 SSE、项目筛选（当前/全部/未归属）、来源筛选（浏览器 / Agent / Repeater，服务端 `source` 过滤，含 `path_probe`）、`?entry=<id>` 直接定位条目、请求/响应查看、Repeater、复制 cURL/Python、按项目与筛选导出 HAR（含 `_source`/`_owner`）、WS 帧、「发给 Agent 分析」；AI 漏洞标注 chips、结论/类型筛选与详情「AI 测试记录」 |
| `/vulns/` | 漏洞库 | AI 写入的漏洞/测试结论实时看板：项目筛选与项目徽标、统计卡（已确认/可疑/未发现/跳过）、结论/类型/会话/未归属/搜索筛选、分面计数、证据/Payload/可直接复现 PoC 详情抽屉（一键复制）、关联流量跳转（`/traffic/?entry=<id>`）、实时 SSE 与删除/改结论 |
| `/agents/` | Agents | 查看内置与自定义子 Agent 定义（提示词、工具白名单、模型等）；内置徽标由 `/api/meta` 的 `builtin` 字段驱动 |
| `/skills/` | 技能 | 查看可用 Skill 清单与说明 |
| `/tools/` | 工具 | 查看当前注册的全部工具（含 MCP 动态工具）与 schema 说明 |
| `/mcp/` | MCP | MCP 服务器管理：状态、延迟、错误、工具/Prompts 列表、重连、启用/禁用 |
| `/tasks/` | 任务 | 跨会话子 Agent 与后台 Bash 任务看板、实时日志 tail 抽屉、进程停止；Agent 任务详情显示轮次/Tokens 与子 Agent 专属文案 |
| `/usage/` | 用量 | AI 用量监测：KPI 卡片（Token/缓存/调用次数/命中率）、每日堆叠趋势、按模型/项目/会话/Agent/来源分组、调用明细分页、CSV 导出与时间/项目/模型/来源筛选 |
| `/settings/` | 设置 | 查看并编辑模型、推理、权限、压缩、Shell、浏览器与重试等运行参数（含「子 Agent 最大轮数」`subagent_max_turns`；调 `/api/config`，支持热更新字段与重启提示） |

---

## 快速上手

### 环境要求
- **Rust 工具链**：支持 Rust 2024 edition 的稳定版（推荐 1.100+，`rustup` 安装）。
- **Python 与 uv**：Python 3.12+；推荐安装 [`uv`](https://github.com/astral-sh/uv)（sidecar 依赖 `browser-use==0.13.14` 已通过 `browser/pyproject.toml` 与 `uv.lock` 锁定）。
- **Node.js**（仅修改前端源码时需要）：Node 20+；仓库已内置预构建好的 `web/out`，**不装 Node 也能直接启动 Web 控制台**。
- **可选 `poppler-utils`**：提供 `pdftotext` / `pdftoppm` / `pdfinfo` 供 `read` 读取 PDF（Ubuntu/WSL：`sudo apt-get install -y poppler-utils`；中文字体建议安装 `fonts-noto-cjk` 避免截图缺字）。
- 支持 **Linux / WSL2** 与 **Windows 10/11 原生** 运行（浏览器 sidecar 对两者均有专门适配）。

### 方式一：Linux / WSL2（推荐）
```bash
# 1. 克隆仓库
git clone https://github.com/0xSY-SEC/0xSY-Agent.git
cd 0xSY-Agent

# 2. 准备浏览器 sidecar Python 环境（生成 browser/.venv）
cd browser
uv sync
uv run playwright install chromium
cd ..

# 3. 编译 Rust 后端（默认内置 ./web/out 静态前端，无需 npm）
cargo build

# 4. 通过环境变量传入模型网关与凭证（不要写进仓库文件）
export ANTHROPIC_API_KEY="你的 API Key"
export ANTHROPIC_BASE_URL="你的 Anthropic 兼容网关地址"   # 例如 http://127.0.0.1:3425
export OXSY_MODEL="你的模型 ID"

# 可选：OpenAI 通道使用独立凭证（不会回退 Anthropic 配置）
export OPENAI_API_KEY="你的 OpenAI Key"
export OPENAI_BASE_URL="https://api.openai.com/v1"

# 可选：允许跨源访问 Web API 的完整 Origin 白名单（逗号分隔；默认只允许同源）
export OXSY_CORS_ORIGINS="https://your-console.example.com"

# 如需浏览器访问本机/局域网授权靶场（默认开启私网拦截防 SSRF）：
export OXSY_BROWSER_BLOCK_PRIVATE=0

# 5. 启动 Web 控制台（建议默认只监听 127.0.0.1）
./target/debug/oxsy web --host 127.0.0.1 --port 8787 --static-dir ./web/out

# 可选：强制 Web 访问令牌（未配置时自动生成并写入 <OXSY_HOME>/web-token，0600，启动时打印一次）
# 浏览器打开 http://127.0.0.1:8787/?token=<token> 登录后写入 HttpOnly Cookie（oxsy_token）
./target/debug/oxsy web --host 127.0.0.1 --port 8787 --static-dir ./web/out --require-token
```
在浏览器打开 **http://localhost:8787** 即可使用（WSL2 中运行时 Windows 浏览器直接访问 `localhost:8787` 即可）。默认仅监听回环地址；如需在局域网/远程访问，请加 `--require-token`（或设置 `OXSY_WEB_REQUIRE_TOKEN=1` / `OXSY_WEB_TOKEN`），否则绑定非回环地址时启动仅打印安全告警。

### 方式二：Windows 原生运行
Windows 原生浏览器 sidecar 使用独立的 **`.venv-win`**（切勿指向 WSL 的 `browser/.venv`！）：

```powershell
# 1. 在 PowerShell 中准备 Windows 独立虚拟环境（自动使用 uv / pip，安装锁定依赖与浏览器）
powershell -ExecutionPolicy Bypass -File .\scripts\win_smoke_setup.ps1 -BrowserDir "$PWD\browser"

# 2. 编译 Rust 二进制（需 MSVC 工具链 Build Tools）
cargo build

# 3. 指定 Windows 原生 sidecar 解释器与工作目录
$env:OXSY_BROWSER_DIR = "$PWD\browser"
$env:OXSY_BROWSER_PYTHON = "$PWD\browser\.venv-win\Scripts\python.exe"
$env:ANTHROPIC_API_KEY = "你的 API Key"
$env:ANTHROPIC_BASE_URL = "你的 Anthropic 兼容网关地址"
$env:OXSY_MODEL = "你的模型 ID"
$env:OXSY_BROWSER_BLOCK_PRIVATE = "0"

# 4. 启动 Web
.\target\debug\oxsy.exe web --host 127.0.0.1 --port 8787 --static-dir "$PWD\web\out"
```

### 前端源码修改后重新构建静态产物
```bash
cd web
npm ci
npm run build:static    # NEXT_EXPORT=1 next build，产物输出到 web/out
# 质量检查：npm run typecheck && npm run lint
cd ..
```

### CLI 命令速查
编译产物为 `oxsy`（或 `target/debug/oxsy.exe`）：

| 命令 | 说明 |
|---|---|
| `./target/debug/oxsy` | 进入交互式终端对话（REPL） |
| `./target/debug/oxsy -p "帮我分析当前目录"` | 单轮 headless 输出（stdout 只输出最终回复文本，工具活动走 stderr，适合脚本调用） |
| `./target/debug/oxsy -c` / `--continue` | 继续当前工作目录最近一次的会话 |
| `./target/debug/oxsy --resume <SESSION_ID>` | 按会话 ID 恢复指定会话 |
| `./target/debug/oxsy --model <MODEL> --max-turns 30` | 覆盖本次运行的模型与最大轮数（全局参数） |
| `./target/debug/oxsy --coordinator` | 以纯调度 coordinator 模式运行 |
| `./target/debug/oxsy --engagement-mode src` | 以 SRC 模式（逐路径安全评审，禁止后利用）运行；默认 `red_team` |
| `./target/debug/oxsy web --port 8787 --host 127.0.0.1` | 启动 Web 服务（`--static-dir` 指定静态资源目录，默认 `./web/out`；`--require-token` 强制 Web 访问令牌） |

> **CLI 协作取消（Ctrl-C）**：REPL 与 `-p` headless 模式下按一次 Ctrl-C 会设置协作取消标志——停止当前模型流与子进程（如 bash 进程组）、保留已完成的会话历史并回到提示符（REPL）或标注 `interrupted` 后退出（`-p`），不会直接杀掉整个进程；REPL 提示符下 Ctrl-C 仅清空当前输入行。非交互 stdin 下的 `Ask` 权限审批一律 fail-closed 拒绝；交互 TTY 会在 stderr 提示 `[y] 一次 / [a] 本会话允许同类调用 / [N] 拒绝`。

---

## 配置说明

### 配置优先级（低到高）
1. 内置默认值
2. 用户级配置文件 `~/.0xsy/settings.json`（`~` 为 `$HOME`，Windows 为 `%USERPROFILE%`；或 `OXSY_HOME` 指定根目录）
3. 项目级配置文件 `<工作目录>/.0xsy/settings.json`
4. 环境变量（`OXSY_*`、`ANTHROPIC_*`、`OPENAI_*` 及各服务 API Key 环境变量）
5. CLI 命令行参数（`--model`、`--max-turns` 等）

> **密钥约定**：API Key 与网关地址**不设硬编码默认值**；Anthropic 通道的 `api_key` 只从环境变量/运行时参数读取，不会写入日志、不会通过 `/api/config` 暴露；OpenAI 独立配置（`openai_api_key`/`openai_base_url`）与搜索源 `api_key` 可写入 `settings.json`（仍不会通过 `/api/config` 暴露）。`settings.json` 中 HTTP MCP 的 Token 请用 `"${ENV_NAME}"` 引用而不是明文。

### 常用环境变量

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `ANTHROPIC_API_KEY` | 无 | Anthropic 兼容通道 API Key（必填，除非网关免鉴权） |
| `ANTHROPIC_BASE_URL` | SDK 默认 | Anthropic 兼容网关根地址（如内网网关 `http://127.0.0.1:3425`） |
| `OXSY_MODEL` | `claude-opus-5-5` | 默认模型 ID；以 `openai/` 开头时自动走 OpenAI 兼容通道并剥掉前缀 |
| `OXSY_REASONING_EFFORT` | `none` | 推理强度：`none` / `low` / `medium` / `high` / `xhigh` / `max` |
| `OXSY_MAX_TURNS` | `50` | 单次任务最大工具轮数（主 Agent 循环） |
| `OXSY_SUBAGENT_MAX_TURNS` | `50` | 子 Agent 默认最大工具轮数（1–500；`agent` 工具 `max_turns` 参数与 Agent 定义 frontmatter `max_turns` 可覆盖；同 settings `subagent_max_turns`） |
| `OXSY_PERMISSION_MODE` | `bypassPermissions`（代码默认见说明） | 权限模式：`default` / `acceptEdits` / `plan` / `bypassPermissions` / `dontAsk` |
| `OXSY_PROVIDER` | 自动 | 设为 `openai` 强制使用 OpenAI 兼容 provider，设 `anthropic` 强制使用 Anthropic 通道 |
| `OPENAI_API_KEY` / `OPENAI_BASE_URL` | 无 | OpenAI 兼容端点独立 Key 与根地址（如 `https://api.openai.com/v1`），不回退 Anthropic 配置 |
| `OXSY_CORS_ORIGINS` | 空（仅同源） | 允许跨源访问 Web API 的完整 Origin 白名单（逗号分隔）；未列出的跨源请求返回 403 |
| `OXSY_WEB_TOKEN` | 无 | 可选 Web 访问令牌；设置后所有 `/api/*`（除 `/api/health*` 与 OPTIONS 预检）须携带令牌：`Authorization: Bearer` / `X-OXSY-Token` / `?token=`（或 `?access_token=`）/ `oxsy_token` Cookie，常量时间比较；未设置且 `<OXSY_HOME>/web-token` 不存在时保持兼容 |
| `OXSY_WEB_REQUIRE_TOKEN` | 未设置 | 设为 `1`/`true`/`yes`/`on` 强制访问令牌（等价 `--require-token`）：无令牌时自动生成随机令牌并写入 `<OXSY_HOME>/web-token`（模式 0600），启动时打印一次；任意页面 `?token=` 认证成功会下发 `oxsy_token=<token>; HttpOnly; SameSite=Strict; Path=/` Cookie |
| `OXSY_APPROVAL_TIMEOUT_SECS` | `120` | Web 交互式权限审批等待秒数（须为正整数，非正数回退默认值）；超时按拒绝处理且 `permission_resolved` 的 `decision` 为 `timeout` |
| `OXSY_ALLOWED_CWD_ROOTS` | 空（仅服务启动目录子树） | 额外允许作为项目工作目录（`cwd`）的根目录（`;` 分隔；仍拒绝根目录/系统目录并以 canonicalize 防符号链接逃逸） |
| `OXSY_LLM_MAX_RETRIES` | `4` | 单次模型请求最大重试次数（指数退避 + 抖动） |
| `OXSY_LLM_RETRY_BASE_MS` / `OXSY_LLM_RETRY_MAX_MS` | `500` / `15000` | 重试退避起始与最大间隔（毫秒） |
| `OXSY_LLM_RETRY_MID_STREAM` | `false` | 流式已输出部分内容后断连是否允许重试 |
| `OXSY_LLM_FALLBACK_MODELS` | 空 | 故障切换备用模型链（逗号分隔模型 ID，重试耗尽后依次切换） |
| `OXSY_BROWSER_BLOCK_PRIVATE` | `true` | 是否拦截私网/回环 IP（云元数据 `169.254.0.0/16` 默认仍拦截，需另设 `OXSY_BROWSER_ALLOW_METADATA=true` 才解除；仅对已授权本地靶场可关闭） |
| `OXSY_BROWSER_ALLOW_METADATA` | `false` | 显式允许访问云元数据地址（默认 false；`block_private=false` 也不会自动放行元数据） |
| `OXSY_BROWSER_ALLOW_DOMAINS` / `OXSY_BROWSER_BLOCK_DOMAINS` | 空 | 浏览器域名白/黑名单（逗号分隔，支持通配） |
| `OXSY_BROWSER_MAX_TABS` | `16` | 单个浏览器实例最大标签数（限制多 Agent 并发开页规模） |
| `OXSY_BROWSER_MAX_INSTANCES` | `8` | 浏览器池最大 Chrome 实例数 |
| `OXSY_BROWSER_IDLE_TIMEOUT_MS` | `600000` | 空闲浏览器回收时间（0 表示不回收） |
| `OXSY_TRAFFIC_SCRIPT_MAX_BODY_BYTES` | `5242880` | `Script`/JS 响应体抓包保留上限（默认 5MB；其余响应类型沿用 256KB 默认上限） |
| `OXSY_SITEMAP_ENABLED` | `true` | 是否启用路径路线图自动采集与 `site_map` 工具 |
| `OXSY_SITEMAP_PERSIST` | `true` | 是否把路线图结构化索引（不含 JS 源码）持久化到 `<OXSY_HOME>/sitemap/` |
| `OXSY_ENGAGEMENT_MODE` | `red_team` | 新会话默认工作模式：`red_team`（红队，完整利用与后渗透）或 `src`（逐路径安全评审）；同 settings `engagement_mode` 与 `--engagement-mode` |
| `OXSY_HOME` | `~/.0xsy` | 会话、缓存、流量落盘、漏洞库、长期记忆等数据根目录 |
| `OXSY_MEMORY_AUTO_EXTRACT` | `1`（同 settings `memory_auto_extract`） | 成功主轮后后台提取项目长期记忆 |
| `OXSY_MEMORY_AUTO_CONSOLIDATE` | `1`（同 settings `memory_auto_consolidate`） | 项目记忆增长后自动整理 |
| `TAVILY_API_KEY` / `BRAVE_API_KEY` / `BRAVE_SEARCH_API_KEY` | 无 | 配置后对应 Keyed 搜索源自动排入候选链前列（`EXA_API_KEY` / `PARALLEL_API_KEY` / `ANYSEARCH_API_KEY` 同理） |
| `SEARXNG_URL` / `SEARXNG_TOKEN` | 无 | 自建 SearXNG 地址与可选 Token（加入 Keyed 候选源） |
| `OXSY_SEARCH_MODE` | `failover` | 搜索路由模式：`failover`（单源成功即返回）或 `merge`（多源并发 RRF 合并） |
| `OXSY_SEARCH_PRIORITY` / `OXSY_SEARCH_DISABLED` | 空 | 逗号分隔的搜索源优先级覆盖与禁用列表（如 `parallel,tavily`） |
| `OXSY_SEARCH_ALLOW_FREE_FALLBACK` | `true` | 无 Keyed 源时是否允许使用免 Key 公共源兜底 |
| `OXSY_FETCH_MAX_CHARS` / `OXSY_FETCH_CACHE_TTL_SECS` | `12000` / `600` | `web_fetch` 默认返回最大字符数（≤30000）与缓存 TTL 秒数 |
| `OXSY_FETCH_REMOTE_FALLBACK` / `OXSY_FETCH_BROWSER_FALLBACK` | `true` / `true` | 是否开启远程 reader / 浏览器池兜底（内网 URL 始终跳过远程兜底） |
| `OXSY_JINA_BASE_URL` / `JINA_API_KEY` | `https://r.jina.ai` | 自定义远程 reader 兼容端点与可选 Token |

### `settings.json` 示例
放在 `~/.0xsy/settings.json` 或项目 `<cwd>/.0xsy/settings.json`：

```json
{
  "model": "你的模型 ID",
  "reasoning_effort": "medium",
  "max_turns": 60,
  "subagent_max_turns": 50,
  "permission_mode": "bypassPermissions",
  "browser": {
    "headless": true,
    "block_private": false,
    "max_tabs": 16,
    "idle_timeout_ms": 600000
  },
  "search": {
    "mode": "failover"
  },
  "fetch": {
    "max_chars": 12000,
    "browser_fallback": true
  },
  "mcp_servers": {
    "local-tools": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
    },
    "remote-lab-mcp": {
      "url": "https://mcp.example.com/mcp",
      "transport": "streamable-http",
      "headers": {
        "Authorization": "Bearer ${MCP_TOKEN}"
      }
    }
  },
  "llm_max_retries": 4,
  "llm_fallback_models": ["备用模型ID-1", "备用模型ID-2"]
}
```

> **Web 设置页保存说明**：`/settings/` 保存的白名单参数会原子合并写入 `~/.0xsy/settings.json`（保留 `mcp_servers` 等其它配置，绝不写入 `api_key`）。模型、推理强度、压缩阈值（`auto_compact_threshold_tokens` 现为模型无窗口元数据时的兜底阈值）等白名单内可热更新字段即时作用于后续运行；`hooks`、`max_result_size_chars` 等不在 `/api/config` PUT 白名单（手改 `settings.json` 不会热更新已运行 Web 会话）；需要重启的字段会在保存结果中明确提示；会话级模型/推理 override 不会被全局热更新覆盖。

---

## 安全边界与护栏

渗透测试工具天然具有攻击性，本项目在默认配置下提供多层护栏，**请勿在未授权目标上关闭这些护栏**：

- **授权范围（Scope）硬门**：项目可配置 `ScopePolicy`（`domains` / `exclude_domains` / `cidrs` / `ports` / `allow_ip_direct`，会话级 `SessionMeta.scope` 可覆盖），启用后对 `browser`（navigate/new_tab/download）、`web_fetch`（初始 URL、逐跳重定向、图片 URL 与兜底）、`traffic_replay`（单次与 batch、逐跳重定向）、`bash`（命令 URL 预检 + 本地捕获代理 HTTP/CONNECT 逐请求校验）与 `js_analyze` 远程抓取执行 `out of scope` 拦截；子 Agent 自动继承且模型不可篡改。详见「项目 / 会话授权范围（Scope）」。**bash 残余风险**：命令文本预检只识别字面 `http(s)://` URL，变量拼接/base64/脚本内生成 URL、非 HTTP 协议、原始套接字或 `--noproxy` 直连可绕过文本与代理层约束；高安全场景请勿向不可信任务开放 `bash`，并配合网络层 egress 控制。
- **授权范围与网络边界**：`OXSY_BROWSER_BLOCK_PRIVATE=true` 默认拦截私网/回环地址，云元数据地址 `169.254.0.0/16` 默认拦截（`block_private=0` 也不会放行；仅显式 `OXSY_BROWSER_ALLOW_METADATA=true` 可解除，请勿在真实云主机上开启）；仅对已授权的本地/内网靶场才应设置 `OXSY_BROWSER_BLOCK_PRIVATE=0`。`web_fetch` 的远程 reader 兜底自动跳过 localhost 与内网 IP（当前判断基于主机名字符串与策略，非完整 DNS 解析）。
- **Replay 重定向逐跳校验**：`traffic_replay` 的 HTTP 引擎对每一跳重定向重新执行 URL 策略校验，防止通过 302 跳转绕过私网限制；浏览器引擎禁止自动重定向。
- **域名白/黑名单**：`OXSY_BROWSER_ALLOW_DOMAINS` / `OXSY_BROWSER_BLOCK_DOMAINS` 在工具层限制浏览器可访问域名。
- **权限与 Hooks**：`default` / `acceptEdits` / `plan` / `bypassPermissions` / `dontAsk` 五种权限模式；文件工具权限按 cwd canonicalize（含 symlink 解析），`glob`/`grep` 继承 `read(...)` deny；支持 PreToolUse / PostToolUse Hooks。**交互式权限审批闭环**：`Ask` 决策在 Web 端发布 SSE `permission_request`（`request_id` / `tool_name` / `reason` / `summary` / `expires_at_ms`）并在会话事件流等待 `POST /api/sessions/{id}/permission`（`{"request_id","decision":"allow"|"allow_session"|"deny"}`；200 成功 / 400 参数错 / 404 未知请求或跨会话 / 409 过期或已解决），解决后发布 `permission_resolved`（`decision`: `allow` / `allow_session` / `deny` / `timeout` / `cancelled`），等待超时由 `OXSY_APPROVAL_TIMEOUT_SECS`（默认 120s）控制并拒绝该调用，`allow_session` 记住「工具 + 归一化 subject」供本会话同类调用自动放行；前端对话页显示权限审批卡片队列（`permission-approval-card`，允许一次 / 本会话允许 / 拒绝，双击防重复提交）。CLI 交互 TTY 在 stderr 提示 `y` 一次 / `a` 本会话 / 其他拒绝，非 TTY 立即 fail-closed 拒绝。`bypassPermissions` 不触发审批（deny 规则仍优先）。
- **敏感凭据与脱敏**：`sensitive_data` / `OXSY_SECRET_*` 注入浏览器表单而不落盘；工具输出与流量视图自动脱敏敏感头；`bash` 默认过滤敏感环境变量。
- **Web 控制台边界**：移除宽松 CORS，默认仅允许同源访问（`OXSY_CORS_ORIGINS` 显式白名单）；`GET /api` 等未知 API 返回 JSON 404；附件上传拒绝 HTML/SVG/JS 等主动内容类型，下载强制 `nosniff` 与 `Content-Security-Policy: sandbox`；附件响应不暴露本机路径。
- **提示词与配置文件**：`CLAUDE.md` 的 `@include` 仅允许 cwd 或 `~/.0xsy` 内文件，越界与 symlink 逃逸拒绝。
- **导出与流式加固**：`curl` / `python` 导出遇到 `body_truncated` / `body_partial` / `body_unavailable` 请求或响应时在首部加 `# WARNING:` 注释；base64 请求体解码失败时省略请求体并加 `# WARNING:`/`# NOTE:`（不再把 base64 文本当请求体发送）；`/api/traffic/stream` 广播 `Lagged` 时丢弃过期缓冲并发送 `clear` + 全量 `update` 重同步，客户端断开时立即退出转发任务。
- **控制台访问控制与访问令牌**：Web 控制台**未内置账号体系**，默认应只监听 `127.0.0.1`；可选令牌认证：设置 `OXSY_WEB_TOKEN` 或写入 `<OXSY_HOME>/web-token` 即对所有 `/api/*`（`/api/health*` 与 OPTIONS 预检豁免）生效，`--require-token` / `OXSY_WEB_REQUIRE_TOKEN=1` 为强制模式（缺省时自动生成随机令牌写入 `<OXSY_HOME>/web-token`（0600）并在启动时打印一次）。令牌可通过 `Authorization: Bearer <token>`、`X-OXSY-Token`、`?token=`（或 `?access_token=`）或 `oxsy_token` Cookie 提交；在任意页面（如 `/?token=<token>` 或 `/api/meta?token=<token>`）用有效 `?token=` 认证成功会下发 `Set-Cookie: oxsy_token=<token>; HttpOnly; SameSite=Strict; Path=/`，后续同源请求自动携带。绑定非回环地址且无令牌时启动**仅打印告警不阻止**；远程访问仍建议置于受控网络与反向代理鉴权之后，切勿直接暴露到公网。
- **数据隔离**：项目间会话、漏洞、流量、站点地图、任务与记忆按 `project_id` 隔离；删除项目支持 `force`（证据转未归属）与 `purge`（物理删除）两档语义。

---

## 项目目录结构

```text
0xSY-Agent/
├── Cargo.toml / Cargo.lock       # Rust crate 配置与锁定依赖（二进制名 oxsy）
├── src/
│   ├── main.rs                   # CLI 入口（交互 / -p / --continue / --resume / --coordinator / web）
│   ├── config.rs                 # 三层 settings + env 合并配置（Config / FileSettings）
│   ├── projects.rs               # Project 模型/ProjectStore、默认项目、旧会话迁移与项目统计
│   ├── usage.rs                  # Token 用量账本：UsageRecord/UsageMeta/UsageStore（JSONL、过滤、聚合、CSV）
│   ├── vulns.rs                  # 漏洞库：VulnStore、分类/结论枚举、分面计数、合成 manual traffic id
│   ├── plan.rs / topology.rs     # 会话任务计划与网络/攻击拓扑（解析、校验、原子落盘 <session_id>.plan.json / .topology.json）
│   ├── blackboard.rs             # 会话共享黑板（按 key upsert 条目、version/author、并发锁、<session_id>.blackboard.json）
│   ├── engagement.rs             # 工作模式枚举 EngagementMode（red_team / src，解析与 serde）
│   ├── scope.rs                  # 项目/会话授权范围硬门 ScopePolicy（域名/排除域名/CIDR/端口/裸IP 开关、URL 与 bash 命令校验）
│   ├── coverage.rs               # SRC 路径覆盖台账（风险排序、claim/租约、mark 校验、<session_id>.coverage.json）
│   ├── session.rs / session_meta.rs  # 会话持久化（原子写）、元数据（标题、cwd、project_id）与迁移
│   ├── core/                     # Agent 主循环 (agent_loop)、AgentContext、事件定义、工具编排
│   ├── tools/                    # 25 个内置工具实现（含 js_analyze）、Tool trait、ToolRegistry、orchestrator
│   ├── agents/                   # 子 Agent 定义解析、注册表（general-purpose/explore/research/recon）与运行时（派生上下文、报告防伪造包装）
│   ├── skills/                   # Skill 定义、注册表（内置 + 文件目录）与展开/斜杠命令
│   ├── mcp/                      # MCP 客户端（stdio + Streamable HTTP）、连接池管理、工具桥接
│   ├── providers/                # Anthropic 客户端 (llm.rs)、OpenAI 客户端 (openai.rs)、模型目录与重试
│   ├── context/                  # Token 估算、microcompact、自动 compact 压缩（9 段渗透摘要 + 保留尾部原文段 + transcript 回读）
│   ├── prompts/                  # 静态/动态系统提示词组装（授权渗透身份、主/Worker 分流、去重）
│   ├── jsintel/                  # JS 攻击面情报引擎（eval 常量/模板/baseURL 推断与 chunk 映射、fingerprint、secrets 掩码、config）
│   ├── cli/                      # 交互 REPL / -p headless、CtrlCWatcher 协作取消与 TTY 权限审批 CliPrompter
│   ├── browser/                  # BrowserPool、BrowserManager、sidecar stdio JSON-RPC 客户端、URL 策略
│   ├── traffic/                  # TrafficStore、Repeater 重放引擎、HAR/cURL/Python 导出
│   ├── search/                   # web_search 多源引擎、查询解析、RRF 排序、熔断器、6 个 provider
│   ├── fetch/                    # web_fetch 抓取瀑布、HTML 提取、BM25、缓存、站点解析与浏览器兜底
│   ├── sitemap/                  # 路径路线图：JS 端点提取、URL 归一、索引/配额/落盘、site_map 工具、HTTP/SSE 路由
│   ├── web/                      # axum Web 服务：REST API、SSE、会话 supervisor、流量/漏洞/浏览器/MCP/任务/用量接口
│   ├── permissions.rs / hooks.rs / memory.rs / memory_auto.rs / tasks.rs / attachments.rs  # permissions.rs 含 ApprovalBroker（交互审批挂起/超时/allow_session）
│   └── ...
├── browser/
│   ├── pyproject.toml / uv.lock   # Python 依赖锁定（browser-use==0.13.14 等）
│   ├── oxsy_browser/             # sidecar 源码：JSON-RPC server、Chrome 启动、引擎、TabScope、抓包、安全
│   ├── smoke_test.py             # 基础冒烟测试（123 项）
│   ├── smoke_test_ext.py         # 扩展测试（141 项：动作/抓包/接管/策略等）
│   ├── smoke_test_owners.py      # 多 owner Tab 隔离专项测试（61 项）
│   ├── smoke_test_input.py       # 人机接管粘贴/按键输入专项测试（31 项）
│   └── smoke_test_view.py        # 浏览器实时画面 view RPC 专项测试（99 项：mock 70 + 真 Chrome 29）
├── web/
│   ├── src/                      # Next.js 16 App Router 源码（shadcn/ui 组件、页面与 SSE 流逻辑、路径图 JS 情报视图、权限审批卡片）
│   └── out/                      # 已预构建好的静态前端（oxsy web 默认直接伺服）
├── scripts/                      # API/UI E2E、多 Agent 隔离测试、mock 网关、本地靶场站点
├── docs/
│   ├── design/                    # 开发设计文档分册（架构、Agent、工具层、Web、浏览器、批次记录）
│   ├── plans/                     # 已落地功能的施工规格书
│   ├── 开发规范/                  # 后端规范、前端规范、测试指南
│   ├── 参考/                      # HTTP API 参考
│   └── screenshots/               # README 展示的真实控制台截图
├── scripts/                      # API/UI E2E、多 Agent 隔离测试、mock 网关、本地靶场站点
├── AGENTS.md                     # 开发入口：文档地图与硬性约束
├── CONTRIBUTING.md               # 贡献指南
├── CHANGELOG.md                  # 变更记录
├── BUG文档.md                    # 当前已知 BUG 清单
├── 开发设计文档.md                # 设计文档索引（分册在 docs/design/）
└── browser/README.md             # 浏览器 sidecar 说明
```

---

## 测试与验收

```bash
# 1. Rust 全量单元与集成测试（全部离线 mock 不依赖外网；当前主干实际运行：1460 lib + 5 bin = 1465 全绿（上一轮 1451 lib + 5 bin = 1456；本批次新增模型窗口目录解析 / 窗口相对压缩阈值 / model_limits 配置合并 / microcompact 9/10 门槛 / 子 Agent model_limits 继承 / compact_threshold 解析值测试））
cargo test

# 2. Sidecar Python 冒烟测试（Linux/WSL，需先 uv sync）
cd browser
uv run python test_traffic_unit.py   # 29 项抓包编解码 / multipart 文件回补单元测试
uv run python smoke_test.py          # 123 项基础动作、生命周期与原生表单文件上传抓包
uv run python smoke_test_ext.py      # 141 项扩展：流量、接管、策略、多模态等
uv run python smoke_test_owners.py   # 61 项多 owner 标签隔离并发专项
uv run python smoke_test_input.py    # 31 项人机接管键盘/粘贴输入专项
uv run python smoke_test_view.py     # 99 项实时画面 view RPC（mock 70 + 真 Chrome 29）
cd ..

# 3. 前端类型与静态检查
cd web && npm ci && npm run typecheck && npm run lint
```

`scripts/` 下提供的独立验收脚本（Python 3 标准库或项目 `.venv` 内 Playwright）。以下需要访问后端的 API/E2E 脚本（`api_e2e_suite.py`、`wave123_e2e_suite.py`、`tab_isolation_e2e.py`、`search_e2e.py`、`sitemap_view_e2e.py`）在创建会话前会先 `GET /api/projects` 取得默认/首个项目 id（没有项目时创建临时项目），再带 `project_id` 调用 `POST /api/sessions`，以兼容当前后端契约；`js_intel_e2e.py` 与 `sitemap_view_e2e.py` 等自带隔离实例的脚本会自起临时 `OXSY_HOME` + 随机回环端口，不触碰线上 18080 与 `~/.0xsy`；其余脚本需先启动可用的 `oxsy web`：

| 脚本 | 用途与运行方式 |
|---|---|
| `scripts/api_e2e_suite.py` | API 端到端套件：`python3 scripts/api_e2e_suite.py --base-url http://127.0.0.1:8787 [--gateway-check]`；支持 `--self-test` 离线自检 |
| `scripts/ui_e2e_playwright.py` | Web 控制台 Playwright 回归（路由、主题、移动端无溢出、只读护栏、Mock SSE、可选真实网关 `--gateway-check`） |
| `scripts/wave123_e2e_suite.py` | 确定性平台能力验收（后台 Bash、附件/PDF、会话搜索/Fork/恢复、MCP HTTP、Memory、结构化输出、OpenAI provider，需指定 `--binary`） |
| `scripts/tab_isolation_e2e.py` | 真 Chrome 主/子 Agent 并发 Tab 隔离实测（验证点击计数不串台与流量 `owner` 归属） |
| `scripts/mock_e2e_backends.py` | 三合一 mock 后端（脚本化 Anthropic 网关、Streamable HTTP MCP 服务、OpenAI 流式服务），`--self-test` 自检 |
| `scripts/mock_llm_gateway.py` | LLM 重试 / 429 / 500 / 备用模型切换专用 mock 网关 |
| `scripts/test_site_server.py` | 本地实验靶场 HTTP 站点（表单、下载、跳转、大响应等），支持 `--self-test` |
| `scripts/search_e2e.py` | 联网搜索/抓取验收：`--self-test` 离线自检、`--mock` 本地模拟全链路、`--real` 公网免 Key 真实源验收（支持 `--binary` 指定二进制） |
| `scripts/sitemap_view_e2e.py` | 地址栏/标签页与 JS 路径路线图隔离端到端验收（WSL 自起独立 `OXSY_HOME` + 随机端口临时实例与本地靶站，真实 Chrome 验证路线图接口与 AI `site_map` 工具；`--skip-ai` 可跳过模型调用） |
| `scripts/js_intel_e2e.py` | **Wave 3 C2 攻击面测绘本地 mock 靶站 E2E 验收**（Python 标准库 + 可选 Playwright）：自起隔离 `OXSY_HOME` 临时目录 + 随机端口 `oxsy web` + mock 靶站（HTML/webpack runtime `__webpack_require__.u`/业务 JS/懒加载 chunk/inline/`/prod-api` 接口/401/soft-404）+ 脚本化 mock LLM 网关，真实 API 验证 6 个场景——① Scope 硬门（`browser`/`web_fetch`/`traffic_replay` 拦截 scope 外域名 `localhost` 与未授权端口且零请求到达越界服务）；② `js_analyze` 提取 `<script src>` 与懒加载 chunk 端点、baseURL 拼接 `/prod-api/system/user/list` 写路径图、`site_map` `category_tag` 过滤、黑板 `intel:*` 与拓扑；③ `intel:secrets` 与摘要只出现 `LTAI****` 掩码，`.blackboard.json` 与 js_analyze 产物 grep 不到完整密钥；④ `traffic_replay batch` 无 scope 拒绝、配置 scope 后按 `rate_per_sec` 限速（5 路径@5/s 实测跨度 0.80s）并标 soft-404；⑤ SRC 模式 `POST` 与 `;.` 绕过路径被拒且零请求发出（红队未开 `allow_bypass` 同样拒绝）；⑥ 前端「JS 情报」Tab（静态产物标记 + 隔离实例 HTTP + Playwright 渲染技术栈/掩码凭据/配置/子域名、390px 浅色无横向溢出、凭据→`/traffic/?entry=<id>` 跳转）。运行：`python3 scripts/js_intel_e2e.py --binary /root/oxsy-target-main/debug/oxsy [--static-dir web/out] [--only preflight,scope,js,batch,src,ui] [--ui-mode auto|http|playwright|skip] [--playwright-python browser/.venv/bin/python] [--keep-tmp] [--json-report path]`；默认 72 项检查全 PASS、退出码 0 表示通过（SKIP 不算失败，FAIL/启动错误返回非 0），结束自动清理子进程与临时目录 |
| `scripts/win_smoke_setup.ps1` | Windows 原生 sidecar 环境一键准备与冒烟测试脚本 |

---

## 设计文档与 Roadmap

- **开发入口**：[`AGENTS.md`](./AGENTS.md) —— 文档地图与硬性约束，开发者与 AI Agent 先读这一份。
- **已知问题**：[`BUG文档.md`](./BUG文档.md) —— 当前仍然存在的 BUG 清单。
- **变更记录**：[`CHANGELOG.md`](./CHANGELOG.md)
- **贡献指南**：[`CONTRIBUTING.md`](./CONTRIBUTING.md)
- **开发规范**（`docs/开发规范/`）：[后端](./docs/开发规范/后端开发规范.md)、[前端](./docs/开发规范/前端开发规范.md)、[测试指南](./docs/开发规范/测试指南.md)
- **接口参考**：[`docs/参考/API参考.md`](./docs/参考/API参考.md)
- **开发设计文档**：[`开发设计文档.md`](./开发设计文档.md) —— 索引页，分册在 `docs/design/`。
- **已落地方案的施工规格书**（`docs/plans/`）：
  - [Token 用量监测方案](./docs/plans/Token用量监测方案.md)
  - [搜索能力增强方案](./docs/plans/搜索能力增强方案.md)
  - [路线图方案](./docs/plans/路线图方案.md)
  - [项目化改造方案](./docs/plans/项目化改造方案.md)
  - [提示词体系强化方案](./docs/plans/提示词体系强化方案.md)
  - [攻击面测绘施工方案](./docs/plans/攻击面测绘施工方案.md)

**Roadmap**
- [x] Rust 主 Agent + 子 Agent 循环、工具编排、权限与 Hook、上下文压缩
- [x] Next.js + shadcn/ui 多模块控制台（思维链、调用链、模型与推理档位、子 Agent 实时抽屉）
- [x] 多模态工具结果（截图直读）、浏览器池与多 Agent Tab 隔离、域名与 SSRF 策略、敏感信息注入脱敏
- [x] 人机接管实时投屏、HTTP 抓包与 Repeater 面板（HAR / cURL / Python / WS / JSONL / 对话内嵌）与流量工具
- [x] LLM 重试退避与备用模型切换、OpenAI 兼容 Provider 与混合路由、effort 分层覆盖、JSON Schema 结构化输出
- [x] 多源 `web_search` 与多级 `web_fetch`（含免 Key 源、熔断与防截胡、BM25、ETag 缓存、浏览器兜底）、`research` 子 Agent 与 `web-research` Skill
- [x] 后台 Bash 与 `/tasks/` 看板、附件多模态上传、会话搜索/Fork/恢复、MCP Streamable HTTP 与管理页、跨会话长期记忆
- [x] 浏览器实时画面地址栏 / 前进后退刷新 / 标签页管理 / 空白页屏保说明
- [x] JS URL 路径路线图（浏览器→网站→JS→隐藏接口自动提取、5MB 大 JS 完整提取、可拖动 React Flow 工作台、`site_map` 工具、AI 操作轨迹图层）
- [x] 漏洞库与 `traffic_annotate`（url 模式、分面计数、项目/未归属筛选、实时 SSE 看板、手动记录）
- [x] AI Token 用量监测（Provider 层逐次记录、按项目/会话/Agent/模型/来源聚合、`/usage/` 看板与 CSV 导出）
- [x] 项目化工作区（项目隔离会话/漏洞/流量/站点地图/记忆、项目筛选、迁移与删除语义）
- [x] 安全加固批次（同源 CORS 护栏、附件与浏览器 API 校验、Replay 重定向逐跳校验、权限路径规范化、CLAUDE.md include 沙箱）
- [x] 主 Agent 任务计划可视化（`update_plan` + 前端编号清单/进度）、网络/攻击拓扑图（`update_topology` + 路径图「网络拓扑」视图）、子 Agent 轮数可配置（`max_turns` / `subagent_max_turns`）、跨项目会话跳转刷新/历史丢失修复
- [x] 共享黑板 `blackboard` 工具（主/子 Agent 互通主机/凭据/漏洞/flag/结论，侧栏「黑板」页签查看）、静态资源缓存头（hash 资产 immutable / HTML·RSC no-store）与运行中刷新流式内容对账
- [x] 后台子 Agent 实时状态（`session_id`、运行中累计轮次/Tokens、部分 transcript、`task_output` 实时字段）、任务详情 Agent 专属展示与 SubagentSheet 部分 transcript 轮询、当前项目文件浏览 `/files/`（路径穿越/符号链接逃逸防护）、长期记忆多目标提醒
- [x] Agent 流量接入流量库（`TrafficStore::record_exchange`、`web_fetch` 录制、`bash`/skill shell 本地捕获代理、`source` 精确过滤与 HAR `_source`/`_owner`、站点地图仅摄取 Agent Document）与前端流式渲染/投屏性能优化（SSE delta 50ms 合批、memo 化、Markdown 节流、投屏丢帧与隐藏暂停）
- [x] 双模式工作流：红队模式（默认，完整利用与后渗透）与 SRC 模式（逐路径安全评审：`coverage` 覆盖台账 + 风险排序 claim/租约 + 非破坏性 PoC 红线 + 全覆盖报告，`--engagement-mode` / `OXSY_ENGAGEMENT_MODE` / 会话级 `mode` 与前端模式选择/徽章）
- [x] 攻击面测绘与 JS 强化批次：项目/会话 Scope 硬门（browser/web_fetch/bash+proxy/traffic_replay/js_analyze）、jsintel 引擎、`js_analyze`（第 25 个内置工具，三类来源/写出路径图/黑板/拓扑/掩码）、`traffic_replay batch`（scope 前置/限速/soft-404/SRC 约束）、`site_map category_tag`、`recon` 子 Agent（无 bash 白名单）、`js-attack-surface` Skill、路径图「JS 情报」视图 + 端点语义标签筛选 + 流量 `?entry=` 定位
- [x] 提示词体系强化（授权渗透身份统一、主/Worker 分流、子 Agent 报告防伪造框架、9 段压缩摘要 + 保留原文段 + transcript 回读、辅助小模型防执行）与剩余安全项（Web SSE + CLI TTY 权限审批闭环、`--require-token` / `OXSY_WEB_REQUIRE_TOKEN` / `web-token` 与 `?token=` Cookie 登录、CLI Ctrl-C 协作取消、导出 `# WARNING` 与 traffic/stream Lagged 重同步加固）
- [ ] 路线图思维链完整图模式（`ThoughtNode` 思考气泡 / `AgentActionNode` / 推理连线 / 时间回放）、SourceMap 源码还原与路径字典导出
- [ ] 渗透实战深度扩展（抓包规则引擎、自动化 payload 联动、漏洞报告导出与复测对比）

---

## 授权与合规

- 本项目面向**合法授权**的渗透测试与安全评估工作。使用前请确认你拥有对目标系统的书面授权，并严格遵守授权范围、时间窗口与数据保护要求。
- 不得将本项目用于任何未授权的扫描、入侵、数据窃取、破坏或骚扰行为。
- 漏洞库、流量与截图中可能包含敏感数据，请按你的合规要求妥善保管 `<OXSY_HOME>` 数据目录与导出文件。
- 项目按 MIT 许可证提供，不对使用者的行为或由此产生的任何后果承担责任。
