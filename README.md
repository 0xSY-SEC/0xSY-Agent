# 0xSY-Agent

> 一个用 **Rust** 原生实现的「主 Agent + 子 Agent」通用智能体平台：面向复杂任务编排与安全测试/渗透实战，内置 **多 Agent 隔离浏览器控制**、**Burp 风格抓包与重放**、**人机接管（HITL）**、**多模态工具结果**、**MCP（stdio + Streamable HTTP）**、**跨会话长期记忆** 、**多源联网搜索与网页抓取**、**浏览器 JS URL 路径路线图（AI 可读入口）**、**逐次 AI Token 用量账本与用量看板** 与基于 **Next.js 16 + shadcn/ui** 的多模块控制台。

![Rust](https://img.shields.io/badge/Rust-edition%202024-orange?logo=rust)
![axum](https://img.shields.io/badge/axum-0.8-blue)
![Next.js](https://img.shields.io/badge/Next.js-16-black?logo=nextdotjs)
![React](https://img.shields.io/badge/React-19-61dafb?logo=react)
![Python](https://img.shields.io/badge/sidecar-Python%203.12%20%2B%20browser--use%200.13.14-3776ab?logo=python)
![License](https://img.shields.io/badge/license-MIT-green)

---

## 目录

- [界面预览](#界面预览)
- [核心特性](#核心特性)
- [系统架构](#系统架构)
- [内置工具](#内置工具)
- [Web 控制台与页面](#web-控制台与页面)
- [快速上手](#快速上手)
- [配置说明](#配置说明)
- [项目目录结构](#项目目录结构)
- [测试与验收](#测试与验收)
- [设计文档与 Roadmap](#设计文档与-roadmap)

---

## 界面预览

> 以下均为真实 `oxsy web` 控制台运行截图（拍摄于隔离演示环境）。

### 对话工作台 + 内嵌流量面板（思考过程、调用链、ContextMeter 同屏）

![对话工作台与内嵌流量](docs/screenshots/chat-console.png)

### Burp 风格流量面板（筛选、详情、Repeater、导出、敏感头打码、「发给 Agent 分析」）

![流量面板](docs/screenshots/traffic-burp.png)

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

## 核心特性

### 项目化工作区（Project，先项目后对话）
- **项目是一等容器**：会话必须归属项目，Web 端先在 `/projects/` 或侧栏 ProjectSwitcher 创建/选择项目，再在项目下新建对话；`POST /api/projects/{id}/sessions` 返回带 `project_id` 的会话，旧 `POST /api/sessions` 无 `project_id` 返回 400。
- **项目工作目录**：每个项目有独立 `cwd`（默认服务启动目录），新会话继承该目录；Agent 文件工具、系统提示词环境和项目长期记忆 `.0xsy/memory` 跟随项目隔离；已有会话保留自己的 `meta.cwd`。
- **项目数据筛选**：漏洞 `project_id`、流量 `project_id`、站点地图 `project_ids`、后台任务派生项目；`/vulns/`、`/traffic/`、`/tasks/`、路径图均支持「当前项目 / 全部项目 / 未归属 / 具体项目」筛选，HAR 导出按项目过滤。
- **历史迁移与删除语义**：启动时会把无项目旧会话、旧漏洞/流量/站点地图幂等归入「默认项目」；非空项目默认 409，`force=true` 删除会话并将关联证据转「未归属」，`purge=true` 才物理删除项目数据。默认项目也可以删除：删除默认项目且还有其他项目时自动提升一个项目为默认；删掉最后一个项目后保持 0 项目（重启也不会自动重建），由用户新建项目。新建的 meta-only 会话立即出现在会话列表，项目卡片会话数与侧栏一致。
- **项目 API**：`GET/POST /api/projects`、`GET/PATCH/DELETE /api/projects/{id}`、`GET /api/projects/{id}/overview`、项目统计（会话/漏洞/流量数）与项目化会话/漏洞/流量/任务/站点接口（详见开发设计文档 §16.22 与 `项目化改造方案.md`）。

### 1. 主 Agent + 子 Agent 原生编排
- **一个循环，多个实例**：子 Agent 与主 Agent 共用同一套 `agent_loop` 与工具编排器，各自拥有独立的系统提示词、消息历史、工具池与权限上下文。内置 `general-purpose`、`explore` 与联网调研专用的 `research` 三种子 Agent 类型（`research` 内置 `web_search`/`web_fetch`/`browser`/流量工具白名单、无 shell 与写文件权限，默认后台运行，输出带引用的中文报告）。
- **后台并行与前台同步**：`agent` 工具支持 `run_in_background`（立即返回任务句柄继续干活）与同步等待；支持 `general-purpose`、只读 `explore` 与项目/用户自定义 `.0xsy/agents/*.md`、`~/.0xsy/agents/*.md` 智能体定义（`model`、`effort`、`max_turns`、`tools` 白名单、`context: fresh|fork`、`isolation: worktree`）。
- **事件转发与自动续跑**：子 Agent 的事件流通过 `subagent_event` 实时转发到父会话 SSE；后台任务完成生成 `<task-notification>` 驱动 supervisor 自动续跑汇报，用户可在子 Agent 运行期间继续插话（排队 `queue` / 打断 `interrupt`）。
- **主/子 Agent 调度通信**：Web 自动续跑会话中 `agent` 一律后台派发并拦截 `task_output(block=true)` 长阻塞；子 Agent 新增 `respond_to_parent` 在运行中回传 `<subagent-message>`，主 Agent 将完成通知与子消息按顺序合并为单条合成消息注入；子 Agent 收到的 `send_message` 标注为来自主 Agent 的协调输入；Web supervisor 监听子消息唤醒空闲会话，历史/标题/摘要自动隐藏模型专用消息块（详见开发设计文档 §16.18）。
- **主 Agent 默认只调度与出谋划策**：根 Agent 注册了 `agent` 工具时，系统提示词在身份段之后注入 `# Main agent role: dispatch and advise only`：明确要求主 Agent 不执行具体任务（不直接读/写文件、跑 shell/测试、用浏览器、抓包/重放流量、联网搜索、查路径图或调 skill/MCP），只允许直接调用 `agent` / `send_message` / `task_stop` / `task_output`；所有执行都拆成自包含任务交给子 Agent，主 Agent 负责规划、并行派发、综合子 Agent 报告、要求证据验证并用中文向用户汇报与出谋划策。该段仅注入根 Agent（子 Agent 走独立的 `agents::runtime` 提示词构建，不受影响）。派发后台子 Agent 后主 Agent 必须结束本轮并等待 `<task-notification>` 自动续跑，禁止用 `task_output(block=true)` 长阻塞拖住会话（`agent` / `task_output` 工具描述与 session guidance 同步提示）。
- **Coordinator 模式**：`--coordinator` 启动纯调度根 Agent（仅保留 `agent` / `send_message` / `task_stop` / `task_output` 工具）。

### 2. 多 Agent 浏览器隔离（多 Agent 控浏览器不打架）
- **同 Chrome、共享登录态、独立 Tab**：同一 session 默认共用一个 Chrome 池实例（Cookie / localStorage / 登录态共享），但主 Agent（`owner="main"`）与子 Agent（`owner=<agent_id>`）各自绑定**不同标签页**，互不导航串台。
- **不抢全局焦点**：按 Tab 独立维护 DOM `selector_map` 与快照缓存，抓取与动作走目标会话的 CDP 调用，不切换浏览器全局焦点标签；支持 `state_version` 乐观版本校验，页面结构变化时拒绝盲点旧索引。
- **按需显式协作**：传同一个 `tab_handle` 多个 Agent 才共用同一标签；`browser_session` 可隔离出独立 Chrome 实例；`max_tabs`（默认 16）与 `max_instances`（默认 8）容量护栏。
- **21 个浏览器动作 + 细粒度权限与防护**：导航、点击、输入、选择、按键、悬停、滚动、标签管理、截图、文件上传下载、JS 执行等；`permission_subject` 精确到动作与目标 URL；支持域名 allow/block 列表、SSRF 私网拦截（云元数据 `169.254.0.0/16` 始终拦截）、`sensitive_data` / `OXSY_SECRET_*` 敏感凭据注入与输出自动脱敏。
- **实测结论**：主 Agent 在 A 标签点按钮的同时后台子 Agent 在 B 标签点按钮，点击时间交错、目标埋点计数精确无串台（`scripts/tab_isolation_e2e.py`）。

### 3. Burp 风格流量子系统 + 对话内嵌面板
- **抓包与实时流**：`TrafficStore` 环形缓冲 + SSE 实时推送 + JSONL 磁盘持久化（重启后恢复历史流量）；支持按 `session_id` / `instance_key` / `owner` / URL / 方法 / 状态码过滤。
- **Repeater 重放**：支持 `reqwest`（纯 HTTP 重发）与 `browser`（浏览器上下文重发）双引擎，API 与工具双通道可用；未抓到正文或 `body_partial` 的不完整请求体拒绝原样重放（400 提示显式 `body` 覆盖），继承 body 与原始 `Content-Length` 不一致时同样中止而不是静默发送残缺请求；`traffic_replay` 仅传 `url` 时自动归属调用方会话，重放端点可在该会话的路径图中看到。
- **导出与协议细节**：一键导出 HAR 1.2、复制 cURL / Python 请求脚本；WebSocket 连接与帧（`traffic_ws`）查看；响应图片多模态展示。
- **Agent 可直接用流量干活**：内置 `traffic_query` / `traffic_get` / `traffic_replay` 工具，模型能直接检索接口响应、提取 token/数据并改参重放。
- **对话内嵌 + 一键分析**：流量面板内嵌在 `/chat/` 右侧分栏（窄屏自动抽屉），实时计数徽章不中断对话；「发给 Agent 分析」一键把抓到的响应体转成附件交给模型分析。

### 4. 多源联网搜索与网页抓取（Web Search & Fetch）
- **`web_search` 多源聚合引擎**：
  - 内置 6 个源适配器：Parallel、Exa、AnySearch（三个均支持**免 API Key** 公共通道）+ Tavily、Brave、SearXNG（Keyed / 自建源，配 Key 或 `SEARXNG_URL` 自动优先）。
  - 分层候选链 + `failover` 顺序切换 / `merge` 并发 RRF 融合重排（跨源命中共识加分、摘要取长）；URL 跳转链解包（Google `/goto`、Bing `/ck/a` base64、DuckDuckGo `uddg`）与规范化去重。
  - **类型化熔断器**：429/402、401/403、5xx/超时按不同冷却窗口退避（`Retry-After` 封顶 30 分钟，持久化 `<OXSY_HOME>/search_health.json`），冷却源排到队尾而非直接剔除，全部冷却时降级强探。
  - **域名约束防截胡**：`site:` / `-site:`（含 `site:host/path` 路径过滤）、`recency` 时效窗口；当源返回结果域名匹配率 <30% 时判定该源忽略站点限制（如免 Key Exa），记 warning 并继续 failover 下一源，不把外站凑数结果交给用户（`x.com` 与 `twitter.com` 域名等价）。
  - 排序策略：内容农场降权（用户显式指定域名 `targeted` 时不降权）、`prefer_hosts` 加权、`llms.txt` 降权、Shell/加载页惩罚。
- **`web_fetch` 多级抓取瀑布**：
  1. 专用站点解析器优先：**GitHub**（`api.github.com` 仓库 README / 代码 `#L` 行号切片 / Issue+PR 评论 / Releases，支持 `GITHUB_TOKEN`/`GH_TOKEN` 与 ETag 304）、**X/Twitter 单推**（fxtwitter 解析正文、长文 Article、引用推与配图）、**arXiv**（HTML 全文优先 + Atom 摘要兜底）、**微信公众号**（`#js_content` 与 JS 元数据还原）。
  2. **本地正文提取与 Markdown 渲染**：`scraper` 语义容器优先 + 段落/链接密度打分剔除导航与侧栏，保留标题、代码语言块、表格、绝对链接与 `data-src` 图片；自动 `charset` / GB18030 解码。
  3. **本地 BM25 `objective` 抽取与分页缓存**：中英文分词（CJK 单字 + bigram）按问题抽取相关段落并标注 `[offset=N]` 原文字符位置，支持后续不带 `objective` 用 `offset` 精确续读；磁盘缓存存未裁剪原文（TTL + `ETag`/`Last-Modified` 304 再验证 + 容量上限淘汰）。
  4. **远程 reader 与浏览器池兜底**：本地薄页/反爬拦截时自动尝试远程 reader（**15s 硬超时**，**localhost 与内网 IP 自动跳过**以保护内网隐私），再落到会话浏览器池用**独立 `owner` 后缀标签**渲染提取（`Source: browser-render`，检测人工接管状态自动让路，SPA 异步渲染自适应延迟重抓，不抢占主 Agent 正在看的页面）。非文本二进制（PDF/ZIP ≤5MB）落盘返回路径供 `read` 继续读取。
- **`web-research` Skill 与 `research` 子 Agent 联动**：模型自动调用 `web-research` 获取路由表与省 token 纪律，拆成多个 `research` 子 Agent 后台并行调研（一手来源优先、`objective` 定向精读、交叉验证、硬性轮次预算收尾），主对话全程可继续插话，完成后自动汇报带引用的中文报告。

### 6. 人机接管（Human-in-the-loop）
- 「浏览器画面」Sheet 基于 CDP 实时投屏（`screencast`），支持把鼠标移动/点击、键盘按键、文本输入、粘贴实时转发给浏览器。
- `agent` / `human` 模式互斥保护：人工接管期间 Agent 的非只读浏览器动作会被拒绝并提示；遇到登录、滑块或验证码可人工处理后交还 Agent 继续。
- **弹窗内置迷你浏览器控件**：地址栏（输入网址回车自动接管并跳转，裸域名/内网 IP 自动补 `http://` 或 `https://`，仍走 URL 策略校验）、前进 / 后退 / 刷新（Shift+刷新忽略缓存）、新建 / 切换 / 关闭标签页、空白起始页屏保说明；投屏 SSE 每 1.5s 推送真实 URL / 标题 / 标签列表，页面内点击链接跳转后地址栏自动跟随；画面聚焦支持 `Ctrl/Cmd+L` 聚焦地址栏、`F5` 刷新、`Alt+←/→` 前进后退。

### 5. 浏览器 JS URL 路径路线图（Site Map · AI 可读入口）
- **自动采集，无需手工提取**：`SiteMapStore` 订阅现有 `TrafficStore` 抓包事件流（并对历史流量摘要回填），自动把 `浏览器实例 → 网站（页面所属站点）→ JS 文件 → URL/API 路径` 建成四层路线图；`Script` 类型响应体单独放宽到 **5MB**（`traffic_script_max_body_bytes`），确保大打包 JS 末尾的隐藏接口也不会被 256KB 默认截断漏掉；UTF-8 边界安全的线性扫描器可在 <0.5s 内处理 1MB 单行压缩主包（实测单站 49 JS 提取 1.9 万条真实 `/api` 路径），单站最高 5 万端点 / 全局 50 万端点；自动过滤 `data:`/`blob:` 内联流量与 XML 命名空间、zip 内部路径、PDF 字典键等噪音（单段 PascalCase 非调用点归为默认隐藏的静态项）。
- **JS 端点静态提取器**：扫描字符串字面量提取完整 URL、绝对路径，模板字符串 `` `/api/users/${userId}/detail` `` 归一为 `/api/users/{param}/detail` 并记录参数名提示；`fetch(`/`axios.post(` 等调用点推断方法与置信度；自动剥离图片/字体等静态资源（可开关显示）；识别跨域接口并合并真实请求流量（同一路径同时带 `[仅JS]`、方法、200/401 等状态码、`traffic_id` 与代码片段）。
- **目录树默认视图**：路径图默认以「目录树」打开（`浏览器/网站 → /api → study → activity → …` 逐级懒加载，每级 100 项 + 加载更多），行内展示路径数、隐藏数、风险标签（写入/上传/导出/鉴权/管理/读取）与 401/403 计数；支持「按目录 / 按 JS 文件」切换、服务端搜索（`/api/sitemap/tree`）、多选发给 AI；顶部还可切「路径列表」（100 条/页分页）与「关系图」。
- **可拖动工作台**：独立浮窗（标题栏拖动/右下角缩放/最小化胶囊/停靠右侧栏，位置尺寸 `localStorage` 记忆、初始按视口自适应）+ 聊天右侧栏 `流量 / 路径图` 双 Tab；基于 `@xyflow/react` 的节点可拖拽画布（节点拖拽与浮窗拖动改为画布本地状态/`React.memo` 面板，不再逐帧重渲染整个工作台；附带画布错误边界防白屏）、自动树形布局（LR/TB 切换，兄弟节点 ≥8 个自动折行网格避免长列缩成小点）、手动拖动节点 `pinned` 记忆、一键重置/适配、懒加载分页（>100 条自动「加载更多」节点）、网站聚合视图（`按网站聚合`）、搜索与「只看隐藏 / 含静态资源 / 隐藏第三方库」筛选。
- **默认折叠与展开/收起**：打开路径图默认只显示 `浏览器 → 网站` 概览节点，不再一次铺开全部 JS 与路径；工具栏提供「展开网站 / 展开路径」与「收起全部」按钮，每个节点右上角也可单独折叠/展开。展开网站显示全部 JS 网格（按网站聚合时直接显示提取出的路径），展开 JS 节点把该脚本提取的路径作为节点放进图里（每页 120 条 + 「还有 N 条，点击加载」分页追加），展开路径时自动聚焦父节点与前几个路径节点到可读缩放。
- **节点详情与四种入口动作**：详情面板展示完整 URL、方法、状态、query/模板参数、来源 JS 代码片段与行号；支持「在浏览器打开」（复用 `/api/browser/view/action`）、「重放最近请求」（复用 Repeater）、「复制 cURL」、按住节点拖拽手柄拖进聊天输入框生成 `.md` 引用附件卡（或点「发给 AI 分析」，不覆盖已有草稿、不自动发送）。
- **AI 可读 `site_map` 工具（第 19 个内置工具）**：只读分页查询 `overview` / `list_groups`（按目录前缀聚合分组，AI 可按模块逐级下钻）/ `list_endpoints`（`source="js_only"` 专找仅在 JS 中存在的隐藏接口）/ `list_scripts` / `endpoint_context`（来源代码片段），24KB 输出保护、默认按会话隔离；`browser` 工具 `navigate`/`new_tab` 成功后自动在结果末尾附一行「本站路线图已收录 X 个 JS、Y 条候选路径（Z 条未请求）」引导模型继续挖隐藏入口；`research` 子 Agent 同样可用 `site_map`。
- **AI 操作轨迹图层（思维链地基）**：统一图模型预留 `Thought / AgentAction / Finding` 节点与 `ReasonsAbout / NextStep / TriggeredBy` 关系；本期「AI 轨迹」图层订阅会话事件流，在节点上显示模型第几轮用哪个工具触碰过、高亮最近 15 秒走过的路径边。完整思维链气泡节点图与时间回放列入下一阶段 Roadmap。
- **浏览器/抓包健壮性**：Linux 启动的 Chrome 设置 `PR_SET_PDEATHSIG=SIGKILL`（sidecar 被硬杀不留孤儿进程），sidecar 退出时客户端收集 stderr 并记录 WARN；过滤 `data:`/`blob:` 内联请求避免撑爆流量列表与 API 负载；multipart 表单上传缺失的请求体通过 CDP `Network.getRequestPostData` 回补并以 base64 保留原始字节（boundary 不变、可原样重放），但 Chrome CDP 会剥离原生 `<form>` 文件上传的文件内容（`Network.getRequestPostData` 只返回空文件段的 202B 骨架，而 Content-Length 为 244B），sidecar 现由 `UploadRegistry` 记录 `upload_file` 实际设置的文件字节并在请求发出前重建 multipart 文件段、校验 `Content-Length`；仍无法补齐时请求体标 `body_partial=true`（Rust `TrafficBody.body_partial`，`traffic_get` 输出并告警），`traffic_replay` 与前端 Repeater/详情据此阻止或警告残缺重放（显式提供 `body` 可覆盖），取不到正文时标 `body_unavailable` 并禁止原样重放；`TrafficSummary` 拆分 `body_bytes`（解码正文长度）与 `wire_bytes`（含 chunked 开销的网络传输长度），前端表格显示正文大小；`traffic_get` 默认截断 >8KB 的 body 并支持 `body_offset`/`body_limit` 分页；流量页“清空”需弹窗确认（清空全部会话流量与重放记录），HAR 导出区分“当前会话 / 当前筛选 / 单条”，流量表每页 100 行并提示仅显示最近 500 条，旧记录缺失请求体时显示“请求体未捕获，重放可能缺失”。修复 JS 不消费 `fetch` 响应体（或 SSE/流式响应）时 Chrome 不触发 `Network.loadingFinished` 导致流量条目永久 `Pending`、无状态码的问题——对 `Fetch/XHR/EventSource/Ping/Preflight` 响应在 0.5s 宽限期后先行发出真实状态码与响应头（`loadingFinished` 到达后仍正常补全 body），大响应/流式接口在流量面板中立即可见。


### 6. 流量漏洞标注与漏洞库（AI 测试结论沉淀）
- **AI 自己写标注**：新增第 20 个内置工具 `traffic_annotate`（以及 `traffic_replay` 可选 `annotate`/`annotate_target`），AI 在分析/重放/验证某条流量后，把漏洞类型（SQL 注入、XSS、SSRF、IDOR、认证绕过、命令注入、路径穿越、文件上传、信息泄露、CSRF、其他）、结论（已确认/可疑/未发现/跳过）、参数、Payload、证据说明写入；固定枚举 + 按 `(traffic_id, category)` upsert，`related_traffic_ids` 关联重放请求，`traffic_get`/`traffic_query` 也会返回已有标注避免重复测试；系统提示词与 `research` 子 Agent/`web-research` Skill 白名单已加引导（仅 `confirmed` 需证据）。
- **无抓包记录也能入库（url 模式）**：`traffic_annotate` 的 `traffic_id` 改为可选，无 id 时传 `url`（可选 `method` 默认 GET、`path`）即可记录——主 Agent 只派发、子 Agent 用 bash/curl 测出的漏洞不进 `TrafficStore`，此前只能写在报告里；现在按 `method+url+category+param` FNV-1a 合成确定性 id（≥ `MANUAL_TRAFFIC_ID_BASE = 1_000_000_000_000`，< 2^53）幂等 upsert，`POST /api/vulns` 同样支持 url 模式；前端对手动记录显示「手动记录」而不是失效的抓包链接。提示词同步改为强制记录（只写报告不会入库），并要求主 Agent 派发安全测试时必须让子 Agent 记录。
- **流量页即时可见**：流量表格请求路径后显示 `SQL 注入·确认`、`XSS·可疑` 等徽标（悬停看参数/Payload/说明），工具栏按结论/类型筛选（含“未测试”），详情抽屉新增「AI 测试记录」卡片（类型/结论/置信度/参数/Payload 复制/说明/作者/时间/关联流量跳转）；聊天内嵌流量面板同步显示。
- **漏洞库页面 `/vulns/`**：侧栏新增「漏洞库」，实时 SSE 看板统计全部/已确认/可疑/未发现/跳过与各类型数量；支持结论/类型/会话/关键词筛选、详情抽屉查看完整证据与关联请求、改结论与删除；新标注到达实时刷新并轻提示。数据持久化在 `<OXSY_HOME>/vulns/vulns.jsonl`，清空流量不会删除漏洞库记录。
- **REST / SSE**：`GET /api/vulns`（过滤+分页+counts/categories）、`POST/PATCH/DELETE /api/vulns/{id}`（手动/改结论/删除；`POST` 需 `traffic_id` 或 `url`）、`GET /api/vulns/stream` 实时事件。

---

### 7. 平台日常闭环能力
- **后台 Bash 与长驻进程**：`bash` 的 `run_in_background` 立即返回 `task_id` 并落盘日志与 manifest；`task_output` 支持 `offset` / `limit_bytes` 增量读取（UTF-8 边界安全不重复）与 `block` 等待；`task_stop` 杀整个进程组/进程树。`/tasks/` 是跨会话真实看板（统计卡、类型/状态/会话筛选、实时日志抽屉）。
- **附件与多模态输入**：输入框支持粘贴截图/文件、拖拽、文件选择（图片缩略图、20MB 限制、失败重传）；`read` 工具支持直接读本地图片（PNG/JPEG/GIF/WEBP）与 PDF（`pdftotext` 抽文本、扫描件自动 `pdftoppm` 渲染成图片给模型看）。
- **会话管理闭环**：首轮完成异步生成短标题（SSE `session_meta` 实时同步侧边栏）、手动重命名、全文搜索（片段摘要、不泄露 base64）、Fork 分支 / 重试 / 编辑并重发（不污染原分支）、中断状态检测（自动补齐悬空 `tool_use` 后一键继续）。
- **上下文占用可视化**：composer 内置 `ContextMeter` 实时展示上下文 Token 与压缩阈值占用。
- **长推理体验**：思考中实时显示已耗时（超过 120s/180s 给出慢推理提示）；会话中断空闲时自动倒计时续跑（可取消、显式停止后不自动续跑、同中断最多 2 次），不再要求用户手动点继续。
- **会话标题跟随**：自动生成的标题会在后续用户消息/纠正后刷新（`title_user_messages` 跟踪真实用户轮次，手动重命名 `custom_title` 永不被覆盖，`auto_continue` 不触发），并通过 `session_meta` SSE 实时同步侧栏与标题。
- **列表与性能细节**：任务页稳定任务对象引用/行 memo 化/仅活动行计时；长对话 transcript 分块 memo 化并复用未变任务快照，SSE 流式更新不再整页重渲染；浏览器实时画面将 `Starting agent …` 起始页统一显示为“空白起始页”；路径图浮窗仅保留一个停靠按钮；概览会话表“打开”列补充无障碍标签。
- **浏览器 state_text 压缩与定向查找**：`state_text` 自动限制链接/交互行/字符数（默认 30 链接 / 80 行 / 10000 字符，可配 `OXSY_STATE_TEXT_MAX_LINKS|LINES|CHARS`）并附带省略摘要，`elements` 默认最多 200 项；新增 `browser action="find_elements"`（`text` / `tag` / `limit`）按文本或标签定向查找元素索引。

### 8. MCP 完整支持
- **双传输**：本地子进程 stdio JSON-RPC 与远程 **Streamable HTTP**（`mcp-session-id` 管理、`application/json` 与 `text/event-stream` 响应、HTTP 404 会话失效自动重新初始化、`${ENV}` / `$ENV` 请求头环境变量展开）。
- **高可用与热更新**：启动并发连接互不影响；断线重连；监听 `notifications/tools/list_changed` 自动重拉工具并热替换注册表，无需重启服务。
- **Prompts 斜杠命令**：MCP prompts 直接映射为 `/mcp__<server>__<prompt>` 斜杠命令（Skill 同名优先）。
- **管理页面**：`/mcp/` 实时展示连接状态、错误、延迟、工具与 Prompts 清单，支持启停开关与重连。

### 9. 上下文工程与跨会话长期记忆
- **系统提示词分层**：静态段与动态段分离，内置工具注册顺序固定以保持稳定 prompt cache 前缀；加载 CLAUDE.md 层级、环境信息、可用技能清单与延迟工具清单（`tool_search` 按需加载 MCP 工具）。
- **上下文压缩**：自动 `compact`（阈值触发摘要压缩）+ `microcompact`（无模型成本清理过期工具结果文本与图片块；仅当有效上下文超过自动压缩阈值的 3/4 才触发，轻量会话保留全部工具结果）+ 超大工具输出落盘按需读取。
- **跨会话长期记忆 `memory` 工具**：支持 `search` / `list` / `read` / `write` / `delete`，双层存储——用户全局级 `~/.0xsy/memory/`（尊重 `OXSY_HOME`）与项目级 `<cwd>/.0xsy/memory/`，各自维护 `MEMORY.md` 索引并自动注入系统提示词（索引超 6000 字符截断保护）。
- **长期记忆自动化**：成功主轮（Web supervisor / 交互 REPL）后后台自动提取项目记忆——同轮 `memory` 工具直接写入或 synthetic auto-continue 跳过，只提取可复用用户偏好、反馈、项目约束与参考指针，按同名 slug 更新去重并写入 `metadata.originSessionId`；每 session 单运行 + 最新待处理、每项目串行写入。项目记忆 ≥12 条且距上次整理 ≥24h 自动 Dream 整理（合并重复、清理过时、维护 `MEMORY.md`，记录 `.last-consolidated`）；拒绝“无替换却删除全部”的危险计划。自定义 Agent frontmatter 可声明 `memory: user|project|local`，获得独立记忆目录、替换为作用域限定的 `memory` 工具及 `# Persistent Agent Memory` 提示；Settings 页面可开关 `memory_auto_extract` / `memory_auto_consolidate`（`Config::load` 默认开启，环境变量 `OXSY_MEMORY_AUTO_EXTRACT` / `OXSY_MEMORY_AUTO_CONSOLIDATE` 可覆盖；headless `oxsy -p` 不调度）。

### 10. 多 Provider、推理参数与结构化输出
- **双协议 Provider**：
  - Anthropic Messages 兼容通道（支持自定义网关 `ANTHROPIC_BASE_URL`）。
  - OpenAI 兼容 `/chat/completions` 流式通道（`reasoning_content` 思考流、`tool_calls` 跨分片累积、`role:"tool"` 协议、多模态 `image_url`、非流式响应兜底）。
  - **混合路由**：模型 ID 以 `openai/` 开头（调 API 自动剥前缀）或设 `OXSY_PROVIDER=openai` 即走 OpenAI 通道；主 Agent 用 Anthropic 模型、子 Agent 指定 `model: "openai/<id>"` 可以在同一进程内混跑。
- **可靠重试与故障切换**：指数退避 + 抖动、尊重 `Retry-After`、429/5xx/网络超时重试、流式中途断连策略门控（`OXSY_LLM_RETRY_MID_STREAM`）、可配置备用模型链 `OXSY_LLM_FALLBACK_MODELS`；重试与切换过程发 SSE `llm_retry` 事件并在前端给出提示。
- **模型异常兜底**：generic empty completion（无可用正文/思考/工具且非 refusal/max_tokens/context/pause）在每个模型 attempt 内自动重试 1 次；仍为空则终止并给出明确 `empty response` 模型错误。provider 返回 `end_turn`/`stop_sequence` 但带 tool calls 时优先正常执行工具并发出 `provider_finish_mismatch` 警告；连续 3 次相同工具名 + canonical JSON 参数触发一次非阻塞 `repeated_tool_call` 警告，并在下一条 tool_result 后附加 `<system-reminder>`（每次 run 最多注入 3 条，新的用户输入重置连续计数）。OpenAI 非法 JSON 参数 / 空工具名与 Anthropic SDK `INVALID_JSON` 均归一为空对象 + `malformed_tool_calls`，映射为配对的 `<tool_use_error>` tool_result，不执行工具、不终止会话；所有异常警告发 SSE `model_anomaly_warning` 事件，前端历史隐藏模型专用 `<system-reminder>` 块。
- **推理强度（effort）**：支持 `none` / `low` / `medium` / `high` / `xhigh` / `max`（与模型目录档位联动）；Skill frontmatter `effort`、Agent frontmatter `effort` 与 `agent` 工具 `effort` 参数分层覆盖。
- **模型选择器来源渠道标注**：下拉按 `模型名 · 渠道名` 展示（如 `DeepSeek V4.1 Flash · DeepSeek 官方`、`MiniMax-M3.1-Flash · MiniMax (China)`、`DeepSeek1017 · Group`、`Kimi K3.2 Flash · OpenCode Go`），未知渠道自动美化 slug，副标题保留完整模型路由 ID，重名模型一目了然；`/api/meta` 的 `models[]` 附带 `provider` 渠道字段，触发器、顶部模型徽章与侧栏 tooltip 同步显示来源。
- **JSON Schema 结构化输出**：通过 `POST /api/sessions/{id}/messages` 的 `output_schema` 字段开启，后端注入 `structured_output` 工具并用内置 Schema 校验器校验，不符合时回灌错误自动纠错（有限重试预算），最终返回干净 JSON。

### 11. AI Token 用量监测（逐次调用账本 + `/usage/` 看板）
- **统一的逐次记录层**：新增 `src/usage.rs`，按主对话、子 Agent、记忆提取、记忆整理、自动标题、上下文压缩（`chat.main` / `chat.subagent` / `memory.extract` / `memory.consolidate` / `title.auto` / `context.compact` / `other`）记录每次成功模型调用的输入、输出、缓存读/写与总 Token。
- **只在 Provider 成功响应处记一次**：`LlmTurnRequest` 增加 `usage: Option<&UsageMeta>`，`LlmTurnResponse` 增加 `effective_model` / `provider`；Anthropic 与 OpenAI 通道在最终成功响应记录，模型兜底后记实际成功模型，失败与重试失败不产生记录。
- **谁在消耗**：`AgentContext` 带 `usage_store` / `agent_type` / `run_id` / `project_name` / `session_title`；`agent_loop` 每轮构造 `UsageMeta`（主 Agent `main`，子 Agent 用定义名与 `parent_agent_id`），记忆提取/整理、自动标题与 `autocompact` 各自带来源。
- **存储**：`<session_dir>/usage/usage.jsonl` append-only JSONL，启动加载并裁剪到最近 365 天 / 200,000 条；支持过滤、分页 `query`、聚合 `overview`（totals / 按模型 / 项目 / 会话 / Agent / 来源 / 按天，UTC+8）、`filters` 与 `export_csv`。
- **REST**：`GET /api/usage/overview`、`GET /api/usage/records`（`offset`/`limit`，默认 50 最大 500）、`GET /api/usage/filters`、`GET /api/usage/export.csv`；统一支持 `from`/`to`/`project_id`/`unassigned`/`session_id`/`agent_id`/`agent_type`/`model`/`source` 过滤。
- **页面 `/usage/`「AI 用量监测」**：KPI 卡片（总 Token、输入、输出、缓存读/写、调用次数、命中率）、纯 CSS 每日堆叠柱状图、按模型/项目/会话/Agent/来源 Tabs、调用明细分页、CSV 导出、时间/项目/模型/来源/会话筛选与页面可见时 15s 轮询；侧栏「用量」（Gauge）位于「任务」之后。不引入新图表依赖，静态导出 14 → **15** 个页面。
- **本期未做**：按模型单价估算费用（方案 §8）与 `/api/usage/stream` 实时 SSE（方案 §5.5），看板走手动刷新 + 轮询。

---

## 系统架构

```mermaid
flowchart TD
    U["用户 / CLI / 浏览器"] --> CLI["CLI (交互 REPL / -p print / --coordinator)"]
    U --> WEB["Web 控制台 (Next.js 16 + shadcn/ui 静态导出)"]
    WEB --> AX["oxsy web (axum HTTP + SSE)"]
    AX --> SUP["Session Supervisor (per-slot 队列 / 打断 / 自动续跑)"]
    CLI --> LOOP["Agent Loop (core/agent_loop.rs)"]
    SUP --> LOOP

    LOOP --> PROV["Provider 层"]
    PROV --> P1["Anthropic 兼容客户端 (重试/故障切换)"]
    PROV --> P2["OpenAI 兼容客户端 (/chat/completions)"]

    LOOP --> CTX["上下文与提示词层 (System Prompt / Compact / Memory / Skill / MCP Slash)"]
    CTX --> MEM[("Memory 存储 ~/.0xsy/memory + .0xsy/memory")]

    LOOP --> ORCH["工具执行编排 (Schema 校验 / Hooks / 权限 / 并发调度 / microcompact 落盘)"]
    ORCH --> T1["内置 20 个工具 (bash/read/write/edit/agent/skill/browser/traffic_*/traffic_annotate/site_map/memory 等)"]
    ORCH --> T2["MCP Manager (stdio + Streamable HTTP, prompts, listChanged 热更新)"]
    ORCH --> T3["任务注册表 TaskRegistry (后台 Agent / Bash, manifest 与通知)"]

    T1 --> POOL["BrowserPool (按 session 池化 Chrome)"]
    POOL --> SC["Python Sidecar (browser-use 0.13.14, stdio JSON-RPC)"]
    SC --> CH["Chrome 多 Tab (按 owner / tab_handle 隔离绑定)"]
    CH --> TS[("TrafficStore (抓包/WS/JSONL/Repeater/导出)")]
    CH --> SC
    SC --> TS
    TS --> SM["SiteMapStore (浏览器→网站→JS→URL 路线图)"]
    SM --> AX
    TS --> AX
    T2 --> MEXT["外部 MCP Servers"]
    LOOP --> SUB["Subagent Runtime (子 Agent 独立上下文, caller_id 透传)"]
    SUB --> LOOP
```

**关键工程原则**
1. **工具顺序与缓存前缀稳定**：内置工具按固定顺序注册，新工具只追加尾部；用户图片/工具输出预算按字符与字节预算治理。
2. **会话级常驻事件流**：SSE 与单次 run 解耦，断线重连可按 `seq` 回放（`?since=`），`KeepAlive` 保活；空闲会话不空转。
3. **隔离靠机制不靠约定**：浏览器靠 `caller_id → owner` Tab 绑定隔离，后台任务靠每会话常驻 `TaskRegistry` 与跨会话聚合查询隔离，配置读取每次 `Config::load(&cwd)` 保证新设置可用。

---

## 内置工具

当前内置工具共 **20 个**（固定注册顺序；`structured_output` 在开启结构化输出时作为按需虚拟工具注入，不占固定槽位）：

| # | 工具名 | 说明 |
|---|---|---|
| 1 | `bash` | 执行 shell 命令（超时杀进程组、后台 `run_in_background`、环境变量敏感值过滤） |
| 2 | `read` | 读文件（行分页、图片直读为图像块、PDF 文本/渲染页，外部 poppler 支持） |
| 3 | `write` | 写入/创建文件 |
| 4 | `edit` | 精确字符串替换编辑文件 |
| 5 | `glob` | 按模式匹配文件名（尊重 ignore 规则） |
| 6 | `grep` | 正则内容搜索（`ignore` crate 底层） |
| 7 | `agent` | 派发子 Agent（`subagent_type` / `model` / `effort` / `run_in_background` / `context` / `isolation`） |
| 8 | `skill` | 调用内置或自定义 Skill（支持 inline / fork 上下文） |
| 9 | `task_output` | 读取后台任务输出（Agent 结果或 Bash 增量 offset 日志，支持阻塞等待） |
| 10 | `task_stop` | 停止后台任务（Bash 任务终止整个进程树） |
| 11 | `send_message` | 向运行中的子 Agent 发送后续指令 |
| 12 | `browser` | 21 个浏览器动作（自动按调用方 `owner` 隔离标签，支持 `tab_handle` / `state_version` / `include_screenshot` / `browser_session` / 凭据注入） |
| 13 | `traffic_query` | 查询抓包条目（URL、方法、状态、会话、owner 等过滤） |
| 14 | `traffic_get` | 获取某条流量完整请求/响应详情或 WS 帧（含 `body_partial` 请求体不完整告警与 annotations） |
| 15 | `traffic_replay` | 重放请求（支持修改方法/URL/Header/Body 后重发；不完整/CL 不符的 captured body 拒绝原样重放，URL-only 重放归属调用方会话） |
| 16 | `memory` | 跨会话长期记忆的检索、列出、读取、写入与删除 |
| 17 | `web_search` | 多源联网搜索（Parallel/Exa/AnySearch 免 Key + Tavily/Brave/SearXNG 配 Key），支持 `domains`/`exclude_domains`/`site:`/`recency`/`mode(failover/merge)`，带熔断与域名防截胡 |
| 18 | `web_fetch` | 网页抓取（GitHub/X/arXiv/公众号专用解析 + 本地正文提取 + BM25 `objective` 抽取 + `offset` 分页 + ETag 缓存 + jina 与浏览器池兜底），`include_images` 可附图给模型看 |
| 19 | `site_map` | 路径路线图只读查询：`overview` 站点概览 / `list_groups`（按 `prefix` 目录聚合下钻，含 count/hidden/unauthorized/risk_counts）/ `list_endpoints`（`source="js_only"` 找仅在 JS 出现的隐藏接口，按 `script`/`q`/`status`/`path_prefix` 过滤分页）/ `list_scripts` / `endpoint_context`（来源 JS 代码片段）；24KB 输出上限，默认按会话隔离，显式 `browser_instance` 优先 |
| 20 | `traffic_annotate` | 记录 AI 对某条请求的安全测试结论：`traffic_id`（可选）或 `url`（+ 可选 `method` 默认 GET、`path`，用于未进抓包的手动测试，合成确定性 id 幂等 upsert） + `category`（`sqli/xss/ssrf/idor/auth_bypass/cmd_injection/path_traversal/upload/info_leak/csrf/other`）+ `verdict`（`confirmed/suspected/not_vulnerable/skipped`），可带 `confidence/param/payload/note/related_traffic_ids`；按 `(traffic_id, category)` upsert 并持久化到 `<OXSY_HOME>/vulns/vulns.jsonl`，同时 `traffic_replay` 支持可选 `annotate` + `annotate_target`（original/replay/both），测试并重放后一步写入标注 |

此外还有按需延迟加载的 **MCP 外部工具**（命名形如 `mcp__<server>__<tool>`，默认走 `tool_search` 发现）与内置/自定义 **斜杠命令 Skill**。

---

## Web 控制台与页面

基于 shadcn 官方 Dashboard 风格搭建的多模块控制台，深浅色主题跟随 `next-themes`，`Ctrl+K` 打开命令面板快速跳转。

| 路由 | 模块 | 主要功能 |
|---|---|---|
| `/` | 概览 | 平台工作台入口与运行概况 |
| `/projects/` | 项目 | 项目管理与项目工作区：项目卡片/统计（会话数、漏洞数、流量数）、新建/编辑/删除（非空 force 确认）、进入项目后按项目工作目录与数据筛选 |
| `/chat/` | 对话 | Markdown/GFM 渲染、思维链时间线（按 run 隔离排序）、工具调用链、模型与推理档位选择、附件多模态、子 Agent 胶囊与对话抽屉、内嵌流量面板、`ContextMeter`、搜索/重命名/Fork/重试/中断恢复、可拖动「路径路线图」浮窗（浏览器→网站→JS→隐藏 URL 路径）；顶部显示当前项目徽标，无项目时禁止新建对话 |
| `/traffic/` | 流量 | 全量抓包表格与实时 SSE、项目筛选（当前/全部/未归属）、筛选、请求/响应查看、Repeater、复制 cURL/Python、按项目导出 HAR、WS 帧、「发给 Agent 分析」；AI 漏洞标注 chips、结论/类型筛选与详情「AI 测试记录」 |
| `/vulns/` | 漏洞库 | AI 写入的漏洞/测试结论实时看板：项目筛选与项目徽标、统计卡（已确认/可疑/未发现/跳过）、结论/类型/会话/搜索筛选、证据与 Payload 详情抽屉、关联流量跳转、实时 SSE 与删除/改结论 |
| `/agents/` | Agents | 查看内置与自定义子 Agent 定义（提示词、工具白名单、模型等） |
| `/skills/` | 技能 | 查看可用 Skill 清单与说明 |
| `/tools/` | 工具 | 查看当前注册的全部工具（含 MCP 动态工具）与 schema 说明 |
| `/mcp/` | MCP | MCP 服务器管理：状态、延迟、错误、工具/Prompts 列表、重连、启用/禁用 |
| `/tasks/` | 任务 | 跨会话子 Agent 与后台 Bash 任务看板、实时日志 tail 抽屉、进程停止 |
| `/usage/` | 用量 | AI 用量监测：KPI 卡片（Token/缓存/调用次数/命中率）、每日堆叠趋势、按模型/项目/会话/Agent/来源分组、调用明细分页、CSV 导出与时间/项目/模型/来源筛选 |
| `/settings/` | 设置 | 查看并编辑模型、推理、权限、压缩、Shell、浏览器与重试等运行参数（调 `/api/config`） |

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

# 如需浏览器访问本机/局域网靶场（默认开启私网拦截防 SSRF）：
export OXSY_BROWSER_BLOCK_PRIVATE=0

# 5. 启动 Web 控制台
./target/debug/oxsy web --host 127.0.0.1 --port 8787 --static-dir ./web/out
```
在浏览器打开 **http://localhost:8787** 即可使用（WSL2 中运行时 Windows 浏览器直接访问 `localhost:8787` 即可）。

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
| `./target/debug/oxsy web --port 8787 --host 127.0.0.1` | 启动 Web 服务（`--static-dir` 指定静态资源目录，默认 `./web/out`） |

---

## 配置说明

### 配置优先级（低到高）
1. 内置默认值
2. 用户级配置文件 `~/.0xsy/settings.json`（`~` 为 `$HOME`，Windows 为 `%USERPROFILE%`；或 `OXSY_HOME` 指定根目录）
3. 项目级配置文件 `<工作目录>/.0xsy/settings.json`
4. 环境变量（`OXSY_*`、`ANTHROPIC_*`、`OPENAI_*` 及各服务 API Key 环境变量）
5. CLI 命令行参数（`--model`、`--max-turns` 等）

> **密钥约定**：API Key 与网关地址**不设硬编码默认值**，只从环境变量或运行时参数读取；不会写入日志、不会通过 `/api/config` 暴露。`settings.json` 中 HTTP MCP 的 Token 请用 `"${ENV_NAME}"` 引用而不是明文。

### 常用环境变量

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `ANTHROPIC_API_KEY` | 无 | Anthropic 兼容通道 API Key（必填，除非网关免鉴权） |
| `ANTHROPIC_BASE_URL` | SDK 默认 | Anthropic 兼容网关根地址（如内网网关 `http://127.0.0.1:3425`） |
| `OXSY_MODEL` | `claude-opus-5-5` | 默认模型 ID；以 `openai/` 开头时自动走 OpenAI 兼容通道并剥掉前缀 |
| `OXSY_REASONING_EFFORT` | `none` | 推理强度：`none` / `low` / `medium` / `high` / `xhigh` / `max` |
| `OXSY_MAX_TURNS` | `50` | 单次任务最大工具轮数 |
| `OXSY_PERMISSION_MODE` | `bypassPermissions`（代码默认见说明） | 权限模式：`default` / `acceptEdits` / `plan` / `bypassPermissions` / `dontAsk` |
| `OXSY_PROVIDER` | 自动 | 设为 `openai` 强制使用 OpenAI 兼容 provider，设 `anthropic` 强制使用 Anthropic 通道 |
| `OPENAI_API_KEY` / `OPENAI_BASE_URL` | 回退 `ANTHROPIC_*` | OpenAI 兼容端点 Key 与根地址（如 `https://api.openai.com/v1`） |
| `OXSY_LLM_MAX_RETRIES` | `4` | 单次模型请求最大重试次数（指数退避 + 抖动） |
| `OXSY_LLM_RETRY_BASE_MS` / `OXSY_LLM_RETRY_MAX_MS` | `500` / `15000` | 重试退避起始与最大间隔（毫秒） |
| `OXSY_LLM_RETRY_MID_STREAM` | `false` | 流式已输出部分内容后断连是否允许重试 |
| `OXSY_LLM_FALLBACK_MODELS` | 空 | 故障切换备用模型链（逗号分隔模型 ID，重试耗尽后依次切换） |
| `OXSY_BROWSER_BLOCK_PRIVATE` | `true` | 是否拦截私网/回环 IP（`169.254.0.0/16` 元数据始终拦截，不受此开关影响） |
| `OXSY_BROWSER_ALLOW_DOMAINS` / `OXSY_BROWSER_BLOCK_DOMAINS` | 空 | 浏览器域名白/黑名单（逗号分隔，支持通配） |
| `OXSY_BROWSER_MAX_TABS` | `16` | 单个浏览器实例最大标签数（限制多 Agent 并发开页规模） |
| `OXSY_BROWSER_MAX_INSTANCES` | `8` | 浏览器池最大 Chrome 实例数 |
| `OXSY_BROWSER_IDLE_TIMEOUT_MS` | `600000` | 空闲浏览器回收时间（0 表示不回收） |
| `OXSY_TRAFFIC_SCRIPT_MAX_BODY_BYTES` | `5242880` | `Script`/JS 响应体抓包保留上限（默认 5MB；其余响应类型仍沿用 256KB 默认上限），保证大 JS 打包文件末尾的隐藏接口也能被提取 |
| `OXSY_SITEMAP_ENABLED` | `true` | 是否启用路径路线图自动采集与 `site_map` 工具 |
| `OXSY_SITEMAP_PERSIST` | `true` | 是否把路线图结构化索引（不含 JS 源码）持久化到 `<OXSY_HOME>/sitemap/` |
| `OXSY_HOME` | `~/.0xsy` | 会话、缓存、流量落盘、长期记忆等数据根目录 |
| `OXSY_MEMORY_AUTO_EXTRACT` | `1`（同 settings `memory_auto_extract`） | 成功主轮后后台提取项目长期记忆 |
| `OXSY_MEMORY_AUTO_CONSOLIDATE` | `1`（同 settings `memory_auto_consolidate`） | 项目记忆增长后自动 Dream 整理 |
| `TAVILY_API_KEY` / `BRAVE_API_KEY` / `BRAVE_SEARCH_API_KEY` | 无 | 配置后对应 Keyed 搜索源自动排入候选链前列（`EXA_API_KEY` / `PARALLEL_API_KEY` / `ANYSEARCH_API_KEY` 同理） |
| `SEARXNG_URL` / `SEARXNG_TOKEN` | 无 | 自建 SearXNG 地址与可选 Token（加入 Keyed 候选源） |
| `OXSY_SEARCH_MODE` | `failover` | 搜索路由模式：`failover`（单源成功即返回）或 `merge`（多源并发 RRF 合并） |
| `OXSY_SEARCH_PRIORITY` / `OXSY_SEARCH_DISABLED` | 空 | 逗号分隔的搜索源优先级覆盖与禁用列表（如 `parallel,tavily`） |
| `OXSY_SEARCH_ALLOW_FREE_FALLBACK` | `true` | 无 Keyed 源时是否允许使用免 Key 公共源兜底 |
| `OXSY_FETCH_MAX_CHARS` / `OXSY_FETCH_CACHE_TTL_SECS` | `12000` / `600` | `web_fetch` 默认返回最大字符数（≤30000）与缓存 TTL 秒数 |
| `OXSY_FETCH_REMOTE_FALLBACK` / `OXSY_FETCH_BROWSER_FALLBACK` | `true` / `true` | 是否开启远程 reader / 浏览器池兜底（内网 URL 始终跳过远程兜底） |
| `OXSY_JINA_BASE_URL` / `JINA_API_KEY` | `https://r.jina.ai` | 自定义远程 reader 兼容端点与可选 Token（当默认域名解析不通时可换镜像） |

### `settings.json` 示例
放在 `~/.0xsy/settings.json` 或项目 `<cwd>/.0xsy/settings.json`：

```json
{
  "model": "你的模型 ID",
  "reasoning_effort": "medium",
  "max_turns": 60,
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

> **Web 设置页保存说明**：`/settings/` 保存的白名单参数会原子合并写入 `~/.0xsy/settings.json`（保留 `mcp_servers` 等其它配置，绝不写入 `api_key`），**重启 `oxsy web` 后**对全局运行配置完整生效；对话中的模型与推理强度下拉则可即时切换当前会话。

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
│   ├── session_meta.rs           # 会话元数据（标题、cwd、project_id）、迁移与标题/摘要辅助
│   ├── core/                     # Agent 主循环 (agent_loop)、AgentContext、事件定义、工具编排
│   ├── tools/                    # 20 个内置工具实现、Tool trait、ToolRegistry、orchestrator
│   ├── agents/                   # 子 Agent 定义解析、注册表与运行时（派生上下文、后台任务）
│   ├── skills/                   # Skill 定义、注册表（内置 + 文件目录）与展开/斜杠命令
│   ├── mcp/                      # MCP 客户端（stdio + Streamable HTTP）、连接池管理、工具桥接
│   ├── providers/                # Anthropic 客户端 (llm.rs)、OpenAI 客户端 (openai.rs)、模型目录与重试
│   ├── context/                  # Token 估算、microcompact、自动 compact 压缩
│   ├── prompts/                  # 静态/动态系统提示词组装
│   ├── browser/                  # BrowserPool、BrowserManager、sidecar stdio JSON-RPC 客户端、URL 策略
│   ├── traffic/                  # TrafficStore、Repeater 重放引擎、HAR/cURL/Python 导出
│   ├── search/                   # web_search 多源引擎、查询解析、RRF 排序、熔断器、6 个 provider
│   ├── fetch/                    # web_fetch 抓取瀑布、HTML 提取、BM25、缓存、站点解析与浏览器兜底
│   ├── sitemap/                  # 路径路线图：JS 端点提取、URL 归一、索引/配额/落盘、site_map 工具、HTTP/SSE 路由
│   ├── web/                      # axum Web 服务：REST API、SSE、会话 supervisor、流量/浏览器/MCP/任务接口
│   └── attachments.rs            # 附件落盘存储与元数据管理
├── browser/
│   ├── pyproject.toml / uv.lock   # Python 依赖锁定（browser-use==0.13.14 等）
│   ├── oxsy_browser/             # sidecar 源码：JSON-RPC server、Chrome 启动、引擎、TabScope、抓包、安全
│   ├── smoke_test.py             # 基础冒烟测试（95 项）
│   ├── smoke_test_ext.py         # 扩展测试（141 项：动作/抓包/接管/策略等）
│   ├── smoke_test_owners.py      # 多 owner Tab 隔离专项测试（61 项）
│   ├── smoke_test_input.py       # 人机接管粘贴/按键输入专项测试（31 项）
│   └── smoke_test_view.py        # 浏览器实时画面 view RPC 专项测试（99 项：mock 70 + 真 Chrome 29）
├── web/
│   ├── src/                      # Next.js 16 App Router 源码（shadcn/ui 组件、页面与 SSE 流逻辑）
│   └── out/                      # 已预构建好的静态前端（oxsy web 默认直接伺服）
├── scripts/                      # API/UI E2E、多 Agent 隔离测试、mock 网关与本地靶场站点等工具脚本
├── docs/screenshots/             # README 展示的真实控制台截图
├── 开发设计文档.md                # 完整开发设计文档（架构、接口、提示词、配置、实测记录）
├── 搜索能力增强方案.md            # 联网搜索与网页抓取子系统施工规格书
└── 路线图方案.md                  # 浏览器 JS URL 路径路线图与 AI 思维链图方案（M1 已落地）
```

---

## 测试与验收

```bash
# 1. Rust 全量单元与集成测试（当前主干 1030 lib + 3 bin = 1033 测试全绿，全部离线 mock 不依赖外网）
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

`scripts/` 下提供的独立验收脚本（Python 3 标准库或项目 `.venv` 内 Playwright）：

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
| `scripts/sitemap_view_e2e.py` | 地址栏/标签页与 JS 路径路线图隔离端到端验收：在 WSL 自起独立 `OXSY_HOME` + 随机端口临时实例与本地靶站（>700KB 大 JS 尾部隐藏接口、懒加载 chunk、跨域 URL、真实 200/401 fetch），用真实 Chrome 验证 `view` 动作/标签管理/路线图接口与 AI `site_map` 工具；`--skip-ai` 可跳过模型调用 |
| `scripts/win_smoke_setup.ps1` | Windows 原生 sidecar 环境一键准备与冒烟测试脚本 |

---

## 设计文档与 Roadmap

- **开发设计文档**：[`开发设计文档.md`](./开发设计文档.md) —— 记录完整架构设计、提示词工程、上下文策略、模块接口、HTTP/SSE 契约、配置项、测试矩阵与已知限制。
- **联网搜索增强规格**：[`搜索能力增强方案.md`](./搜索能力增强方案.md)
- **路径路线图方案**：[`路线图方案.md`](./路线图方案.md)

**Roadmap**
- [x] Rust 主 Agent + 子 Agent 循环、工具编排、权限与 Hook、上下文压缩
- [x] Next.js + shadcn/ui 多模块控制台（思维链、调用链、模型与推理档位、子 Agent 实时抽屉）
- [x] 多模态工具结果（截图直读）、浏览器池与多 Agent Tab 隔离、域名与 SSRF 策略、敏感信息注入脱敏
- [x] 人机接管实时投屏、Burp 式流量面板（Repeater / HAR / cURL / WS / JSONL / 对话内嵌）与流量工具
- [x] LLM 重试退避与备用模型切换、OpenAI 兼容 Provider 与混合路由、effort 分层覆盖、JSON Schema 结构化输出
- [x] 多源 `web_search` 与多级 `web_fetch`（含免 Key 源、熔断与防截胡、BM25、ETag 缓存、浏览器兜底）、`research` 子 Agent 与 `web-research` Skill
- [x] 后台 Bash 与 `/tasks/` 看板、附件多模态上传、会话搜索/Fork/恢复、MCP Streamable HTTP 与管理页、跨会话长期记忆
- [x] 浏览器实时画面地址栏 / 前进后退刷新 / 标签页管理 / 空白页屏保说明（自动接管 + SSE 实时同步 URL）
- [x] JS URL 路径路线图（浏览器→网站→JS→隐藏接口自动提取、5MB 大 JS 完整提取、可拖动 React Flow 工作台、`site_map` 第 19 工具、AI 操作轨迹图层）
- [x] AI Token 用量监测（Provider 层逐次记录、按项目/会话/Agent/模型/来源聚合、`/usage/` 看板与 CSV 导出）
- [ ] 路线图思维链完整图模式（`ThoughtNode` 思考气泡 / `AgentActionNode` / 推理连线 / 时间回放）、SourceMap 源码还原与路径字典导出
- [ ] 浏览器/流量实战深度扩展（更多指纹与对抗场景适配、抓包规则引擎、自动化 payload 联动）
