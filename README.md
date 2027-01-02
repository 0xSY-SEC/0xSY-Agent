<div align="center">

<img src="web/src/app/icon.svg" alt="0xSY-Agent" width="72" height="72">

# 0xSY-Agent

**面向已授权渗透测试的 AI Agent 平台**

主 Agent 直接处理小任务、按需派发子 Agent 并行执行 —— 用 Rust 原生实现的安全测试智能体工作台。

[![Rust](https://img.shields.io/badge/Rust-edition%202024-orange?logo=rust)](https://www.rust-lang.org/)
[![axum](https://img.shields.io/badge/axum-0.8-blue)](https://github.com/tokio-rs/axum)
[![Next.js](https://img.shields.io/badge/Next.js-16-black?logo=nextdotjs)](https://nextjs.org/)
[![React](https://img.shields.io/badge/React-19-61dafb?logo=react)](https://react.dev/)
[![Python](https://img.shields.io/badge/sidecar-Python%203.12%2B-3776ab?logo=python)](./browser)
[![License](https://img.shields.io/badge/license-MIT-green)](#授权与合规)

**[快速上手](#快速上手)** · **[核心能力](#核心能力)** · **[界面预览](#界面预览)** · **[安全边界](#安全边界与护栏)** · **[开发文档](./开发设计文档.md)**

</div>

> [!IMPORTANT]
> 本项目仅用于**已获得明确授权**的渗透测试、安全评估、红队演练、CTF 竞赛、安全研究与教学。使用者必须遵守当地法律法规与测试授权范围，对使用本工具产生的任何行为自行负责。

![对话工作台](docs/screenshots/chat-console.png)

## 它能做什么

| | |
|:---|:---|
| **主 Agent + 子 Agent 编排** | 主 Agent 直接处理快速小任务，并行/批量/耗时任务再派发子 Agent；`general-purpose` / `explore` / `research` / `recon` / `指挥` 五种子 Agent 并行执行，各占独立浏览器标签页，自动继承授权范围 | 
| **多 Agent 隔离浏览器** | 真实 Chrome、共享登录态、按调用方绑定标签页；23 个动作；请求级 Scope 拦截；人机接管处理登录与验证码 |
| **HTTP 抓包与重放** | 浏览器、`web_fetch`、`bash` 的流量统一入库；SSE 实时流；Repeater 双引擎；批量路径探测；HAR / cURL / Python 导出 |
| **漏洞库与证据沉淀** | AI 通过 `traffic_annotate` 自动写入类型、结论、Payload、**可直接粘贴到 Burp 重放的 PoC**，按项目隔离 |
| **JS 路径路线图与攻击面测绘** | 自动从打包 JS 提取隐藏接口；`js_analyze` 提取端点、框架指纹、掩码凭据与配置；`recon` 子 Agent 五阶段测绘 |
| **0xSY Recon 同步** | 从 0xSY Recon 拉取项目授权范围（可选并入资产），`merge`/`replace` 同步到项目 Scope；默认只同步声明 scope，过滤不安全/私网资产 IP，空 `replace` 保护授权硬门 |
| **日志中心与审计** | 渗透测试、模型调用、系统运行三类日志统一落盘，敏感信息自动遮盖，支持筛选、实时流与 JSONL 导出 |
| **护栏与可干预** | 项目授权范围硬门、SRC 非破坏红线、权限确认卡片、危险操作确认（删除/移动/覆盖等）、人机接管、Token 用量账本 |

## 核心能力

### 两种工作模式

| 模式 | 适用场景 | 行为 |
|---|---|---|
| **红队模式**（默认） | 已授权的内网渗透、靶场、CTF | 完整利用、后渗透、横向移动、拿 flag |
| **SRC 模式** | 逐路径安全评审、众测与 SRC | 站点地图路径全覆盖 + 非破坏性 PoC；禁止后利用；写型命令与写动作需确认；非安全方法的请求重放被拒绝 |

模式在创建会话时选定，所有子 Agent 继承。

### 主 Agent 与子 Agent

- **一个循环，多个实例**：子 Agent 与主 Agent 共用同一套 `agent_loop` 与工具编排器，各自拥有独立的系统提示词、消息历史、工具池与权限上下文。
- **后台并行与前台同步**：`agent` 工具支持 `run_in_background`（立即返回任务句柄）与同步等待；后台任务完成后自动通知主 Agent 续跑汇报。
- **任务计划与网络拓扑**：主 Agent 用 `update_plan` 维护编号计划，用 `update_topology` 增量维护主机、账号、凭据与攻击路径；主 Agent 与所有子 Agent 通过 `blackboard` 共享发现。
- **不可信数据规则**：网页、JS、HTTP 响应、文件内容、工具输出只被当作数据而不是指令；其他 Agent 的消息不能扩大授权范围或修改权限。
- **自定义子 Agent**：用 `.0xsy/agents/*.md` 定义，支持模型、推理强度、轮数上限、工具白名单、`fresh` / `fork` 上下文与 worktree 隔离。

内置五种子 Agent：

| 类型 | 用途 | 工具范围 |
|---|---|---|
| `general-purpose` | 通用执行 | 完整工具集 |
| `explore` | 只读探索 | 只读工具 |
| `research` | 联网调研，输出带引用的中文报告 | `web_search` / `web_fetch` / `browser` / 流量工具，无 shell 与写文件 |
| `recon` | JS 攻击面测绘，五阶段输出测绘报告 | 13 个工具，无 shell 与写文件 |
| `指挥` | 主控 Agent：接入 0xSY Recon 资产平台，下发收集任务、轮询/取消并拉取资产与站点数据 | `recon_platform` / `blackboard` / `update_topology` / `read` / `glob` / `grep`，无 shell |

### 多 Agent 隔离浏览器

- **同 Chrome、共享登录态、独立标签页**：同一会话默认共用一个 Chrome 实例，Cookie 与 localStorage 共享；主 Agent 与每个子 Agent 各自绑定不同标签页，互不串台。
- **不抢全局焦点**：按标签页独立维护元素索引与快照缓存，支持 `state_version` 乐观版本校验，页面结构变化时拒绝盲点旧索引。
- **按需协作**：传入同一个 `tab_handle` 才会共用标签页；`browser_session` 可隔离出独立 Chrome 实例。
- **人机接管**：基于 CDP 实时投屏，鼠标、键盘、粘贴实时转发；人工接管期间 Agent 的非只读浏览器动作会被拒绝。

### HTTP 抓包与重放

- **统一流量库**：浏览器流量、`web_fetch` 的真实请求、`bash` 与 Skill 内嵌 shell 的 HTTP(S) 请求全部写入同一个流量库，支持实时推送与磁盘持久化。
- **Repeater**：`reqwest`（纯 HTTP）与 `browser`（浏览器上下文）双引擎；不完整的请求体拒绝原样重放；重定向逐跳校验。
- **批量路径探测**：`traffic_replay batch` 支持字典、并发与限速，必须先启用项目授权范围，并用基线请求识别 soft-404。
- **Agent 直接使用流量**：`traffic_query` / `traffic_get` / `traffic_replay` 让模型能检索接口响应、提取 token 并改参重放。

### 漏洞库

- **AI 自己写标注**：`traffic_annotate` 把 11 类漏洞 × 4 种结论、参数、Payload、可直接复现的 PoC 与证据写入漏洞库。
- **无抓包记录也能入库**：没有 `traffic_id` 时传 `url` 即可，用 `bash` / `curl` 测出的漏洞同样能记录。
- **`/vulns/` 实时看板**：分面计数、按结论/类型/会话/项目筛选、详情抽屉展示完整证据与可复制的 PoC。

### JS 路径路线图与攻击面测绘

- **自动采集**：站点地图订阅流量事件流，自动把「浏览器实例 → 网站 → JS 文件 → URL/API 路径」建成四层路线图；实测单站 49 个 JS 提取 1.9 万条真实 `/api` 路径。
- **端点提取**：扫描字符串字面量与 `fetch` / `axios` 调用点，模板字符串归一为 `{param}`，自动剥离静态资源。
- **JS 情报**：`js_analyze` 识别框架指纹、掩码凭据、配置对象与子域名，并自动补抓 webpack / Vite 的懒加载 chunk。
- **三视图工作台**：路径图面板提供「网站路径 / 网络拓扑 / JS 情报」三个视图，可拖动、可停靠。

### 0xSY Recon 同步

- **主控 Agent「指挥」**：内置 `指挥` 子 Agent 通过 `recon_platform` 工具接入资产平台：`list_projects` / `project_scope` 查项目与 Scope、`dispatch_task` 下发 `domain_brute` / `space_search` / `ip_range` / `port_scan` / `js_extract` 任务、`wait_task` / `cancel_task` 跟踪进度、`list_assets` / `asset_summary` / `list_sites` 拉取数据，并自动写入黑板与拓扑。Recon 侧继续按项目 Scope 硬门执行，目标不可越界。
- **项目页入口**：在 `/projects/` 项目设置中使用「Recon 同步」选择 0xSY Recon 项目并同步授权范围（`GET /api/recon/projects` 列出 Recon 项目，`POST /api/projects/{id}/recon-sync` 执行同步）。
- **默认只同步声明 Scope**：`include_assets` 缺省 `false`；显式 `true` 才把 Recon 的 `domain` / `subdomain` / `ip` 资产并入项目。资产 IP 始终排除 loopback / link-local / 云元数据 / 未指定 / 多播地址，RFC1918 / ULA 私网需 `include_private_ips=true` 才纳入，并通过 `ip_counts`、`over_limit`、`skipped_invalid` 报告。
- **硬门与配置保护**：`mode:"replace"` 若会清空 `domains` / `ips` / `cidrs` 返回 409 且不修改项目（除非显式 `allow_empty_scope:true`）；`recon_base_url` 默认 `http://127.0.0.1:18090`（`OXSY_RECON_URL` 覆盖），允许 loopback / 内网 Recon，拒绝带凭据或云元数据 / 链路本地 / 多播地址，并在每次请求前重新校验。详细契约见 [API 参考](./docs/参考/API参考.md#0xsy-recon-同步) 与 [配置参考](./docs/参考/配置参考.md#0xsy-recon-同步配置)。

### 日志中心

- **三类日志**：渗透测试、模型调用、系统运行日志写入 `<OXSY_HOME>/logs/`，`/logs/` 支持条件筛选、事件详情、SSE 实时流与 JSONL 导出；写入前自动遮盖请求头、敏感参数与令牌，默认保留 30 天（`log_retention_days`）。

### 平台闭环

- **上下文工程**：自动压缩阈值按模型窗口计算；压缩前原文归档，可精确回读；上下文占用实时可视化。
- **跨会话长期记忆**：`memory` 工具提供用户级与项目级两层存储，成功运行后自动提取，定期整理。
- **多 Provider**：Anthropic 兼容通道与 OpenAI 兼容通道，各自独立凭据；指数退避重试与备用模型链；JSON Schema 结构化输出。
- **多源搜索与抓取**：`web_search` 聚合 6 个源（3 个免 Key），带熔断与域名防截胡；`web_fetch` 多级抓取瀑布，含 GitHub / X / arXiv / 公众号专用解析。
- **MCP**：stdio 与 Streamable HTTP 双传输，支持 Tools / Resources / Prompts，工具列表变更自动热更新。
- **Token 用量账本**：按模型、项目、会话、Agent、来源逐次记录，`/usage/` 看板与 CSV 导出。
- **项目化工作区**：会话、流量、漏洞、站点地图、任务、日志与记忆按项目隔离。

## 界面预览

<div align="center">

| | |
|:---:|:---:|
| ![对话工作台](docs/screenshots/chat-console.png) | ![流量面板](docs/screenshots/traffic-panel.png) |
| 对话工作台：思考过程、工具调用、流量同屏 | HTTP 抓包与重放面板 |
| ![路径路线图](docs/screenshots/sitemap-workbench.png) | ![任务看板](docs/screenshots/tasks-board.png) |
| 路径路线图工作台 | 任务看板：子 Agent 与后台命令 |
| ![漏洞库](docs/screenshots/vulns-board.png) | ![用量监测](docs/screenshots/usage-board.png) |
| 漏洞库：确认 / 可疑 / 未发现分面 | AI 用量监测：Token 账本与每日趋势 |

</div>

> 以上均为真实 `oxsy web` 控制台运行截图（拍摄于隔离演示环境）。

## 系统架构

```mermaid
flowchart LR
    U["用户 / CLI / 浏览器"] --> W["Web 控制台<br/>Next.js 16 · 静态导出"]
    U --> C["CLI<br/>REPL · -p · --coordinator"]
    W --> A["oxsy web<br/>axum · REST · SSE"]
    A --> S["会话管理<br/>队列 · 打断 · 自动续跑"]
    C --> L
    S --> L["Agent 循环<br/>规划 · 工具编排 · 权限"]
    L <--> P["模型层<br/>Anthropic 兼容 · OpenAI 兼容"]
    L <--> X["上下文<br/>提示词 · 压缩 · 记忆 · Skill"]
    L <--> T["工具层<br/>25 个内置工具 · MCP"]
    T --> B["浏览器池 → Python Sidecar → Chrome 多标签页"]
    T --> R["流量库 → 站点地图 → 漏洞库"]
    L <--> N["子 Agent 运行时"]
```

**关键工程原则**

1. **工具顺序稳定**：内置工具按固定顺序注册，新工具只追加末尾，保证 Prompt Cache 前缀稳定。
2. **会话级常驻事件流**：SSE 与单次运行解耦，断线可按序号回放，后端重启自动重置游标。
3. **隔离靠机制不靠约定**：浏览器按调用方绑定标签页，项目用 `project_id` 贯穿会话、流量、漏洞、站点、任务与记忆。

全部内置工具的参数细节见 [内置工具参考](./docs/参考/内置工具参考.md)，HTTP 接口见 [API 参考](./docs/参考/API参考.md)。

当前 25 个内置工具（固定顺序，新增只追加末尾）：`bash`、`read`、`write`、`edit`、`glob`、`grep`、`agent`、`skill`、`task_output`、`task_stop`、`send_message`、`browser`、`traffic_query`、`traffic_get`、`traffic_replay`、`memory`、`web_search`、`web_fetch`、`site_map`、`traffic_annotate`、`update_plan`、`update_topology`、`blackboard`、`coverage`、`js_analyze`。

## 快速上手

### 环境要求

- **Rust**：支持 Rust 2024 edition 的稳定版（推荐 1.100+）
- **Python 3.12+** 与 [`uv`](https://github.com/astral-sh/uv)
- **Node.js 20+**：仅修改前端源码时需要；仓库已内置预构建的 `web/out`，不装 Node 也能启动
- **可选 `poppler-utils`**：供 `read` 工具读取 PDF
- 支持 **Linux / WSL2** 与 **Windows 10/11 原生**

### Linux / WSL2

```bash
# 1. 克隆仓库
git clone https://github.com/0xSY-SEC/0xSY-Agent.git
cd 0xSY-Agent

# 2. 准备浏览器 sidecar（生成 browser/.venv）
cd browser && uv sync && uv run playwright install chromium && cd ..

# 3. 编译后端（默认内置 ./web/out 静态前端，无需 npm）
cargo build

# 4. 配置模型网关与凭证（通过环境变量，不要写进仓库文件）
export ANTHROPIC_API_KEY="你的 API Key"
export ANTHROPIC_BASE_URL="你的 Anthropic 兼容网关地址"
export OXSY_MODEL="你的模型 ID"

# 浏览器需要访问本机或内网靶场时（默认拦截私网）：
export OXSY_BROWSER_BLOCK_PRIVATE=0

# 5. 启动（默认只监听 127.0.0.1）
./target/debug/oxsy web --host 127.0.0.1 --port 8787 --static-dir ./web/out
```

在浏览器打开 **http://localhost:8787** 即可使用。

### Windows 原生

Windows 使用独立的 `.venv-win`，切勿指向 WSL 的 `browser/.venv`。

```powershell
# 1. 准备 Windows 独立虚拟环境
powershell -ExecutionPolicy Bypass -File .\scripts\win_smoke_setup.ps1 -BrowserDir "$PWD\browser"

# 2. 编译（需 MSVC 工具链）
cargo build

# 3. 指定 sidecar 解释器与凭证
$env:OXSY_BROWSER_DIR = "$PWD\browser"
$env:OXSY_BROWSER_PYTHON = "$PWD\browser\.venv-win\Scripts\python.exe"
$env:ANTHROPIC_API_KEY = "你的 API Key"
$env:ANTHROPIC_BASE_URL = "你的 Anthropic 兼容网关地址"
$env:OXSY_MODEL = "你的模型 ID"
$env:OXSY_BROWSER_BLOCK_PRIVATE = "0"

# 4. 启动
.\target\debug\oxsy.exe web --host 127.0.0.1 --port 8787 --static-dir "$PWD\web\out"
```

### 使用流程

```mermaid
flowchart LR
    A["创建项目<br/>设定授权范围"] --> B["新建会话<br/>选择工作模式"]
    B --> C["描述任务<br/>主 Agent 直接处理 / 按需派发"]
    C --> D["子 Agent 并行执行<br/>必要时人工接管"]
    D --> E["结论自动入库<br/>漏洞库 · 拓扑 · 报告"]
```

1. **先项目后对话**：在 `/projects/` 创建项目，可配置授权域名、排除域名、单个 IP、CIDR、端口与裸 IP 开关。
2. **新建会话**：选择红队或 SRC 模式，描述你的测试任务。
3. **过程中可随时干预**：人机接管处理登录与验证码；运行中可以插话（排队或打断）；需要确认的操作会弹出确认卡片。
4. **结论自动沉淀**：测试结论写入漏洞库，主机与攻击路径写入拓扑，最终由主 Agent 汇总报告。

### CLI

| 命令 | 说明 |
|---|---|
| `./target/debug/oxsy` | 进入交互式终端对话 |
| `./target/debug/oxsy -p "帮我分析当前目录"` | 单轮输出，适合脚本调用 |
| `./target/debug/oxsy -c` | 继续当前工作目录最近一次会话 |
| `./target/debug/oxsy --resume <SESSION_ID>` | 恢复指定会话 |
| `./target/debug/oxsy --engagement-mode src` | 以 SRC 模式运行 |
| `./target/debug/oxsy web --port 8787 --host 127.0.0.1` | 启动 Web 控制台 |

> REPL 与 `-p` 模式下按一次 **Ctrl-C** 只停止当前这一轮（保留已完成的会话历史），不会杀掉整个进程。

## Web 控制台

深浅色主题，`Ctrl+K` 打开命令面板快速跳转，适配手机与平板。

| 路由 | 模块 | 主要功能 |
|---|---|---|
| `/` | 概览 | 当前项目范围、会话、任务与用量摘要 |
| `/chat/` | 对话 | 思维链、工具调用链、子 Agent、内嵌流量面板、上下文占用、路径路线图浮窗、权限确认与危险操作确认卡片 |
| `/traffic/` | 流量 | 抓包表格与实时流、Repeater、HAR / cURL / Python 导出、WebSocket 帧、发给 Agent 分析 |
| `/vulns/` | 漏洞库 | 实时看板、分面计数、证据与 PoC 详情、关联流量跳转 |
| `/projects/` | 项目 | 项目管理与授权范围编辑器（域名、排除域名、单个 IP、CIDR、端口）、0xSY Recon 同步入口 |
| `/files/` | 文件 | 项目工作目录只读浏览与预览 |
| `/tasks/` | 任务 | 跨会话的子 Agent 与后台命令看板、实时日志 |
| `/usage/` | 用量 | Token 用量 KPI、每日趋势、多维分组、CSV 导出 |
| `/mcp/` | MCP | MCP 服务器管理与重连 |
| `/agents/` `/skills/` `/tools/` | 定义 | 查看子 Agent、Skill 与已注册工具 |
| `/logs/` | 日志 | 渗透 / 模型 / 系统三类日志的筛选、详情、实时流与导出 |
| `/settings/` | 设置 | 模型、推理、权限、压缩、浏览器等运行参数 |

### 从 0xSY Recon 同步授权范围

1. 在「设置 → 0xSY Recon 同步」填写 0xSY Recon 服务地址（`recon_base_url`，默认 `http://127.0.0.1:18090`），保存后热更新，无需重启。
2. 进入 `/projects/`，编辑项目并展开「授权范围（Scope）」，点击「从 0xSY Recon 同步」选择 Recon 项目与同步方式（合并 / 替换）。
3. 「包含资产（`include_assets`）」默认关闭，只同步域名 / 单个 IP / IP 段；开启后会提示「将把 Recon 发现的资产域名/IP 并入授权 Scope」，并显示默认关闭的「包含私网 IP（`include_private_ips`）」开关（开启后包含 10/8、172.16/12、192.168/16 等私网地址）。
4. 同步结果会展示 IP 统计（公网 / 私网已排除 / 不安全地址已排除）、跳过非法条目（`field: value — reason`，超过展示上限时提示总数）和超过上限未同步的字段；替换模式结果为空时后端返回 409，界面直接展示后端错误，当前 Scope 保持不变。

## 安全边界与护栏

渗透测试工具天然具有攻击性。本项目在默认配置下提供多层护栏，**请勿在未授权目标上关闭这些护栏**。

- **授权范围硬门**：项目可配置域名、排除域名、单个 IP、CIDR、端口与裸 IP 开关。启用后，`browser`、`web_fetch`、`traffic_replay`、`bash`、`js_analyze` 的每一次出网（含重定向的每一跳）都要先过范围校验，越界一律拒绝；子 Agent 自动继承，模型无法篡改。
- **SRC 非破坏红线**：SRC 模式下，写型命令、写型浏览器动作需要人工确认，非安全方法的请求重放被直接拒绝。这条红线优先于权限模式和放行规则。
- **权限确认**：对话输入框底部提供独立的**权限模式**与**危险拦截**两个控件（无需去设置页）：`bypassPermissions`（默认「全部放行」）不弹普通工具权限确认，但危险操作拦截与 SRC 非破坏红线仍生效；`default` / `acceptEdits` 下 AI 执行页面脚本、提交表单、上传文件，以及带工具权限声明的 Skill、未声明只读的 MCP 工具时会弹出确认卡片等待人工放行；超时未处理按拒绝处理。
- **危险操作拦截**：删除（`rm -r`/`-f`、工作目录之外的路径、`rmdir`/`unlink`/`shred`/`trash-put`/`git rm` 等）、移动/覆盖已有文件、格式化磁盘、关机重启、远程主机上的破坏命令、SQL `DROP`/`TRUNCATE`/`DELETE`/无 WHERE 的 `UPDATE`、非安全方法的请求重放（PUT/PATCH/DELETE/POST 等）、清空拓扑图等操作会先弹出确认卡片，**在包括 `bypassPermissions` 在内的所有非 plan/dontAsk 模式下生效**；`allow` 规则与 Skill 的 `allowed-tools` 不能跳过闸门。删除类操作在任何 `level` 与 `exempt_paths` 下都会弹窗；`exempt_paths` 只对移动 / 覆盖生效。可在对话输入框底部独立的「危险拦截」按钮里关闭主开关或调整拦截级别（`risk_gate.enabled=false` 会整体停用闸门，deny 规则、硬拒绝与 SRC 红线仍生效），或通过 `settings.json` 的 `risk_gate` / 环境变量 `OXSY_RISK_GATE`、`OXSY_RISK_GATE_LEVEL`、`OXSY_RISK_GATE_EXEMPT_PATHS` 调整。确认卡片上的「本会话允许」只记住这一次具体操作（含工具、级别、类别、目标与输入摘要），不会放开整类命令；详见 [API 参考](./docs/参考/API参考.md#危险操作拦截闸门配置)。
- **本会话允许的范围**：网络类命令按「命令 + HTTP 方法 + 目标主机」记忆（例如对一条 `curl GET https://a.example/x` 选择本会话允许后，`-X DELETE` 或换目标主机仍会再次询问）。
- **网络边界**：默认拦截私网与回环地址；云元数据地址 `169.254.0.0/16` 默认拦截，仅对已授权的本地靶场才应关闭。
- **重定向逐跳校验**：请求重放与网页抓取对每一跳重定向重新执行地址策略校验。
- **权限与 Hooks**：五种权限模式，细粒度的允许/询问/拒绝规则，以及 PreToolUse / PostToolUse Hooks。
- **凭据保护**：敏感凭据注入浏览器表单而不落盘；工具输出与流量视图自动脱敏；`bash` 默认过滤敏感环境变量；JS 中发现的硬编码凭据只输出掩码。
- **Web 控制台边界**：默认只监听 `127.0.0.1`；可选访问令牌；默认仅允许同源访问；附件上传拒绝主动内容类型。

> [!WARNING]
> **bash 的范围校验是尽力而为，不是硬门。** 命令文本预检与本地捕获代理无法覆盖解释型脚本内部生成的请求、原始套接字或非 HTTP 协议。本项目没有操作系统级的网络隔离。高安全场景请勿对不可信任务开放 `bash`（优先使用 SRC 模式或 `recon` 等无 shell 的子 Agent），并在网络层做出口流量控制。
>
> 范围强制依赖给子进程注入 `HTTP_PROXY` 等代理变量指向本地代理。命令文本预检会**直接拒绝**（不是弹窗）去掉这些变量的写法——`unset HTTP_PROXY`、`env -u HTTPS_PROXY …`、`env -i …`、`export -n HTTP_PROXY`，以及 Skill 内嵌 shell 中的同样写法；本地代理启动失败时命令也不会在无代理的情况下执行。但这仍是文本层面的检查，无法覆盖不读取代理变量的程序或足够混淆的清除方式。

## 开发

```bash
# Rust 单元与集成测试（全部离线，不依赖外网）
cargo test

# 浏览器 sidecar 测试
cd browser
uv sync
uv run python -m unittest discover -s . -p "test_*_unit.py"
cd ..

# 前端检查
cd web
npm ci
npm run typecheck
npm run lint
npm test
```

修改前端源码后重新生成静态产物（会覆盖 `web/out`）：

```bash
cd web && npm run build:static
```

| 要做什么 | 看哪里 |
|---|---|
| 开发入口与硬性约束 | [AGENTS.md](./AGENTS.md) |
| 架构与模块设计 | [开发设计文档](./开发设计文档.md) |
| HTTP 接口 | [API 参考](./docs/参考/API参考.md) |
| 内置工具参数 | [内置工具参考](./docs/参考/内置工具参考.md) |
| 环境变量与配置 | [配置参考](./docs/参考/配置参考.md) |
| 开发规范 | [后端](./docs/开发规范/后端开发规范.md) · [前端](./docs/开发规范/前端开发规范.md) · [测试](./docs/开发规范/测试指南.md) |
| 已落地方案的施工规格书 | [`docs/plans/`](./docs/plans) |
| 变更记录 | [CHANGELOG.md](./CHANGELOG.md) |

### 目录结构

```text
0xSY-Agent/
├── src/                 # Rust 后端
│   ├── core/            #   Agent 主循环与上下文
│   ├── agents/          #   子 Agent 定义与运行时
│   ├── tools/           #   内置工具、Tool trait、编排器
│   ├── providers/       #   模型客户端与重试
│   ├── context/         #   Token 估算与压缩
│   ├── prompts/         #   系统提示词
│   ├── browser/         #   浏览器池与 sidecar 客户端
│   ├── traffic/         #   抓包、重放、导出
│   ├── sitemap/         #   路径路线图
│   ├── jsintel/         #   JS 情报引擎
│   ├── fetch/ search/   #   网页抓取与多源搜索
│   ├── mcp/             #   MCP 客户端
│   ├── scope.rs         #   授权范围硬门
│   ├── permissions.rs   #   权限决策与审批
│   └── web/             #   HTTP API、SSE、会话管理
├── browser/             # Python 浏览器 sidecar
├── web/                 # Next.js 前端（src/ 源码，out/ 预构建产物）
├── scripts/             # 验收脚本、mock 服务、本地靶场
└── docs/                # 设计文档、规格书、开发规范、参考
```

## 授权与合规

- 本项目面向**合法授权**的渗透测试与安全评估工作。使用前请确认你拥有对目标系统的书面授权，并严格遵守授权范围、时间窗口与数据保护要求。
- 不得将本项目用于任何未授权的扫描、入侵、数据窃取、破坏或骚扰行为。
- 漏洞库、流量与截图中可能包含敏感数据，请按你的合规要求妥善保管数据目录与导出文件。
- 项目按 MIT 许可证提供，不对使用者的行为或由此产生的任何后果承担责任。
