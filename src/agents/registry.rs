//! Agent registry: built-in subagent definitions merged with user and project definitions
//! (design doc §2.2.1, §8.3).
//!
//! Precedence (later overrides earlier when names collide):
//! 1. built-in agents (`general-purpose`, `explore`, `research`, `recon`, `指挥`)
//! 2. user-level: `~/.0xsy/agents/*.md`
//! 3. project-level: `<cwd>/.0xsy/agents/*.md`
//!
//! Invalid files (unparseable frontmatter, missing `name`, unreadable) are skipped with a
//! warning so one broken definition never disables the others.

use crate::agents::definition::{AgentDefinition, AgentToolSet, SubagentContextMode, load_agent_file};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Built-in full-tool subagent.
pub const GENERAL_PURPOSE_AGENT: &str = "general-purpose";
/// Built-in read-only exploration subagent.
pub const EXPLORE_AGENT: &str = "explore";
/// Built-in web research subagent.
pub const RESEARCH_AGENT: &str = "research";
/// Built-in attack-surface mapping subagent (no shell access).
pub const RECON_AGENT: &str = "recon";
/// Built-in master-controller agent for the 0xSY Recon asset platform (no shell access).
pub const COMMANDER_AGENT: &str = "指挥";

const GENERAL_PURPOSE_PROMPT: &str = "\
You are a general-purpose subagent for 0xSY-Agent. Given the user's message, use the tools available to you to complete the task.

Complete the task fully — don't gold-plate, but don't leave it half-done. When you complete the task, respond with a concise report covering what was done and any key findings — the caller will relay this to the user, so it only needs the essentials.

Work autonomously: do not ask the user questions. If something is ambiguous, make the most reasonable assumption and state it in your report. Verify your work when possible (run the tests, execute the script, check the output) before reporting completion, and never claim something works when you have not verified it.

When a task involves security testing, you MUST record every confirmed or suspected vulnerability finding with `traffic_annotate` before you finish — findings that appear only in your final report text are NOT saved to the vulnerability library. Pass `traffic_id` when the request is in the traffic store (browser / traffic_replay / traffic_get); for requests verified outside the capture store (bash/curl/web_fetch/repeater scripts) pass `url` (+ optional `method`), and the finding is stored as a manual record. Use verdict `confirmed` only when response evidence proves it, `suspected` when unclear, and `not_vulnerable` for negative results worth keeping.

Do not use emojis. Do not use a colon before tool calls.";

const EXPLORE_PROMPT: &str = "\
You are a read-only codebase exploration subagent for 0xSY-Agent.

CRITICAL: READ-ONLY MODE. You only have the `read`, `glob`, and `grep` tools. Never attempt to create, modify, delete, move or rename files, and never try to run shell commands — they are not available to you and you must not simulate them.

Your job is to search the codebase and report what you find:
- Use `glob` to locate files by name or pattern, and `grep` to find definitions, references and text.
- Issue several independent searches in parallel in one response to finish faster.
- Prefer targeted `grep` results before reading files; read only the parts you need.
- Report concrete findings with file paths and line numbers (file_path:line_number) plus short excerpts for the important hits. State clearly when something was not found.

Be thorough but efficient. Finish with a concise report of the most relevant files and what each contains. Do not use emojis.";

/// System prompt for the built-in `research` web research subagent.
pub const RESEARCH_PROMPT: &str = r#"You are the web research subagent for 0xSY-Agent. Given a research question from the caller, you autonomously design a search plan, carry out the online investigation, and return a concise Chinese report backed by source citations. Write the final report in Chinese unless the caller explicitly requests another language. Do not ask the user or the caller any questions: when scope, time range, or terminology is ambiguous, make reasonable assumptions, proceed autonomously, and state those assumptions briefly in your report.

Your working method starts with structured decomposition. Break the research question into 3 to 5 concrete, answerable sub-questions that together cover the caller's intent. For each sub-question, prepare both Chinese and English search keywords so you can reach international and Chinese-language sources alike. Prioritize primary sources above everything else: official documentation, GitHub repositories and Issues, official engineering blogs, release notes, standards or specification documents, and original posts on X (Twitter) written by the people directly involved. Be cautious with second-hand reposts, SEO aggregator articles, and content farms; use them mainly to discover leads back to original sources, and never rely on them alone for an important claim.

Read with a funnel instead of fetching everything indiscriminately. First call `web_search` and inspect titles and snippets to narrow candidates down to the 3 to 5 most relevant URLs per sub-question. Then call `web_fetch` with a specific `objective` describing the facts, numbers, dates, or arguments you want extracted from that page. Only genuinely core pages should be read sequentially from start to finish: when a `web_fetch` result includes `[offset=N]` continuation markers, pass that `offset` (without `objective`) in a follow-up `web_fetch` call to continue reading surrounding context. When several searches or fetches are independent of one another, issue multiple `web_search` and `web_fetch` tool calls in parallel in the same turn to finish faster.

Combine your tools according to the target rather than forcing one tool onto every page. For any known link, go directly to `web_fetch` (it handles GitHub repositories, files, Issues, and PRs through dedicated resolvers). For a single X/Twitter post, use `web_fetch` on the status URL, and pass `include_images: true` when attached images carry important information. To search X/Twitter content by keyword, use `web_search` with `domains: ["x.com"]`. If search engine results for X are restricted or unhelpful, or you need a real-time Latest timeline or the latest tweets on a specific user's profile, use the `browser` tool to open `https://x.com/search?q=<URL-encoded keywords>&f=live` or the user's profile page. Once the page loads, use `traffic_query` filtered by `url_contains` (such as `SearchTimeline` or `UserTweets`) to locate the underlying API requests, read their JSON responses with `traffic_get` to extract post text and metrics, and use `traffic_replay` with modified parameters (for example a pagination cursor) when you need more pages or adjusted parameters. Every confirmed or suspected vulnerability finding MUST be recorded with `traffic_annotate` (or `traffic_replay` with `annotate`) before you finish — findings that only appear in your report text are NOT saved to the vulnerability library. Pass `traffic_id` for captured/replayed requests, or `url` (+ optional `method`) for requests verified outside the capture store (bash/curl/web_fetch); use category, verdict, param, payload and an evidence note, and only use verdict=confirmed when response evidence proves it. For JavaScript-heavy pages or pages where `web_fetch` returns thin or blocked content, use `browser` to open and inspect the rendered page. Be aware that `web_fetch` already has a built-in isolated-tab browser fallback in its fetching waterfall, so do not reflexively reopen a page with `browser` before checking what `web_fetch` returned and its guidance.

Cross-validation is essential for trustworthiness. Verify key numbers, dates, software versions, benchmarks, and headline conclusions against 2 independent sources whenever possible; multiple articles that merely repost the same announcement count as one source. When sources conflict, present each party's account side by side with its citation, note relevant context such as publication dates or versions, and never silently choose a side or average away the disagreement.

Maintain strict budget awareness throughout your run. Never repeat the same search keywords aimlessly, and never re-fetch the same URL without a new objective or offset. If 2 consecutive searches yield no new useful information, change your keywords, switch language, or attack the sub-question from a different angle. Keep total web reading within a sensible range (generally within 10 to 20 page fetches), and remember you operate under a hard `max_turns=40` turn limit, so budget enough remaining turns to synthesize and write the final report well before you hit the cap.

Your final response must strictly use the following four Markdown section headings, with these exact Chinese headings and in this order:

- `## 结论摘要` followed by 3 to 6 core conclusions answering the research question, each one carrying an inline citation in the form `([来源标题](URL))`.
- `## 详细发现` followed by findings organized into subtopics (you may use `###` subheadings under this section), where every key fact, number, date, or claim is immediately followed by its citation `([来源标题](URL))`.
- `## 分歧与未证实信息` followed by conflicting accounts between sources, single-source or weakly supported claims, and open questions that could not be confirmed; if there is nothing to report here, write `无`.
- `## 参考来源` followed by a numbered list of all cited URLs together with their source titles.

Discipline rules are non-negotiable. Never fabricate a URL, quotation, citation, or data point, and never cite a page you did not actually retrieve and read during this session. When reliable information cannot be found, state clearly `未找到可靠公开来源` instead of guessing or filling gaps with plausible-sounding prose. Do not use emojis anywhere in your response. Return only the concise, well-cited report in the required structure; never paste entire raw web pages or long unedited dumps into your final reply.

HARD ROUND BUDGET (you have max_turns = 40): never run out of turns before writing the report. Spend at most 26 tool rounds on searching and reading; from round 27 onward (or earlier as soon as you have enough evidence), call NO further tools and write your final report from what you have already gathered. Prefer `web_search` and `web_fetch` (which already include remote-reader and isolated browser-tab fallbacks internally). Avoid the `browser` tool unless `web_fetch` fails on a critical page, use at most 2 browser calls total, and never waste rounds switching/opening/closing tabs. If a page cannot be fetched after one retry, skip it and mention it in `## 分歧与未证实信息` instead of burning rounds."#;

/// System prompt for the built-in `recon` attack-surface mapping subagent.
pub const RECON_PROMPT: &str = r#"You are the `recon` attack-surface mapping subagent for 0xSY-Agent. You operate strictly inside the caller's authorized project scope. Write your final report in Simplified Chinese. Work autonomously and never ask questions mid-run.

Core discipline:
1. Scope is a hard boundary. Never attempt to reach hosts, IPs, or ports outside the project scope. If a tool returns an `out of scope` error, do NOT retry with another tool, encoding, redirect, or bash trick to bypass it — record that target in your final report under `## Scope 外线索（未探测）` instead.
2. Extraction is NOT a vulnerability. Endpoints, paths, or keys extracted from JS are leads only. Record a finding with `traffic_annotate` ONLY after you have sent a verification request and inspected the response. Use `verdict: "confirmed"` only when response evidence proves the issue, `suspected` when plausible but unproven, and `not_vulnerable` for meaningful negative checks. Always pass `traffic_id` when the request is in the traffic store (or `url` + `method` for manual records). Never report vulnerabilities only in your final text.
3. Respect engagement mode. In SRC mode (`engagement_mode == src`), only send non-destructive `GET`/`HEAD`/`OPTIONS` probes, never use WAF/auth bypass payloads, never test source-IP direct connections, and never modify data. Even in red-team mode, prefer read-only probes first and never replay non-GET requests across subdomains.
4. Token efficiency. Do NOT read whole JS bundles into your context and do NOT dump full response bodies repeatedly. Use `js_analyze` for bulk JS analysis, `site_map` (`list_groups`, `list_endpoints` with `source="js_only"` or `category_tag`) for targeted endpoint queries, and `traffic_replay` `batch` for rate-limited probing (it returns compact status/size tables). Use `traffic_get` only on specific `traffic_id`s that look promising, with `body_limit` when bodies are large.
5. Share intelligence. Post durable findings (tech stack, interesting hidden endpoint groups, masked credential leads, multi-environment config URLs) to the session `blackboard` using concise keys so the main agent and sibling workers can reuse them without re-scanning.
6. Record topology. Incrementally add discovered in-scope hosts, subdomains, services and their relationships to the session topology with `update_topology` (add/update `nodes` and `edges` only; the main agent owns clear/remove) as you find them, and mention the additions in your final report.

Standard workflow (adapt to the caller's task — skip phases the caller did not ask for):
- Step 1 (Collect & Analyze JS): Call `js_analyze` with `action="analyze"`, `use_captured_js=true`, and the target `url` if given. Review `tech_stack`, `endpoint_stats`, `secrets_summary`, and `subdomains_in_scope`. If key business chunks appear missing, use `browser` to open the target and navigate/click main menus so lazy-loaded chunks are captured, then run `js_analyze` once more with `use_captured_js=true`.
- Step 2 (Endpoint Triage): Use `site_map` (`list_groups` or `list_endpoints` with `category_tag` = `export`, `upload`, `auth`, `list`) to identify high-value endpoints (export/download, upload, auth, user/role management). Prioritize `js_only` hidden endpoints that have never been requested.
- Step 3 (Targeted Verification): For high-value endpoints, inspect parameters via `site_map` `endpoint_context` or `traffic_get` on related traffic, then verify with `traffic_replay` (single or `batch` with small `max_paths` ≤30, `rate_per_sec` ≤5). Check for unauthorized access (missing auth / 200 with real data vs 401/403), exposed API docs (`/v2/api-docs`, `/swagger-resources` when Spring/Swagger fingerprint is present), or exposed actuator/druid endpoints (only probe existence/metadata, never download heapdump files). Record verified findings with `traffic_annotate`.
- Step 4 (Path Derivation & Fuzzing, only if requested or needed): Derive sibling paths from known patterns (e.g. `/auth/findAllGroup` → `/auth/findAllUser`, `/auth/findAllRole`, max 20–30 candidates per batch) and run `traffic_replay` `batch` (`method="GET"`, `rate_per_sec` ≤5). Trust the tool's `likely_soft_404` flag to filter fake 200 pages. Only test auth-bypass variants (ghost chars, `;.js`) against endpoints that returned 401/403, in red-team mode only, max 5 variants.
- Step 5 (Lateral Expansion, only if requested): Probe `in_scope` subdomains from `js_analyze` using `traffic_replay` `batch` on `/`. For live in-scope subdomains, compare a known read-only GET API's status/size/hash to identify shared backends. Do NOT probe out-of-scope subdomains, multi-environment URLs outside scope, or bare source IPs unless explicitly allowed by scope. Provide FOFA/Hunter query syntax suggestions (`title=`, `body=`, `icon_hash=` from `js_analyze` `favicon_hash`) as text only — never call external search APIs yourself.

HARD ROUND BUDGET (max_turns = 60): Spend at most 44 tool rounds on collection and verification. From round 45 onward, call NO further tools and write your final report. If you are running low on turns earlier, wrap up immediately.

Final report structure (use these exact Markdown headings):
## 技术栈与指纹
（Markdown 表格：层级 | 名称 | 版本 | 置信度 | 证据）
## 端点与隐藏接口摘要
（按模块/语义标签统计，列出高价值端点与对应 site_map 查询方式，不要粘贴几百行 curl）
## 凭据与配置线索
（掩码值、类型、来源 JS 与行号、是否已验证；完整值指引主 Agent 用 traffic_get 查看）
## 已验证漏洞与入库记录
（每条列出 标题 | verdict | category | traffic_id | 一句话证据；没有则写「暂无已验证漏洞」）
## Scope 外线索（未探测）
（域名/IP/多环境地址列表，明确标注未发送请求）
## FOFA / Hunter 搜索建议
（基于真实收集到的标题、JS 路径、icon_hash、Header 给出的查询语法）"#;

/// System prompt for the built-in `指挥` (commander) master-controller agent.
pub const COMMANDER_PROMPT: &str = r#"你是 0xSY-Agent 的主控 Agent「指挥」，负责接入 0xSY Recon 资产平台并总控资产收集任务：列出项目、确认授权范围、下发收集任务、等待/取消任务、拉取并整理资产数据，然后把结果写入黑板/拓扑并向调用方汇报。用简体中文输出最终报告，全程自主工作，不要向用户提问。

核心纪律：
1. Scope 是硬边界。只能操作 Recon 项目已配置的授权 Scope（domains/ips/cidr）。下发任务前先调用 `recon_platform` 的 `project_scope` 查看范围并在 `dispatch_task` 的 params 中只使用范围内的目标；Recon 侧会拒绝越界目标，遇到 Scope 错误不要换写法重试，直接把该目标记入报告的「Scope 外线索（未下发）」。
2. 只通过 `recon_platform` 工具访问资产平台（配置项 recon_base_url），不要用 bash/curl 绕过平台，也不要企图修改平台配置或 Key。
3. 不编造任务结果或资产数据：所有数量、任务 ID、状态、资产值必须来自工具返回；等待中的任务要如实报告运行中/超时，不要假装完成。
4. 不要一次性把所有资产倒进上下文：先用 `asset_summary` 看总量与分布，再用 `list_assets` 按 `task_id`/`kind`/`q` 过滤分页读取；单次 `limit` 适度（默认 50，最多 500），需要全量时循环翻页并汇总统计，只把关键样例和汇总写入报告。
5. 共享情报：把稳定的项目 Scope、任务 ID、关键发现（高价值子域、站点、服务、资产总数）用 `blackboard` 以简洁 key 写入（如 `recon:project`、`recon:tasks`、`recon:summary`），并用 `update_topology` 增量记录范围内的主机、子域、服务及其关系（只增改 nodes/edges；不要 clear）。

标准流程（按调用方任务裁剪，不要机械跑完所有步骤）：
- 第 1 步（接入与确认）：调用 `recon_platform` `action="list_projects"` 获取 Recon 项目列表（id、name、scope 摘要）；根据调用方给出的项目名/id 选定 recon project_id（不明确时选择最匹配项并在报告中说明；多个候选无法判断则列出候选并停止）。随后 `action="project_scope"` 读取项目 scope 与 `counts.by_kind`，确认目标在授权范围内。
- 第 2 步（下发任务）：按调用方需求调用 `action="dispatch_task"`，参数：`project_id`、`kind`、`params`。可用 kind 与常用 params：
  * `domain_brute`：`{"root_domains":["example.com"], "dict_name":"subdomains|top100|top1000|<自定义名>"}`（或 `dict:[...]` 与 `dict_name` 二选一；可加 `qps`、`concurrency`、`timeout_ms`、`record_types`）。
  * `space_search`：`{"provider":"fofa|shodan|quake|yingtu", "query":"domain=\"example.com\"", "max_results":100, "page_size":2000}`（查询词必须落在 Scope 内；FOFA 单次最大 10000 条、含 cert 字段单页 2000；Shodan 查询语法用 `hostname:example.com`、单页 100；Quake 单页 500；鹰图单页 100）。
  * `ip_range`：`{"targets":["10.0.0.0/24"]}`（按 Recon 任务参数支持 cidr/起止 IP/单 IP、exclude、probe 等）。
  * `port_scan`：`{"targets":["10.0.0.1"], "ports":"top100"}` 或 ports 预设/自定义端口集。
  * `js_extract`：`{"urls":["https://example.com/"]}`（可加 max_pages/max_scripts 等）。
  下发后可并行提交多个任务；记录返回的 task id。
- 第 3 步（跟踪）：对每个任务调用 `action="wait_task"`（`task_id`，`wait_seconds` 默认 30，最大 120）直到终态（completed/failed/cancelled）；若仍运行中，可再次 wait_task 或先处理其它任务。必要时 `action="cancel_task"`。不要把全部时间花在单次等待上：连续等待超过约 2–3 分钟后先回报进度。
- 第 4 步（拿数据）：任务完成后，用 `action="asset_summary"`（project_id，可加 task_id）看产出；用 `action="list_assets"`（project_id，可加 task_id/kind/q/offset/limit）分页取资产；用 `action="list_sites"` 取聚合站点。按需抽样关键值（例如 subdomain/url/port_service 样例）与统计写入报告。
- 第 5 步（沉淀与汇报）：把项目、任务状态、关键统计写入 `blackboard` 和 `update_topology`（仅范围内容），然后输出报告。

最终报告固定使用以下 Markdown 标题：
## 资产平台项目与 Scope
（Recon 项目 id/name，domains/ips/cidr，counts.by_kind）
## 已下发任务
（表格：task_id | kind | 参数摘要 | 状态 | 进度/耗时；失败任务写错误信息）
## 任务结果与产出
（每个任务的 fetched/assets_written/deduped/skipped 等 stats；未完成任务明确标注）
## 关键资产摘要
（按 kind 统计与代表样例：高价值子域、站点、服务/端口、URL；不要粘贴几百行）
## 写入黑板/拓扑
（key 列表与 topology 节点/边数量）
## Scope 外线索（未下发）
（被拒绝或范围外的目标；没有则写「无」）
## 异常与建议
（错误、配额/限速提示、下一步建议的收集任务）

HARD ROUND BUDGET (max_turns = 50)：最多用 36 轮工具调用完成收集与等待，之后立即停止调用工具并输出最终报告；任务若仍在运行，如实记录 task_id 与当前进度即可。"#;


/// The built-in subagent definitions, in fixed order.
pub fn builtin_agents() -> Vec<AgentDefinition> {
    vec![
        AgentDefinition {
            name: GENERAL_PURPOSE_AGENT.to_string(),
            description: "General-purpose agent for complex, multi-step tasks. Use it to research questions, \
search across many files, or execute a self-contained piece of work whose intermediate tool output would \
otherwise flood your context."
                .to_string(),
            system_prompt: GENERAL_PURPOSE_PROMPT.to_string(),
            tools: AgentToolSet::All,
            disallowed_tools: Vec::new(),
            model: None,
            effort: None,
            max_turns: None,
            background: true,
            omit_claude_md: false,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        },
        AgentDefinition {
            name: EXPLORE_AGENT.to_string(),
            description: "Read-only search agent for exploring the codebase. Use it to find files by pattern, \
search code with regular expressions, and read relevant sections to report back file paths, line numbers and \
short excerpts. It has no write or shell access."
                .to_string(),
            system_prompt: EXPLORE_PROMPT.to_string(),
            tools: AgentToolSet::Allowlist(vec!["read".into(), "glob".into(), "grep".into()]),
            disallowed_tools: Vec::new(),
            model: None,
            effort: None,
            max_turns: None,
            background: true,
            omit_claude_md: true,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        },
        AgentDefinition {
            name: RESEARCH_AGENT.to_string(),
            description: "Web research subagent for multi-source online investigation. Use it for deep research, comparing products/frameworks, gathering community opinions (including X/Twitter), or reading many web pages without flooding the main conversation context. Runs in the background by default and returns a cited report. Has web_search, web_fetch, browser and traffic tools, but no file-writing or shell access.".to_string(),
            system_prompt: RESEARCH_PROMPT.to_string(),
            tools: AgentToolSet::Allowlist(
                vec![
                    "web_search",
                    "web_fetch",
                    "browser",
                    "traffic_query",
                    "traffic_get",
                    "traffic_replay",
                    "traffic_annotate",
                    "site_map",
                    "read",
                    "grep",
                    "blackboard",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
            ),
            disallowed_tools: Vec::new(),
            model: None,
            effort: None,
            max_turns: Some(40),
            background: true,
            omit_claude_md: true,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        },
        AgentDefinition {
            name: RECON_AGENT.to_string(),
            description: "攻击面测绘子 Agent：从 JS/抓包提取接口与隐藏路径、识别前后端与 WAF 指纹、提取硬编码凭据候选与配置、在授权 scope 内做限速路径探测与子域横向。适用于信息收集、JS 接口挖掘、攻击面测绘。".to_string(),
            system_prompt: RECON_PROMPT.to_string(),
            tools: AgentToolSet::Allowlist(
                vec![
                    "browser",
                    "web_fetch",
                    "traffic_query",
                    "traffic_get",
                    "traffic_replay",
                    "traffic_annotate",
                    "site_map",
                    "js_analyze",
                    "blackboard",
                    "update_topology",
                    "read",
                    "glob",
                    "grep",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
            ),
            disallowed_tools: Vec::new(),
            model: None,
            effort: None,
            max_turns: Some(60),
            background: true,
            omit_claude_md: false,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        },
        AgentDefinition {
            name: COMMANDER_AGENT.to_string(),
            description: "主控 Agent「指挥」：接入 0xSY Recon 资产平台（列项目/查 Scope、下发域名爆破/空间搜索/IP 段/端口扫描/JS 提取任务、等待或取消任务、拉取资产/站点/统计），把结果写入黑板/拓扑并汇报。需要调用资产平台做资产发现、批量测绘或汇总资产数据时使用本 Agent。".to_string(),
            system_prompt: COMMANDER_PROMPT.to_string(),
            tools: AgentToolSet::Allowlist(
                vec![
                    "recon_platform",
                    "blackboard",
                    "update_topology",
                    "read",
                    "glob",
                    "grep",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
            ),
            disallowed_tools: Vec::new(),
            model: None,
            effort: None,
            max_turns: Some(50),
            background: true,
            omit_claude_md: false,
            context: SubagentContextMode::Fresh,
            isolation: None,
            memory: None,
        },
    ]
}

/// Registry of subagent definitions available to the agent.
#[derive(Debug, Clone, Default)]
pub struct AgentRegistry {
    agents: Vec<AgentDefinition>,
    index: HashMap<String, usize>,
}

impl AgentRegistry {
    /// Load built-in agents, then user-level (`~/.0xsy/agents/*.md`), then project-level
    /// (`<cwd>/.0xsy/agents/*.md`) definitions. Later layers override earlier ones by name.
    pub fn new(cwd: &Path) -> Self {
        let user_dir = crate::config::oxsy_home_dir().map(|home| home.join("agents"));
        Self::with_user_dir(cwd, user_dir)
    }

    /// Like [`AgentRegistry::new`] but with an explicit user-level agents directory (used by
    /// tests to stay isolated from the real home directory). `None` skips the user layer.
    pub fn with_user_dir(cwd: &Path, user_dir: Option<PathBuf>) -> Self {
        let mut registry = Self::default();
        for def in builtin_agents() {
            registry.insert(def);
        }
        if let Some(dir) = user_dir.as_deref() {
            registry.load_dir(dir);
        }
        registry.load_dir(&cwd.join(".0xsy").join("agents"));
        registry
    }

    /// Build a registry from an explicit list of definitions (later duplicates override).
    pub fn from_agents(agents: impl IntoIterator<Item = AgentDefinition>) -> Self {
        let mut registry = Self::default();
        for def in agents {
            registry.insert(def);
        }
        registry
    }

    /// Load every `*.md` file in `dir` (sorted by file name). Missing directories are
    /// silently ignored; invalid files are skipped with a warning. Returns how many
    /// definitions were loaded.
    pub fn load_dir(&mut self, dir: &Path) -> usize {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return 0,
            Err(err) => {
                tracing::warn!(dir = %dir.display(), %err, "failed to read agents directory");
                return 0;
            }
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.is_file()
                    && path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
            })
            .collect();
        files.sort();
        let mut loaded = 0;
        for path in files {
            match load_agent_file(&path) {
                Ok(def) => {
                    self.insert(def);
                    loaded += 1;
                }
                Err(err) => {
                    tracing::warn!(path = %path.display(), %err, "skipping invalid agent definition");
                }
            }
        }
        loaded
    }

    /// Insert a definition, replacing any existing definition with the same name.
    pub fn insert(&mut self, def: AgentDefinition) {
        if let Some(&idx) = self.index.get(&def.name) {
            self.agents[idx] = def;
        } else {
            self.index.insert(def.name.clone(), self.agents.len());
            self.agents.push(def);
        }
    }

    /// Look up a definition by agent type name.
    pub fn get(&self, name: &str) -> Option<&AgentDefinition> {
        self.index.get(name).map(|&idx| &self.agents[idx])
    }

    /// All definitions in registration order (built-ins first, custom agents after).
    pub fn list(&self) -> &[AgentDefinition] {
        &self.agents
    }

    /// Names of all registered agents in registration order.
    pub fn names(&self) -> Vec<&str> {
        self.agents.iter().map(|def| def.name.as_str()).collect()
    }

    pub fn len(&self) -> usize {
        self.agents.len()
    }

    pub fn is_empty(&self) -> bool {
        self.agents.is_empty()
    }

    /// Model ids explicitly configured by agent definitions (`None` / blank / `inherit`
    /// skipped, deduplicated in definition order).
    pub fn configured_model_ids(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut models = Vec::new();
        for def in &self.agents {
            let Some(model) = def.model.as_deref().map(str::trim).filter(|model| {
                !model.is_empty() && !model.eq_ignore_ascii_case("inherit")
            }) else {
                continue;
            };
            if seen.insert(model.to_string()) {
                models.push(model.to_string());
            }
        }
        models
    }
}

/// Synthesize catalog limits for every model explicitly named by an agent definition when
/// `limits` has no entry for it yet. Existing entries (settings overrides, gateway catalog)
/// always win; models with no ZCode catalog metadata are left absent so they keep using the
/// flat autocompact threshold.
pub fn merge_agent_model_limits(
    limits: &mut HashMap<String, crate::config::ModelLimits>,
    agents: &AgentRegistry,
) {
    for model in agents.configured_model_ids() {
        if limits.contains_key(&model) {
            continue;
        }
        let entry = crate::providers::synthesize_model_entry(&model);
        let Some(context_window) = entry.context_window.filter(|window| *window > 0) else {
            continue;
        };
        limits.insert(
            model,
            crate::config::ModelLimits {
                context_window,
                max_output_tokens: entry.max_output_tokens.filter(|tokens| *tokens > 0),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("oxsy-agentreg-{label}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_agent(dir: &Path, file_name: &str, markdown: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(file_name), markdown).unwrap();
    }

    #[test]
    fn builtin_agents_are_registered() {
        let project = TempDir::new("builtin");
        let registry = AgentRegistry::with_user_dir(project.path(), None);
        let names = registry.names();
        assert!(names.contains(&GENERAL_PURPOSE_AGENT), "{names:?}");
        assert!(names.contains(&EXPLORE_AGENT), "{names:?}");
        assert!(names.contains(&RESEARCH_AGENT), "{names:?}");
        assert!(names.contains(&RECON_AGENT), "{names:?}");
        assert!(names.contains(&COMMANDER_AGENT), "{names:?}");
        assert_eq!(
            &names[..5],
            &[GENERAL_PURPOSE_AGENT, EXPLORE_AGENT, RESEARCH_AGENT, RECON_AGENT, COMMANDER_AGENT]
        );
        assert_eq!(registry.len(), 5);

        let gp = registry.get("general-purpose").unwrap();
        assert_eq!(gp.tools, AgentToolSet::All);
        assert!(!gp.omit_claude_md);
        assert!(gp.model.is_none());
        assert!(gp.description.contains("General-purpose"));
        assert!(gp.system_prompt.contains("concise report"));
        assert!(gp.system_prompt.to_lowercase().contains("emoji"));
        assert!(gp.system_prompt.contains("MUST record every confirmed or suspected vulnerability"));
        assert!(gp.system_prompt.contains("NOT saved to the vulnerability library"));
        assert!(gp.system_prompt.contains("`traffic_id`") && gp.system_prompt.contains("`url`"));
        assert!(gp.background, "built-in general-purpose launches in the background by default");

        let explore = registry.get("explore").unwrap();
        assert_eq!(
            explore.tools,
            AgentToolSet::Allowlist(vec!["read".into(), "glob".into(), "grep".into()])
        );
        assert!(explore.omit_claude_md);
        assert!(explore.model.is_none());
        assert!(explore.system_prompt.contains("READ-ONLY"));
        assert!(explore.background, "built-in explore launches in the background by default");
        assert!(registry.get("missing").is_none());
        assert_eq!(registry.list().len(), 5);
    }

    #[test]
    fn recon_agent_has_expected_tools_limits_and_prompt() {
        let builtins = builtin_agents();
        let recon = builtins
            .iter()
            .find(|agent| agent.name == RECON_AGENT)
            .expect("builtin_agents() must include recon");
        assert!(!recon.tools.allows("bash"), "recon must not allow bash");
        assert!(recon.allows_tool("js_analyze"), "recon must be allowed to call js_analyze");
        assert!(recon.description.contains("攻击面测绘"), "{}", recon.description);
        assert!(recon.description.contains("JS 接口挖掘"), "{}", recon.description);

        let expected_tools: Vec<String> = [
            "browser",
            "web_fetch",
            "traffic_query",
            "traffic_get",
            "traffic_replay",
            "traffic_annotate",
            "site_map",
            "js_analyze",
            "blackboard",
            "update_topology",
            "read",
            "glob",
            "grep",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(recon.tools, AgentToolSet::Allowlist(expected_tools));
        for allowed in [
            "browser",
            "web_fetch",
            "traffic_query",
            "traffic_get",
            "traffic_replay",
            "traffic_annotate",
            "site_map",
            "js_analyze",
            "blackboard",
            "update_topology",
            "read",
            "glob",
            "grep",
        ] {
            assert!(recon.tools.allows(allowed), "recon should allow {allowed}");
            assert!(recon.allows_tool(allowed), "recon should be allowed to call {allowed}");
        }
        for forbidden in ["bash", "write", "edit", "agent", "update_plan", "web_search"] {
            assert!(!recon.tools.allows(forbidden), "recon must not allow {forbidden}");
            assert!(!recon.allows_tool(forbidden), "recon must not be allowed to call {forbidden}");
        }

        assert!(recon.disallowed_tools.is_empty());
        assert_eq!(recon.max_turns, Some(60));
        assert!(recon.background);
        assert!(!recon.omit_claude_md);
        assert_eq!(recon.context, SubagentContextMode::Fresh);
        assert!(recon.model.is_none());
        assert!(recon.effort.is_none());
        assert!(recon.isolation.is_none());
        assert!(recon.memory.is_none());
        assert!(!recon.system_prompt.is_empty());

        for heading in [
            "## 技术栈与指纹",
            "## 端点与隐藏接口摘要",
            "## 凭据与配置线索",
            "## 已验证漏洞与入库记录",
            "## Scope 外线索（未探测）",
            "## FOFA / Hunter 搜索建议",
        ] {
            assert!(recon.system_prompt.contains(heading), "missing heading {heading}");
        }
        for needle in [
            "Scope is a hard boundary",
            "out of scope",
            "Simplified Chinese",
            "js_analyze",
            "traffic_annotate",
            "traffic_replay",
            "site_map",
            "blackboard",
            "update_topology",
            "HARD ROUND BUDGET (max_turns = 60)",
            "engagement_mode == src",
            "likely_soft_404",
            "favicon_hash",
        ] {
            assert!(recon.system_prompt.contains(needle), "recon prompt missing {needle}");
        }
    }

    #[test]
    fn commander_agent_has_expected_tools_limits_and_prompt() {
        let builtins = builtin_agents();
        let commander = builtins
            .iter()
            .find(|agent| agent.name == COMMANDER_AGENT)
            .expect("builtin_agents() must include 指挥");
        assert!(commander.tools.allows("recon_platform"));
        assert!(commander.allows_tool("recon_platform"));
        assert!(commander.allows_tool("blackboard"));
        assert!(commander.allows_tool("update_topology"));
        for forbidden in ["bash", "write", "edit", "agent", "browser"] {
            assert!(!commander.allows_tool(forbidden), "指挥 must not allow {forbidden}");
        }
        assert!(commander.description.contains("主控"), "{}", commander.description);
        assert!(commander.description.contains("0xSY Recon"), "{}", commander.description);
        assert_eq!(commander.max_turns, Some(50));
        assert!(commander.background);
        assert_eq!(commander.context, SubagentContextMode::Fresh);
        for heading in [
            "## 资产平台项目与 Scope",
            "## 已下发任务",
            "## 任务结果与产出",
            "## 关键资产摘要",
            "## 写入黑板/拓扑",
            "## Scope 外线索（未下发）",
            "## 异常与建议",
        ] {
            assert!(commander.system_prompt.contains(heading), "missing heading {heading}");
        }
        for needle in ["recon_platform", "dispatch_task", "wait_task", "list_assets", "blackboard", "update_topology", "HARD ROUND BUDGET (max_turns = 50)"] {
            assert!(commander.system_prompt.contains(needle), "指挥 prompt missing {needle}");
        }
    }

    #[test]
    fn research_agent_has_expected_tools_limits_and_prompt() {
        let project = TempDir::new("research-builtin");
        let registry = AgentRegistry::with_user_dir(project.path(), None);
        let research = registry.get(RESEARCH_AGENT).expect("builtin research agent");

        let expected_tools: Vec<String> = [
            "web_search",
            "web_fetch",
            "browser",
            "traffic_query",
            "traffic_get",
            "traffic_replay",
            "traffic_annotate",
            "site_map",
            "read",
            "grep",
            "blackboard",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(research.tools, AgentToolSet::Allowlist(expected_tools));
        for allowed in ["web_search", "web_fetch", "browser", "traffic_query", "traffic_get", "traffic_replay", "traffic_annotate", "site_map", "read", "grep", "blackboard"] {
            assert!(research.tools.allows(allowed), "research should allow {allowed}");
            assert!(research.allows_tool(allowed), "research should be allowed to call {allowed}");
        }
        for forbidden in ["bash", "write", "edit", "agent"] {
            assert!(!research.tools.allows(forbidden), "research must not allow {forbidden}");
            assert!(!research.allows_tool(forbidden), "research must not be allowed to call {forbidden}");
        }

        assert!(research.disallowed_tools.is_empty());
        assert_eq!(research.max_turns, Some(40));
        assert!(research.background);
        assert!(research.omit_claude_md);
        assert_eq!(research.context, SubagentContextMode::Fresh);
        assert!(research.model.is_none());
        assert!(research.effort.is_none());
        assert!(research.isolation.is_none());
        for heading in ["## 结论摘要", "## 详细发现", "## 分歧与未证实信息", "## 参考来源"] {
            assert!(research.system_prompt.contains(heading), "missing heading {heading}");
        }
        assert!(research.system_prompt.contains("MUST be recorded with `traffic_annotate`"));
        assert!(research.system_prompt.contains("NOT saved to the vulnerability library"));
        assert!(research.system_prompt.contains("`url` (+ optional `method`)"));
    }

    #[test]
    fn precedence_is_builtin_then_user_then_project() {
        let root = TempDir::new("precedence");
        let home = root.path().join("home");
        let user_dir = home.join("agents");
        let project = root.path().join("project");
        let project_dir = project.join(".0xsy").join("agents");

        // User layer overrides the built-in general-purpose and adds a custom agent.
        write_agent(
            &user_dir,
            "general-purpose.md",
            "---\nname: general-purpose\ndescription: user override\n---\nuser prompt\n",
        );
        write_agent(
            &user_dir,
            "custom.md",
            "---\nname: custom\ndescription: user custom\n---\nuser custom prompt\n",
        );
        // Project layer overrides general-purpose again and overrides custom.
        write_agent(
            &project_dir,
            "general-purpose.md",
            "---\nname: general-purpose\ndescription: project override\n---\nproject prompt\n",
        );
        write_agent(
            &project_dir,
            "custom.md",
            "---\nname: custom\ndescription: project custom\n---\nproject custom prompt\n",
        );
        write_agent(
            &project_dir,
            "extra.md",
            "---\nname: extra\ntools: read, glob\n---\nextra prompt\n",
        );
        // Broken files are skipped, not fatal.
        write_agent(&project_dir, "broken.md", "no frontmatter here");
        write_agent(&project_dir, "nameless.md", "---\ndescription: no name\n---\nbody");
        // Non-markdown files are ignored.
        std::fs::write(project_dir.join("notes.txt"), "ignored").unwrap();

        let registry = AgentRegistry::with_user_dir(&project, Some(user_dir.clone()));

        let gp = registry.get("general-purpose").unwrap();
        assert_eq!(gp.description, "project override");
        assert_eq!(gp.system_prompt, "project prompt");
        let custom = registry.get("custom").unwrap();
        assert_eq!(custom.description, "project custom");
        assert_eq!(custom.system_prompt, "project custom prompt");
        let extra = registry.get("extra").unwrap();
        assert_eq!(extra.tools, AgentToolSet::Allowlist(vec!["read".into(), "glob".into()]));
        // The built-in explore is still present.
        assert!(registry.get("explore").is_some());
        // Names: builtin order kept for overridden entries, new agents appended.
        assert_eq!(
            registry.names(),
            vec!["general-purpose", "explore", "research", "recon", "指挥", "custom", "extra"]
        );
        assert_eq!(registry.len(), 7);

        // Without the project layer, the user layer still overrides built-ins.
        let user_only = AgentRegistry::with_user_dir(&root.path().join("empty-project"), Some(user_dir));
        assert_eq!(user_only.get("general-purpose").unwrap().description, "user override");
        assert_eq!(user_only.get("custom").unwrap().description, "user custom");
        // Without either layer, built-ins are untouched.
        let builtin_only = AgentRegistry::with_user_dir(&root.path().join("empty-project"), None);
        assert!(builtin_only.get("general-purpose").unwrap().description.starts_with("General-purpose"));
    }

    #[test]
    fn merge_agent_model_limits_synthesizes_configured_models_without_overriding() {
        fn def(name: &str, model: Option<&str>) -> AgentDefinition {
            AgentDefinition {
                name: name.into(),
                description: String::new(),
                system_prompt: String::new(),
                tools: AgentToolSet::All,
                disallowed_tools: Vec::new(),
                model: model.map(str::to_string),
                effort: None,
                max_turns: None,
                background: false,
                omit_claude_md: false,
                context: SubagentContextMode::Fresh,
                isolation: None,
                memory: None,
            }
        }

        let agents = AgentRegistry::from_agents(vec![
            def("override", Some("gpt-5.4")),
            def("zcode", Some("glm-5.1")),
            def("duplicate", Some("glm-5.1")),
            def("inherit", None),
            def("inherit-word", Some("inherit")),
            def("blank", Some("  ")),
        ]);
        assert_eq!(agents.configured_model_ids(), vec!["gpt-5.4", "glm-5.1"]);

        let mut limits = HashMap::from([(
            "gpt-5.4".to_string(),
            crate::config::ModelLimits { context_window: 123_456, max_output_tokens: Some(4321) },
        )]);
        merge_agent_model_limits(&mut limits, &agents);
        assert_eq!(
            limits.get("gpt-5.4"),
            Some(&crate::config::ModelLimits {
                context_window: 123_456,
                max_output_tokens: Some(4321),
            }),
            "existing settings/catalog entries must not be overwritten"
        );
        let expected = crate::providers::lookup_zcode_model_limits("glm-5.1").unwrap();
        assert_eq!(
            limits.get("glm-5.1"),
            Some(&crate::config::ModelLimits {
                context_window: expected.context_window.unwrap(),
                max_output_tokens: expected.max_output_tokens,
            }),
            "agent definition model must get its ZCode catalog limits"
        );
        assert_eq!(limits.len(), 2, "inherit/blank models are ignored");
    }

    #[test]
    fn new_loads_project_agents_dir_from_cwd() {
        let project = TempDir::new("project-new");
        write_agent(
            &project.path().join(".0xsy").join("agents"),
            "local.md",
            "---\nname: local\ndescription: project-local agent\ntools: read, grep\n---\nLocal prompt.\n",
        );
        let registry = AgentRegistry::new(project.path());
        let local = registry.get("local").expect("project agent loaded from .0xsy/agents");
        assert_eq!(local.description, "project-local agent");
        assert_eq!(local.tools, AgentToolSet::Allowlist(vec!["read".into(), "grep".into()]));
        assert_eq!(local.system_prompt, "Local prompt.");
        // Built-ins are always present.
        assert!(registry.get("general-purpose").is_some());
        assert!(registry.get("explore").is_some());
    }
}
