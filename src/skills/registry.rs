//! Skill registry: built-in skills merged with user and project `SKILL.md` files (design
//! doc §7.3, §7.4).
//!
//! Precedence (later overrides earlier when names collide):
//! 1. built-in skills (registered in code; `source = Builtin`)
//! 2. user-level: `~/.0xsy/skills/**/SKILL.md` (`source = User`)
//! 3. project-level: `<cwd>/.0xsy/skills/**/SKILL.md` (`source = Project`)
//!
//! Directories are scanned recursively for files named `SKILL.md` (sorted for deterministic
//! order). Invalid files are skipped with a warning so one broken skill never disables the
//! others.

use crate::skills::definition::{SkillDefinition, SkillContext, SkillSource, load_skill_file};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub use crate::config::DEFAULT_SKILL_LISTING_CHAR_BUDGET;

/// Maximum characters kept from each skill description in the listing.
pub const MAX_LISTING_DESCRIPTION_CHARS: usize = 250;
/// Suffix appended to a compressed listing that fit within the budget.
pub const LISTING_TRUNCATION_NOTE: &str =
    "… [skill listing truncated to fit the character budget]";
/// Built-in skill that creates a git commit.
pub const COMMIT_SKILL_NAME: &str = "commit";
/// Built-in skill for web search and online research methodology.
pub const WEB_RESEARCH_SKILL_NAME: &str = "web-research";

const COMMIT_SKILL_DESCRIPTION: &str = "Create a git commit for the current changes";
const COMMIT_SKILL_WHEN_TO_USE: &str =
    "Use when the user asks to commit changes or save work to git";
const COMMIT_SKILL_BODY: &str = "\
Create a git commit for the current changes in the repository.

## Who executes

- If you are the **main agent** (dispatch-only role): do NOT run these steps yourself. Launch one worker subagent with the `agent` tool (`subagent_type: \"general-purpose\"`, `run_in_background: false` so you can report the result this turn) and give it the complete commit instructions below, including the user's requested message and scope. Then relay the commit hash and message to the user.
- If you are a **subagent** (a worker): execute the steps below directly with your own `bash` tool.

## Steps

1. Run `git status` and `git diff` (and `git diff --staged` if something is already staged) with the `bash` tool to understand what changed.
2. Stage the relevant changes with `git add ...`. Prefer naming files explicitly and do not stage unrelated changes.
3. Write a clear, concise commit message: a short imperative subject line (about 50 characters), then a blank line and a body explaining what changed and why when the change is non-trivial.
4. Run `git commit` with that message. Do not use `--no-verify` and do not force or amend anything unless the user asked.
5. Report the commit hash and message to the user.

If there is nothing to commit, say so explicitly.";

const WEB_RESEARCH_SKILL_DESCRIPTION: &str =
    "联网搜索与网页调研方法论。当用户说「搜一下」「查一下」「联网」「最新」「新闻」「调研」「对比一下」「X/推特上怎么说」「这个链接讲了啥」「search the web」「look up」「research」时使用。";
const WEB_RESEARCH_SKILL_WHEN_TO_USE: &str =
    "用户需要联网查资料、读网页链接、调研技术方案或追踪社区讨论时";
const WEB_RESEARCH_SKILL_BODY: &str = r#"# 联网搜索与网页调研方法论

按「路由决策表」选择执行方式，再按目标站点套用「场景配方」，全程遵守「省 token 纪律」。

## 零、执行角色（先看这里）

- **主 Agent（dispatch-only 角色）**：不要直接调用 `web_search` / `web_fetch` / `browser` / `traffic_*`，也不要内联执行本流程。用 `agent` 工具派发子 Agent，并把目标、URL/关键词、交付物和引用要求写进子 Agent 的 prompt：
  - 给定 URL 总结 / 简单事实 / 版本 / 新闻：派一个 `subagent_type: "general-purpose"` 子 Agent（同步 `run_in_background: false` 可在本轮拿结果；较长调研用后台），让它按配方执行并返回带来源 URL 的答案。
  - 深度调研 / 多方案对比 / 大量阅读：用 `agent` 派 `subagent_type: "research"` 子 Agent（默认后台运行），可并行 2–3 个，各自负责不同信息源角度。
  - 派出后台子 Agent 后先简短告知用户，不要在长 `task_output`（`block: true`）上空等；收到 `<task-notification>` 后再读取报告并汇总。用户明确要求等待时，才用较短的 `block: true` + 较小 `timeout_ms` 查看单个任务。
- **子 Agent（research / general-purpose 等 worker）**：直接使用执行工具完成下列配方：`web_search`、`web_fetch`、`browser`、`traffic_query` / `traffic_get` / `traffic_replay` / `traffic_annotate`。

## 一、路由决策表

| 用户请求类型 | 判断标准 | 执行方式（主 Agent 派发；子 Agent 直接执行） |
| --- | --- | --- |
| 给定具体 URL 总结 / 提取 | 用户直接给了链接，要求总结、提取或解读内容 | 主 Agent 派一个 worker（`general-purpose` 或 `research`）；worker 直接 `web_fetch`（长文带 `objective`），无需浏览器 |
| 简单事实 / 版本 / 新闻 | 1–3 次搜索即可回答的事实、版本号、近期新闻 | 主 Agent 派一个 worker；worker 直接 `web_search` + `web_fetch` 核实后回答并附来源 |
| 深度调研 / 多方案对比 / 大量阅读 | 预计要读 5 篇以上网页、多框架/产品横向对比、全面舆情 | 主 Agent 用 `agent` 派 `subagent_type: "research"` 子 Agent（默认后台运行，可并行 2–3 个）；worker 直接执行 |

### 深度调研派发与汇总

- 可把大问题拆成 2–3 个并行 `research` 子 Agent，各自负责不同信息源角度：例如一个查官方文档与发布说明、一个查 GitHub issue 里的实战坑、一个查 X 与社区评价。
- 派出后台子 Agent 后，**先简短告知用户已在后台开始调研，不要空等**，也不要反复轮询空转。
- 收到 `<task-notification>` 任务完成通知后，再读取各子 Agent 的带引用报告并汇总成最终答复。
- 若用户明确要求立刻拿到结果、不愿后台等待，可用 `block: true` 配合较短的 `timeout_ms` 等待指定任务完成后再汇总。

## 二、场景配方（由执行的子 Agent 直接操作）

### GitHub（仓库 / 代码文件 / Issue / PR）

- 仓库主页、代码文件、Issue、PR 一律直接 `web_fetch` 传 GitHub URL：内部走 `api.github.com` 专用解析器，无需开浏览器，也无需代理。
- 只看某段代码行号时，在 URL 后加 `#L10-L50`（例如 `https://github.com/owner/repo/blob/main/src/lib.rs#L10-L50`），只返回对应行区间。
- 关心 Issue 讨论细节时，`web_fetch` 返回内容已拼入作者与评论 Markdown；需要实时状态或评论分页再考虑 API 链接。

### X / Twitter（推文、搜推文、时间线）

- **单条推文链接**：直接 `web_fetch` 传 status 链接；需要看推文配图时加 `include_images: true`。
- **按关键词搜推文**：用 `web_search` 带 `domains: ["x.com"]`（内部优先走支持 X 的搜索源），拿到 status 链接后再用 `web_fetch` 读全文与上下文。
- **某用户近期时间线 / 实时 Latest / 实时讨论 / 搜索引擎搜不到的新推文**：
  1. 用 `browser` 打开 `https://x.com/search?q=<URL编码关键词>&f=live`（实时搜索）或目标用户主页。
  2. 若未登录或弹出验证墙，提示用户在 Web 控制台「浏览器画面」面板点击「接管浏览器」人工登录/验证一次即可（登录态会保留在浏览器 profile 中），完成后接管回自动模式。
  3. 页面加载后，用 `traffic_query` 过滤接口（具体参数名以 `traffic_query` 的 schema 为准，通常用 `url_contains` 过滤 `SearchTimeline` 或 `UserTweets`）。
  4. 用 `traffic_get` 读取对应请求的 JSON 响应，从里面提取推文正文、作者、时间与互动指标。
  5. 需要翻页或改查询参数时，用 `traffic_replay` 改 cursor / 参数重放请求，再读新响应。

### 中文网页与公众号

- 微信公众号文章链接直接 `web_fetch`（内置公众号正文提取），一般不需要开浏览器。
- 中文技术搜索警惕内容农场与采集站：csdn 等域名默认已在搜索排序中降权（除非用户明确指定优先或点名站点），优先采信官方中文文档、项目官方博客与作者原创博客。

### JS 重型站点与反爬页面

- `web_fetch` 自带多级瀑布：本地 HTTP 提取 → jina 远程提取兜底（**内网 URL 自动跳过远程兜底以保护隐私**）→ 独立标签浏览器渲染兜底（返回里标 `Source: browser-render`）。大多数情况下先交给 `web_fetch` 走完整条瀑布即可，不要一上来就开 `browser` 重复抓取。
- 若 `web_fetch` 最终仍返回薄页 / thin / blocked 内容或人工接管指引：先按提示告知用户页面需要登录或人机验证，请用户到 Web 控制台「浏览器画面」点「接管浏览器」完成验证，再用 `web_fetch`（带原 `objective` 或 `offset`）重试读取；必要时再用 `browser` 的 `navigate` + `get_state` / `evaluate_js` 辅助查看页面状态。
- **不要对同一 URL 无脑反复重试**：连续失败两次就换信息源（如官方镜像、GitHub 仓库内文档、缓存或其他报道），或如实说明该页暂时无法读取。

### 内网与本地页面

- 内网 / 本地地址直接 `web_fetch` 本地抓取即可正常使用，远程兜底会自动跳过内网地址，不会把内网 URL 发给外部服务。
- 内网系统需要登录态、Cookie 或点击交互时，直接用 `browser` 打开操作，配合 `traffic_query`（必要时 `traffic_get`）读取后台接口 JSON。

## 三、省 token 纪律

- **长页面默认带 `objective`**：`web_fetch` 会按你的目标在本地用 BM25 抽取最相关段落，而不是把整页塞进上下文。
- **善用 `offset` 续读**：抽取结果里标注了 `[offset=N]` 位置标记；需要看某段前后文时，传 `offset`（不带 `objective`）做定长切片续读，衔接连续、不重复全抓。
- **先消化摘要再深读**：先读完已有搜索摘要与 `objective` 抽取结果，确认缺口后再决定是否补抓或续读，不对同一 URL 反复无 `objective` 全量抓取。
- **引用必须附来源 URL**：回答中的关键事实、数字、版本、引文都要附上来源 URL（Markdown 链接形式），查不到可靠来源就明说，绝不编造链接或数据。"#;

/// The built-in skills shipped with the agent, in fixed order.
pub fn builtin_skills() -> Vec<SkillDefinition> {
    vec![
        SkillDefinition {
            name: COMMIT_SKILL_NAME.to_string(),
            description: COMMIT_SKILL_DESCRIPTION.to_string(),
            when_to_use: Some(COMMIT_SKILL_WHEN_TO_USE.to_string()),
            body: COMMIT_SKILL_BODY.to_string(),
            allowed_tools: vec!["bash".to_string()],
            argument_hint: None,
            arguments: Vec::new(),
            model: None,
            effort: None,
            disable_model_invocation: false,
            user_invocable: true,
            context: SkillContext::Inline,
            agent: None,
            paths: Vec::new(),
            base_dir: None,
            source: SkillSource::Builtin,
        },
        SkillDefinition {
            name: WEB_RESEARCH_SKILL_NAME.to_string(),
            description: WEB_RESEARCH_SKILL_DESCRIPTION.to_string(),
            when_to_use: Some(WEB_RESEARCH_SKILL_WHEN_TO_USE.to_string()),
            body: WEB_RESEARCH_SKILL_BODY.to_string(),
            allowed_tools: vec![
                "web_search",
                "web_fetch",
                "browser",
                "traffic_query",
                "traffic_get",
                "traffic_replay",
                "traffic_annotate",
                "agent",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            argument_hint: None,
            arguments: Vec::new(),
            model: None,
            effort: None,
            disable_model_invocation: false,
            user_invocable: true,
            context: SkillContext::Inline,
            agent: None,
            paths: Vec::new(),
            base_dir: None,
            source: SkillSource::Builtin,
        },
    ]
}

/// Registry of skills available to the agent.
#[derive(Debug, Clone, Default)]
pub struct SkillRegistry {
    skills: Vec<SkillDefinition>,
    index: HashMap<String, usize>,
    /// Working directory used to evaluate conditional `paths` globs. `None` for registries
    /// built directly via [`SkillRegistry::from_skills`] (path-scoped skills are kept).
    cwd: Option<PathBuf>,
}

impl SkillRegistry {
    /// Load built-in skills, then user-level (`~/.0xsy/skills/**/SKILL.md`), then
    /// project-level (`<cwd>/.0xsy/skills/**/SKILL.md`) definitions. Later layers override
    /// earlier ones by name.
    pub fn new(cwd: &Path) -> Self {
        let user_dir = crate::config::oxsy_home_dir().map(|home| home.join("skills"));
        Self::with_dirs(cwd, user_dir)
    }

    /// Alias for [`SkillRegistry::new`].
    pub fn load(cwd: &Path) -> Self {
        Self::new(cwd)
    }

    /// Like [`SkillRegistry::new`] but with an explicit user-level skills directory (used by
    /// tests to stay isolated from the real home directory). `None` skips the user layer.
    pub fn with_dirs(cwd: &Path, user_dir: Option<PathBuf>) -> Self {
        let mut registry = Self { cwd: Some(cwd.to_path_buf()), ..Self::default() };
        for skill in builtin_skills() {
            registry.insert(skill);
        }
        if let Some(dir) = user_dir.as_deref() {
            registry.load_tree(dir, SkillSource::User);
        }
        registry.load_tree(&cwd.join(".0xsy").join("skills"), SkillSource::Project);
        registry
    }

    /// Build a registry from an explicit list of definitions (later duplicates override).
    pub fn from_skills(skills: impl IntoIterator<Item = SkillDefinition>) -> Self {
        let mut registry = Self::default();
        for skill in skills {
            registry.insert(skill);
        }
        registry
    }

    /// Recursively scan `dir` for `SKILL.md` files (sorted by path), load them and tag every
    /// loaded skill with `source`. Missing directories are silently ignored; invalid files
    /// are skipped with a warning. Returns how many skills were loaded.
    pub fn load_tree(&mut self, dir: &Path, source: SkillSource) -> usize {
        let mut files = Vec::new();
        collect_skill_files(dir, &mut files);
        let mut loaded = 0;
        for path in files {
            match load_skill_file(&path) {
                Ok(mut skill) => {
                    skill.source = source;
                    self.insert(skill);
                    loaded += 1;
                }
                Err(err) => {
                    tracing::warn!(path = %path.display(), %err, "skipping invalid skill file");
                }
            }
        }
        loaded
    }

    /// Insert a skill, replacing any existing skill with the same name (the position of the
    /// first occurrence is kept). Skills declaring conditional `paths` globs are skipped when
    /// the registry's working directory does not match any of them (they are invisible to the
    /// listing and uncallable through `get`).
    pub fn insert(&mut self, skill: SkillDefinition) {
        if let Some(cwd) = self.cwd.as_deref()
            && !skill_paths_allow_cwd(&skill.paths, cwd)
        {
            tracing::debug!(
                skill = %skill.name,
                paths = ?skill.paths,
                cwd = %cwd.display(),
                "skill paths do not match cwd; skill is inactive"
            );
            return;
        }
        if let Some(&idx) = self.index.get(&skill.name) {
            self.skills[idx] = skill;
        } else {
            self.index.insert(skill.name.clone(), self.skills.len());
            self.skills.push(skill);
        }
    }

    /// Look up a skill by name.
    pub fn get(&self, name: &str) -> Option<&SkillDefinition> {
        self.index.get(name).map(|&idx| &self.skills[idx])
    }

    /// All skills in registration order (built-ins first, loaded skills after).
    pub fn list(&self) -> &[SkillDefinition] {
        &self.skills
    }

    /// Names of all registered skills in registration order.
    pub fn names(&self) -> Vec<&str> {
        self.skills.iter().map(|skill| skill.name.as_str()).collect()
    }

    pub fn len(&self) -> usize {
        self.skills.len()
    }

    pub fn is_empty(&self) -> bool {
        self.skills.is_empty()
    }

    /// Skills the model may invoke through the `skill` tool (i.e. not
    /// `disable_model_invocation`).
    pub fn model_invocable_skills(&self) -> Vec<&SkillDefinition> {
        self.skills.iter().filter(|skill| skill.is_model_invocable()).collect()
    }

    /// Render this registry's available-skills listing with the given character budget.
    pub fn render_listing(&self, char_budget: usize) -> String {
        render_skill_listing(&self.skills, char_budget)
    }
}

/// Whether a skill's conditional `paths` globs match `cwd` (empty `paths` always matches).
///
/// Patterns are matched against the cwd path and its trailing path suffixes, both as the
/// directory itself and as "inside the directory" (`<suffix>/__probe__`), so patterns like
/// `src/**` activate when cwd is `.../src` or below, while `**/src/**` or absolute patterns
/// also work. `literal_separator` is disabled so `*` and `**` behave like typical path globs.
fn skill_paths_allow_cwd(paths: &[String], cwd: &Path) -> bool {
    if paths.is_empty() {
        return true;
    }
    let absolute = cwd.to_string_lossy().replace('\\', "/");
    let absolute = absolute.trim_end_matches('/');
    let mut candidates: Vec<String> = Vec::new();
    let mut suffix = absolute;
    loop {
        candidates.push(suffix.to_string());
        candidates.push(format!("{suffix}/"));
        candidates.push(format!("{suffix}/__probe__"));
        match suffix.split_once('/') {
            Some((_, rest)) if !rest.is_empty() => suffix = rest,
            _ => break,
        }
    }
    paths.iter().any(|pattern| {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            return false;
        }
        let Ok(glob) = globset::GlobBuilder::new(pattern).literal_separator(false).build() else {
            return false;
        };
        let matcher = glob.compile_matcher();
        candidates.iter().any(|candidate| matcher.is_match(candidate))
    })
}

/// Recursively collect `SKILL.md` files under `dir`, sorted by path.
fn collect_skill_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            tracing::warn!(dir = %dir.display(), %err, "failed to read skills directory");
            return;
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();
    for path in paths {
        let Ok(metadata) = std::fs::symlink_metadata(&path) else { continue };
        let file_type = metadata.file_type();
        if file_type.is_dir() {
            collect_skill_files(&path, out);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("SKILL.md"))
            && path.is_file()
        {
            out.push(path);
        }
    }
}

/// Render the model-facing skill listing (design doc §7.4).
///
/// Only skills with `disable_model_invocation == false` are listed. Each entry is
/// `- <name>: <description>` (with ` - <when_to_use>` appended when present) and each
/// description is capped at [`MAX_LISTING_DESCRIPTION_CHARS`] characters.
///
/// The returned text is at most `char_budget` characters (a budget of `0` yields an empty
/// listing). When the full listing exceeds the budget, non-built-in descriptions are
/// progressively compressed (built-in entries keep their full description) and a truncation
/// note is appended; if entries still do not fit, trailing entries are omitted and the note
/// reports how many were dropped.
pub fn render_skill_listing(skills: &[SkillDefinition], char_budget: usize) -> String {
    if char_budget == 0 {
        return String::new();
    }
    let invocable: Vec<&SkillDefinition> =
        skills.iter().filter(|skill| skill.is_model_invocable()).collect();
    if invocable.is_empty() {
        return String::new();
    }

    let full_entries: Vec<String> = invocable
        .iter()
        .map(|skill| format_listing_entry(skill, MAX_LISTING_DESCRIPTION_CHARS))
        .collect();
    let full = full_entries.join("\n");
    if full.chars().count() <= char_budget {
        return full;
    }

    // Over budget: compress non-built-in descriptions in stages; built-ins stay intact.
    for cap in [120usize, 60, 0] {
        let entries: Vec<String> = invocable
            .iter()
            .map(|skill| {
                if skill.source.is_builtin() {
                    format_listing_entry(skill, MAX_LISTING_DESCRIPTION_CHARS)
                } else {
                    format_listing_entry(skill, cap)
                }
            })
            .collect();
        let candidate = format!("{}\n{}", entries.join("\n"), LISTING_TRUNCATION_NOTE);
        if candidate.chars().count() <= char_budget {
            return candidate;
        }
    }

    // Even the most compressed form does not fit: keep the longest prefix that fits next to
    // a note stating how many entries were omitted.
    let compressed: Vec<String> = invocable
        .iter()
        .map(|skill| {
            if skill.source.is_builtin() {
                format_listing_entry(skill, MAX_LISTING_DESCRIPTION_CHARS)
            } else {
                format_listing_entry(skill, 0)
            }
        })
        .collect();
    for kept in (0..=compressed.len()).rev() {
        let omitted = compressed.len() - kept;
        let note = if omitted == 0 {
            LISTING_TRUNCATION_NOTE.to_string()
        } else {
            format!("… [skill listing truncated; {omitted} more skill(s) omitted]")
        };
        let body = compressed[..kept].join("\n");
        let candidate = if body.is_empty() { note } else { format!("{body}\n{note}") };
        if candidate.chars().count() <= char_budget {
            return candidate;
        }
    }

    // Budget is smaller than the note itself: return a prefix that respects the budget.
    truncate_chars(LISTING_TRUNCATION_NOTE, char_budget)
}

fn format_listing_entry(skill: &SkillDefinition, description_cap: usize) -> String {
    let cap = description_cap.min(MAX_LISTING_DESCRIPTION_CHARS);
    let description = truncate_chars(&single_line(&skill.description), cap);
    let mut line = if description.is_empty() {
        format!("- {}", skill.name)
    } else {
        format!("- {}: {}", skill.name, description)
    };
    if cap > 0
        && let Some(when) = skill.when_to_use.as_deref().map(single_line).filter(|w| !w.is_empty())
    {
        let when = if cap < MAX_LISTING_DESCRIPTION_CHARS {
            truncate_chars(&when, cap)
        } else {
            when
        };
        line.push_str(" - ");
        line.push_str(&when);
    }
    line.trim_end().to_string()
}

fn single_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Truncate `text` to at most `max_chars` characters, ending with `…` when anything was cut.
fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("oxsy-skillreg-{label}-{}", uuid::Uuid::new_v4()));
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

    fn write_skill(dir: &Path, markdown: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("SKILL.md"), markdown).unwrap();
    }

    fn skill(name: &str, description: &str, source: SkillSource) -> SkillDefinition {
        SkillDefinition {
            name: name.into(),
            description: description.into(),
            when_to_use: None,
            body: "Body".into(),
            allowed_tools: Vec::new(),
            argument_hint: None,
            arguments: Vec::new(),
            model: None,
            effort: None,
            disable_model_invocation: false,
            user_invocable: true,
            context: SkillContext::Inline,
            agent: None,
            paths: Vec::new(),
            base_dir: None,
            source,
        }
    }

    #[test]
    fn builtin_skills_are_registered() {
        let project = TempDir::new("builtin");
        let registry = SkillRegistry::with_dirs(project.path(), None);
        assert!(!registry.is_empty());
        let commit = registry.get(COMMIT_SKILL_NAME).expect("builtin commit skill");
        assert_eq!(commit.source, SkillSource::Builtin);
        assert!(commit.description.contains("commit"));
        assert!(commit.when_to_use.is_some());
        assert!(commit.body.contains("git status"));
        assert!(commit.body.contains("git diff"));
        assert!(commit.body.contains("git commit"));
        // Dispatch-style body: main agent delegates via the `agent` tool; subagents execute
        // directly (consistent with the dispatch-only main-agent role).
        assert!(commit.body.contains("main agent"), "{}", commit.body);
        assert!(commit.body.contains("`agent` tool"), "{}", commit.body);
        assert!(commit.body.contains("subagent"), "{}", commit.body);
        assert!(commit.body.contains("directly"), "{}", commit.body);
        assert!(commit.allowed_tools.contains(&"bash".to_string()));
        assert!(!commit.disable_model_invocation);
        assert!(commit.user_invocable);
        assert_eq!(commit.base_dir, None);
        assert!(registry.get("missing").is_none());
        assert_eq!(registry.names(), vec!["commit", "web-research"]);
        assert_eq!(registry.len(), 2);
        assert_eq!(registry.list().len(), 2);
        assert_eq!(registry.model_invocable_skills().len(), 2);

        let web = registry.get(WEB_RESEARCH_SKILL_NAME).expect("builtin web-research skill");
        assert_eq!(web.name, "web-research");
        assert_eq!(web.source, SkillSource::Builtin);
        assert!(web.user_invocable);
        assert!(!web.disable_model_invocation);
        assert_eq!(web.context, SkillContext::Inline);
        assert_eq!(web.when_to_use.as_deref(), Some(WEB_RESEARCH_SKILL_WHEN_TO_USE));
        assert_eq!(web.allowed_tools.len(), 8);
        for tool in ["web_search", "web_fetch", "browser", "traffic_query", "traffic_get", "traffic_replay", "traffic_annotate", "agent"] {
            assert!(web.allowed_tools.contains(&tool.to_string()), "missing allowed tool {tool}");
        }
        assert!(web.body.lines().count() <= 150, "web-research body too long");
        for needle in ["路由决策表", "场景配方", "省 token 纪律", "subagent_type: \"research\"", "<task-notification>", "SearchTimeline", "[offset=N]"] {
            assert!(web.body.contains(needle), "web-research body missing {needle}");
        }
        // Main agent dispatches via the `agent` tool; subagents execute the recipes directly.
        assert!(web.body.contains("主 Agent"), "{}", web.body);
        assert!(web.body.contains("派发子 Agent"), "{}", web.body);
        assert!(web.body.contains("子 Agent"), "{}", web.body);
        assert!(web.body.contains("直接执行"), "{}", web.body);
        assert!(web.body.contains("`agent` 工具"), "{}", web.body);
        // No stale contradiction telling the main agent to execute directly.
        assert!(!web.body.contains("不要派子 Agent"), "{}", web.body);
        assert!(!web.body.contains("主 Agent 直接 `web_fetch`"), "{}", web.body);
    }

    #[test]
    fn paths_glob_filters_skills_by_cwd() {
        let root = TempDir::new("paths-filter");
        let cwd = root.path().join("src");
        let skills_dir = cwd.join(".0xsy").join("skills");
        write_skill(
            &skills_dir.join("src-only"),
            "---\nname: src-only\ndescription: matches src cwd\npaths: [\"src/**\"]\n---\nbody\n",
        );
        write_skill(
            &skills_dir.join("docs-only"),
            "---\nname: docs-only\ndescription: does not match\npaths: [\"docs/**\"]\n---\nbody\n",
        );
        write_skill(
            &skills_dir.join("always"),
            "---\nname: always\ndescription: unconditional\n---\nbody\n",
        );
        let registry = SkillRegistry::with_dirs(&cwd, None);
        assert!(registry.get("src-only").is_some(), "matching paths skill is visible: {:?}", registry.names());
        assert!(registry.get("docs-only").is_none(), "non-matching paths skill is hidden");
        assert!(registry.get("always").is_some());
        let listing = registry.render_listing(10_000);
        assert!(listing.contains("src-only"), "{listing}");
        assert!(!listing.contains("docs-only"), "{listing}");
        assert_eq!(registry.names(), vec!["commit", "web-research", "always", "src-only"]);

        // from_skills has no cwd context and keeps path-scoped definitions for direct tests.
        let mut direct_skill = skill("scoped", "scoped", SkillSource::Project);
        direct_skill.paths = vec!["docs/**".to_string()];
        let direct = SkillRegistry::from_skills(vec![direct_skill]);
        assert!(direct.get("scoped").is_some());
    }

    #[test]
    fn precedence_is_builtin_then_user_then_project_with_recursive_scan() {
        let root = TempDir::new("precedence");
        let user_dir = root.path().join("home").join(".0xsy").join("skills");
        let project = root.path().join("project");
        let project_dir = project.join(".0xsy").join("skills");

        // User layer overrides the built-in commit and adds a user-only skill.
        write_skill(
            &user_dir.join("commit"),
            "---\ndescription: user commit\n---\nuser body\n",
        );
        write_skill(
            &user_dir.join("user-only"),
            "---\nname: user-only\ndescription: user only\n---\nuser prompt\n",
        );
        // Project layer overrides commit again and user-only, plus a nested skill whose name
        // and description come from its directory / first paragraph.
        write_skill(
            &project_dir.join("commit"),
            "---\ndescription: project commit\n---\nproject body\n",
        );
        write_skill(
            &project_dir.join("user-only"),
            "---\nname: user-only\ndescription: project override\n---\nproject user-only\n",
        );
        write_skill(
            &project_dir.join("group").join("nested"),
            "---\nwhen_to_use: nested hint\n---\nNested first paragraph.\n\nMore text.\n",
        );
        // Broken files are skipped, not fatal; non-SKILL.md files are ignored.
        std::fs::create_dir_all(project_dir.join("broken")).unwrap();
        std::fs::write(project_dir.join("broken").join("SKILL.md"), "no frontmatter").unwrap();
        std::fs::write(project_dir.join("notes.md"), "ignored").unwrap();
        std::fs::write(project_dir.join("group").join("readme.txt"), "ignored").unwrap();

        let registry = SkillRegistry::with_dirs(&project, Some(user_dir.clone()));

        let commit = registry.get("commit").unwrap();
        assert_eq!(commit.description, "project commit");
        assert_eq!(commit.body, "project body");
        assert_eq!(commit.source, SkillSource::Project);

        let user_only = registry.get("user-only").unwrap();
        assert_eq!(user_only.description, "project override");
        assert_eq!(user_only.source, SkillSource::Project);

        let nested = registry.get("nested").expect("recursive scan + dir default name");
        assert_eq!(nested.description, "Nested first paragraph.");
        assert_eq!(nested.when_to_use.as_deref(), Some("nested hint"));
        assert_eq!(nested.source, SkillSource::Project);
        assert_eq!(nested.base_dir, Some(project_dir.join("group").join("nested")));

        // Builtin order kept for overridden entries; new skills appended in scan order.
        assert_eq!(registry.names(), vec!["commit", "web-research", "user-only", "nested"]);
        assert_eq!(registry.len(), 4);
        assert!(registry.get("broken").is_none());

        // Without the project layer the user layer still overrides the built-in.
        let user_only_registry =
            SkillRegistry::with_dirs(&root.path().join("empty-project"), Some(user_dir.clone()));
        assert_eq!(user_only_registry.get("commit").unwrap().description, "user commit");
        assert_eq!(user_only_registry.get("commit").unwrap().source, SkillSource::User);
        assert_eq!(user_only_registry.get("user-only").unwrap().description, "user only");
        assert_eq!(user_only_registry.get("nested"), None);

        // Without either layer the built-ins are untouched.
        let builtin_only = SkillRegistry::with_dirs(&root.path().join("empty-project"), None);
        assert_eq!(builtin_only.len(), 2);
        assert_eq!(builtin_only.get("commit").unwrap().source, SkillSource::Builtin);
        assert_eq!(builtin_only.get("web-research").unwrap().source, SkillSource::Builtin);
    }

    #[test]
    fn new_and_load_scan_project_skills_from_cwd() {
        let project = TempDir::new("project-new");
        write_skill(
            &project.path().join(".0xsy").join("skills").join("greet"),
            "---\nname: greet\ndescription: Greet the user\n---\nSay hi.\n",
        );
        for registry in [SkillRegistry::new(project.path()), SkillRegistry::load(project.path())] {
            let greet = registry.get("greet").expect("project skill loaded from .0xsy/skills");
            assert_eq!(greet.description, "Greet the user");
            assert_eq!(greet.body, "Say hi.");
            assert_eq!(greet.source, SkillSource::Project);
            assert!(registry.get("commit").is_some(), "built-ins always present");
        }
    }

    #[test]
    fn model_invocable_skills_filter_disabled_entries() {
        let mut hidden = skill("hidden", "not for the model", SkillSource::Project);
        hidden.disable_model_invocation = true;
        let registry = SkillRegistry::from_skills(vec![
            skill("visible", "for the model", SkillSource::Project),
            hidden,
        ]);
        let names: Vec<&str> = registry
            .model_invocable_skills()
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(names, vec!["visible"]);
        assert!(registry.get("hidden").is_some(), "still registered for user invocation");
    }

    #[test]
    fn listing_format_excludes_disabled_and_truncates_description() {
        let mut disabled = skill("hidden", "nope", SkillSource::Project);
        disabled.disable_model_invocation = true;
        let mut with_hint = skill("deploy", "Deploy the app", SkillSource::Project);
        with_hint.when_to_use = Some("Use when shipping".into());
        let long_desc = "x".repeat(300);
        let long = skill("long", &long_desc, SkillSource::Project);

        let listing = render_skill_listing(&[with_hint, disabled, long], 8_000);
        let lines: Vec<&str> = listing.lines().collect();
        assert_eq!(lines.len(), 2, "{listing}");
        assert_eq!(lines[0], "- deploy: Deploy the app - Use when shipping");
        assert!(!listing.contains("hidden"));
        assert!(lines[1].starts_with("- long: xxx"));
        let desc_part = lines[1].strip_prefix("- long: ").unwrap();
        assert_eq!(desc_part.chars().count(), MAX_LISTING_DESCRIPTION_CHARS);
        assert!(desc_part.ends_with('…'));
        assert!(render_skill_listing(&[], 8_000).is_empty());
    }

    #[test]
    fn listing_compresses_non_builtin_descriptions_within_budget_and_notes_truncation() {
        let builtin = skill("core", "Core built-in skill description", SkillSource::Builtin);
        let user_long = skill("extra", &"y".repeat(300), SkillSource::Project);
        let full = render_skill_listing(&[builtin.clone(), user_long.clone()], 8_000);
        assert!(full.chars().count() > 200, "{full}");
        assert!(!full.contains("truncated"));

        let budget = 220;
        let listing = render_skill_listing(&[builtin, user_long], budget);
        assert!(listing.chars().count() <= budget, "{listing}");
        assert!(listing.contains("- core: Core built-in skill description"), "{listing}");
        assert!(listing.contains("- extra:"), "{listing}");
        assert!(listing.contains("truncated"), "{listing}");
        assert!(listing.contains("character budget"), "{listing}");
        // The non-builtin description was compressed below its 300-char original.
        let extra_line = listing.lines().find(|line| line.starts_with("- extra")).unwrap();
        assert!(extra_line.chars().count() < 150, "{extra_line}");
    }

    #[test]
    fn listing_omits_trailing_entries_when_budget_cannot_fit_all() {
        let builtin = skill("core", "Core skill", SkillSource::Builtin);
        let extra = skill("extra", &"y".repeat(200), SkillSource::Project);
        let builtin_entry = format_listing_entry(&builtin, MAX_LISTING_DESCRIPTION_CHARS);

        // Large enough for the built-in entry plus the "omitted" note, too small for even the
        // name-only compressed listing plus the truncation note.
        let budget = builtin_entry.chars().count() + 60;
        let listing = render_skill_listing(&[builtin, extra], budget);
        assert!(listing.chars().count() <= budget, "{listing}");
        assert!(listing.contains("- core: Core skill"), "{listing}");
        assert!(listing.contains("omitted"), "{listing}");
        assert!(!listing.contains("- extra"), "{listing}");
    }

    #[test]
    fn listing_respects_tiny_and_zero_budgets() {
        let skills = vec![
            skill("core", "Core skill", SkillSource::Builtin),
            skill("extra", "Extra skill", SkillSource::Project),
        ];
        assert_eq!(render_skill_listing(&skills, 0), "");
        for budget in [1usize, 5, 10, 25, 50] {
            let listing = render_skill_listing(&skills, budget);
            assert!(listing.chars().count() <= budget, "budget {budget}: {listing:?}");
        }
    }
}
