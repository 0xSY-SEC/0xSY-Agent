//! 日志中心（日志记录、遮盖、存储与实时订阅）。
//!
//! 模块划分：
//! - [`redact`]：敏感信息自动遮盖（请求头、敏感参数名、URL 查询参数、常见令牌格式）；
//! - [`store`]：内存最近 2000 条 + `<OXSY_HOME>/logs/<category>-YYYY-MM-DD.jsonl` 异步写入、
//!   查询、导出、清空、按保留期限清理与实时订阅；
//! - 本文件：日志记录结构、写入函数与各类事件的便捷记录函数。
//!
//! 日志分为四个类别 [`LogCategory`]：`asset`（资产收集）、`pentest`（渗透测试）、`model`
//! （模型调用）、`system`（系统运行）；级别为 [`LogLevel`]：`debug`/`info`/`warn`/`error`。
//!
//! 所有写入函数都通过 [`default_store`]（生产环境为 `<OXSY_HOME>/logs`，测试构建默认仅内存）
//! 非阻塞写入；写入前自动应用遮盖规则。**模型返回的完整正文不得传入日志**，只记录摘要与
//! Token 用量。
//!
//! # 给资产收集模块（后端三）的写入函数
//!
//! 先构造上下文（项目、会话、任务 id 均可为空）：
//!
//! ```ignore
//! let ctx = LogContext::new()
//!     .with_project("proj-1")
//!     .with_session("sess-1")
//!     .with_task("task-1");
//! ```
//!
//! 1. 来源查询（事件 `source_query`）：
//! ```ignore
//! log_asset_source_query(&ctx, AssetSourceQuery {
//!     source: "fofa",
//!     query: "domain=\"example.com\" || cert=\"example.com\"",
//!     request_count: 1,
//!     result_count: 42,
//!     duration_ms: 830,
//!     success: true,
//!     skipped: false,
//!     reason: None,
//! });
//! // 跳过/失败：success=false，skipped=true 表示跳过，reason 填失败或跳过原因。
//! ```
//! 2. 测绘平台原始返回（事件 `platform_raw_response`，只用于核对，敏感值会自动遮盖）：
//! ```ignore
//! log_asset_platform_raw_response(&ctx, "fofa", "domain=\"example.com\"", &raw_json);
//! ```
//! 3. 字典提取（事件 `dictionary_extract`）：
//! ```ignore
//! log_asset_dictionary_extract(&ctx, &DictionaryExtraction {
//!     domain_count: 120,
//!     added: 45,
//!     existing: 800,
//!     words: vec![DictionaryWord::new("dev-shop", ["dev-shop.example.com"])],
//! });
//! ```
//! 4. 收集任务每一步的开始与结束（事件 `task_step_start` / `task_step_end`）：
//! ```ignore
//! log_asset_task_step_start(&ctx, "source_query", "开始查询来源", json!({"sources": ["fofa"]}));
//! log_asset_task_step_end(&ctx, "source_query", true, "来源查询完成", json!({"returned": 42}));
//! ```
//! 其它资产事件可使用 [`log_asset`]（任意 `event`/`level`/`detail`）。

pub mod redact;
mod store;

pub use redact::{is_sensitive_key, mask_secret, redact_text, redact_value, sanitize_record};
pub use store::{
    LogFilter, LogQueryPage, LogStore, LogStoreEvent, MEMORY_CAPACITY, cleanup_expired_files,
    default_logs_dir, log_file_name, parse_log_file_name, record_matches, utc_date_string,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::sync::{Arc, OnceLock};

/// 日志类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogCategory {
    /// 资产收集（来源查询、平台原始返回、字典提取、任务步骤等）。
    Asset,
    /// 渗透测试（工具调用、范围/危险操作拦截、审批等）。
    Pentest,
    /// 模型调用（模型、Token 用量、耗时、错误）。
    Model,
    /// 系统运行（服务启停、后台任务、浏览器启动失败等）。
    System,
}

impl LogCategory {
    /// 全部类别（固定顺序）。
    pub const ALL: [LogCategory; 4] = [
        LogCategory::Asset,
        LogCategory::Pentest,
        LogCategory::Model,
        LogCategory::System,
    ];

    /// 小写字符串标识（也是日志文件名前缀）。
    pub fn as_str(self) -> &'static str {
        match self {
            LogCategory::Asset => "asset",
            LogCategory::Pentest => "pentest",
            LogCategory::Model => "model",
            LogCategory::System => "system",
        }
    }

    /// 解析类别标识（大小写不敏感，仅接受 `asset` / `pentest` / `model` / `system`）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "asset" => Some(LogCategory::Asset),
            "pentest" => Some(LogCategory::Pentest),
            "model" => Some(LogCategory::Model),
            "system" => Some(LogCategory::System),
            _ => None,
        }
    }
}

/// 日志级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    /// 全部级别（固定顺序）。
    pub const ALL: [LogLevel; 4] = [
        LogLevel::Debug,
        LogLevel::Info,
        LogLevel::Warn,
        LogLevel::Error,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "debug" => Some(LogLevel::Debug),
            "info" => Some(LogLevel::Info),
            "warn" | "warning" => Some(LogLevel::Warn),
            "error" => Some(LogLevel::Error),
            _ => None,
        }
    }
}

fn default_detail() -> Value {
    Value::Object(Map::new())
}

/// 一条日志记录（写入前会统一做敏感信息遮盖）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogRecord {
    /// 唯一标识（UUID）。
    pub id: String,
    /// 时间（毫秒时间戳）。
    pub time: u64,
    /// 类别。
    pub category: LogCategory,
    /// 级别。
    pub level: LogLevel,
    /// 事件名称，例如 `source_query`、`tool_call`、`scope_reject`、`llm_request`。
    pub event: String,
    /// 一句话说明。
    pub message: String,
    /// 归属项目 id（可为空）。
    #[serde(default)]
    pub project_id: Option<String>,
    /// 归属会话 id（可为空）。
    #[serde(default)]
    pub session_id: Option<String>,
    /// 归属任务 id（可为空）。
    #[serde(default)]
    pub task_id: Option<String>,
    /// JSON 对象，事件的详细内容。
    #[serde(default = "default_detail")]
    pub detail: Value,
}

/// 写入时附带的归属上下文（项目 / 会话 / 任务）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogContext {
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
}

fn clean_id(raw: impl Into<String>) -> Option<String> {
    let raw = raw.into();
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

impl LogContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_project(mut self, project_id: impl Into<String>) -> Self {
        self.project_id = clean_id(project_id);
        self
    }

    pub fn with_session(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = clean_id(session_id);
        self
    }

    pub fn with_task(mut self, task_id: impl Into<String>) -> Self {
        self.task_id = clean_id(task_id);
        self
    }

    /// 从工具调用上下文提取项目、会话与任务归属。
    pub fn from_tool_ctx(ctx: &crate::tools::contract::ToolContext) -> Self {
        let task_id = ctx
            .parent_agent
            .as_ref()
            .and_then(|parent| parent.task_id.clone());
        Self {
            project_id: ctx.project_id.as_deref().and_then(clean_id),
            session_id: ctx.session_id.as_deref().and_then(clean_id),
            task_id: task_id.and_then(clean_id),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.project_id.is_none() && self.session_id.is_none() && self.task_id.is_none()
    }
}

/// 待写入的日志条目（由 [`write`] 生成记录并写入存储）。
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub category: LogCategory,
    pub level: LogLevel,
    pub event: String,
    pub message: String,
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub detail: Value,
}

impl LogEntry {
    pub fn new(
        category: LogCategory,
        level: LogLevel,
        event: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            category,
            level,
            event: event.into(),
            message: message.into(),
            project_id: None,
            session_id: None,
            task_id: None,
            detail: Value::Object(Map::new()),
        }
    }

    pub fn context(mut self, context: &LogContext) -> Self {
        self.project_id = context.project_id.clone();
        self.session_id = context.session_id.clone();
        self.task_id = context.task_id.clone();
        self
    }

    pub fn detail(mut self, detail: Value) -> Self {
        self.detail = detail;
        self
    }
}

/// 当前毫秒时间戳。
pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// 共享日志存储：生产环境为 `<OXSY_HOME>/logs`；测试构建默认仅内存（不写用户目录）。
pub fn default_store() -> Arc<LogStore> {
    #[cfg(not(test))]
    {
        static STORE: OnceLock<Arc<LogStore>> = OnceLock::new();
        Arc::clone(STORE.get_or_init(|| Arc::new(LogStore::open(default_logs_dir()))))
    }
    #[cfg(test)]
    {
        if let Some(store) = test_support::override_store() {
            return store;
        }
        static FALLBACK: OnceLock<Arc<LogStore>> = OnceLock::new();
        Arc::clone(FALLBACK.get_or_init(|| Arc::new(LogStore::memory())))
    }
}

fn build_record(entry: LogEntry) -> LogRecord {
    LogRecord {
        id: uuid::Uuid::new_v4().to_string(),
        time: now_unix_ms(),
        category: entry.category,
        level: entry.level,
        event: entry.event,
        message: entry.message,
        project_id: entry.project_id,
        session_id: entry.session_id,
        task_id: entry.task_id,
        detail: entry.detail,
    }
}

/// 把一条日志写入默认存储（非阻塞，写入前自动遮盖），返回实际保存的记录。
pub fn write(entry: LogEntry) -> LogRecord {
    default_store().publish(build_record(entry))
}

/// 通用写入函数：指定类别、级别、事件、说明、归属上下文与详情，写入默认存储。
pub fn log(
    category: LogCategory,
    level: LogLevel,
    event: impl Into<String>,
    message: impl Into<String>,
    context: &LogContext,
    detail: Value,
) -> LogRecord {
    write(
        LogEntry::new(category, level, event, message)
            .context(context)
            .detail(detail),
    )
}

// ---------------------------------------------------------------------------
// 资产收集（类别 asset）写入函数
// ---------------------------------------------------------------------------

/// 一次来源查询的记录内容（事件 `source_query`）。
#[derive(Debug, Clone)]
pub struct AssetSourceQuery<'a> {
    /// 来源名称（例如 `fofa`、`quake`、`yingtu`、`shodan`、`crt.sh`、`dns`）。
    pub source: &'a str,
    /// 查询条件（例如查询语法或目标域名）。
    pub query: &'a str,
    /// 发出的请求数量。
    pub request_count: usize,
    /// 返回结果数量。
    pub result_count: usize,
    /// 耗时（毫秒）。
    pub duration_ms: u64,
    /// 是否成功。
    pub success: bool,
    /// 是否跳过（未配置 Key、范围外等原因）。
    pub skipped: bool,
    /// 失败或跳过的原因（成功时为空）。
    pub reason: Option<&'a str>,
}

impl<'a> AssetSourceQuery<'a> {
    /// 构造成功查询的默认记录（`success=true`、`skipped=false`）。
    pub fn new(source: &'a str, query: &'a str) -> Self {
        Self {
            source,
            query,
            request_count: 1,
            result_count: 0,
            duration_ms: 0,
            success: true,
            skipped: false,
            reason: None,
        }
    }
}

/// 记录一次来源查询（事件 `source_query`，类别 `asset`）。成功为 `info`；跳过为 `info`
/// 并在 `detail.skipped=true` 标注；失败为 `warn`。`detail` 字段：`source`、`query`、
/// `request_count`、`result_count`、`duration_ms`、`success`、`skipped`、`reason`。
pub fn log_asset_source_query(context: &LogContext, query: AssetSourceQuery<'_>) -> LogRecord {
    let level = if query.success {
        LogLevel::Info
    } else if query.skipped {
        LogLevel::Info
    } else {
        LogLevel::Warn
    };
    let reason = query.reason.unwrap_or("");
    let message = if query.skipped {
        if reason.trim().is_empty() {
            format!("来源 {} 跳过查询", query.source)
        } else {
            format!("来源 {} 跳过查询：{reason}", query.source)
        }
    } else if query.success {
        format!(
            "来源 {} 查询完成：请求 {} 次，返回 {} 条，耗时 {} ms",
            query.source, query.request_count, query.result_count, query.duration_ms
        )
    } else if reason.trim().is_empty() {
        format!(
            "来源 {} 查询失败：请求 {} 次，返回 {} 条，耗时 {} ms",
            query.source, query.request_count, query.result_count, query.duration_ms
        )
    } else {
        format!("来源 {} 查询失败：{reason}", query.source)
    };
    log(
        LogCategory::Asset,
        level,
        "source_query",
        message,
        context,
        json!({
            "source": query.source,
            "query": query.query,
            "request_count": query.request_count,
            "result_count": query.result_count,
            "duration_ms": query.duration_ms,
            "success": query.success,
            "skipped": query.skipped,
            "reason": query.reason,
        }),
    )
}

/// 记录测绘平台的原始返回（事件 `platform_raw_response`，类别 `asset`）。原始返回中的敏感
/// 字段/令牌会在写入前自动遮盖。
pub fn log_asset_platform_raw_response(
    context: &LogContext,
    source: &str,
    query: &str,
    raw_response: &Value,
) -> LogRecord {
    log(
        LogCategory::Asset,
        LogLevel::Info,
        "platform_raw_response",
        format!("测绘平台 {source} 原始返回（查询：{query}）"),
        context,
        json!({
            "source": source,
            "query": query,
            "raw_response": raw_response,
        }),
    )
}

/// 字典提取中的一个词及其来源域名。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DictionaryWord {
    /// 提取出的词条。
    pub word: String,
    /// 该词来自哪些域名。
    pub source_domains: Vec<String>,
}

impl DictionaryWord {
    pub fn new<I, S>(word: impl Into<String>, source_domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            word: word.into(),
            source_domains: source_domains.into_iter().map(Into::into).collect(),
        }
    }
}

/// 一次字典提取的汇总（事件 `dictionary_extract`）。
#[derive(Debug, Clone, Default)]
pub struct DictionaryExtraction {
    /// 从多少个域名提取。
    pub domain_count: usize,
    /// 新增多少个词。
    pub added: usize,
    /// 已有多少个词。
    pub existing: usize,
    /// 每个词及其来源域名。
    pub words: Vec<DictionaryWord>,
}

/// 记录一次字典提取（事件 `dictionary_extract`，类别 `asset`，级别 `info`）。`detail` 字段：
/// `domain_count`、`added`、`existing`、`words: [{word, source_domains}]`。
pub fn log_asset_dictionary_extract(
    context: &LogContext,
    extraction: &DictionaryExtraction,
) -> LogRecord {
    let words: Vec<Value> = extraction
        .words
        .iter()
        .map(|word| {
            json!({
                "word": word.word,
                "source_domains": word.source_domains,
            })
        })
        .collect();
    log(
        LogCategory::Asset,
        LogLevel::Info,
        "dictionary_extract",
        format!(
            "字典提取：从 {} 个域名提取，新增 {} 个词，已有 {} 个词",
            extraction.domain_count, extraction.added, extraction.existing
        ),
        context,
        json!({
            "domain_count": extraction.domain_count,
            "added": extraction.added,
            "existing": extraction.existing,
            "words": words,
        }),
    )
}

/// 把步骤名合并进详情对象。
fn merge_step_detail(step: &str, detail: Value) -> Value {
    let mut map = match detail {
        Value::Object(map) => map,
        Value::Null => Map::new(),
        other => {
            let mut map = Map::new();
            map.insert("detail".to_string(), other);
            map
        }
    };
    map.insert("step".to_string(), Value::String(step.to_string()));
    Value::Object(map)
}

/// 记录收集任务某一步的开始（事件 `task_step_start`，类别 `asset`，级别 `info`）。
pub fn log_asset_task_step_start(
    context: &LogContext,
    step: &str,
    message: impl Into<String>,
    detail: Value,
) -> LogRecord {
    let message = message.into();
    let message = if message.trim().is_empty() {
        format!("步骤 {step} 开始")
    } else {
        message
    };
    log(
        LogCategory::Asset,
        LogLevel::Info,
        "task_step_start",
        message,
        context,
        merge_step_detail(step, detail),
    )
}

/// 记录收集任务某一步的结束（事件 `task_step_end`，类别 `asset`；成功 `info`、失败 `error`）。
pub fn log_asset_task_step_end(
    context: &LogContext,
    step: &str,
    success: bool,
    message: impl Into<String>,
    detail: Value,
) -> LogRecord {
    let level = if success { LogLevel::Info } else { LogLevel::Error };
    let message = message.into();
    let message = if message.trim().is_empty() {
        if success {
            format!("步骤 {step} 结束")
        } else {
            format!("步骤 {step} 失败")
        }
    } else {
        message
    };
    let mut detail = merge_step_detail(step, detail);
    if let Value::Object(map) = &mut detail {
        map.insert("success".to_string(), Value::Bool(success));
    }
    log(
        LogCategory::Asset,
        level,
        "task_step_end",
        message,
        context,
        detail,
    )
}

/// 记录任意资产收集事件（类别 `asset`）。
pub fn log_asset(
    context: &LogContext,
    level: LogLevel,
    event: &str,
    message: impl Into<String>,
    detail: Value,
) -> LogRecord {
    log(LogCategory::Asset, level, event, message, context, detail)
}

// ---------------------------------------------------------------------------
// 渗透测试（类别 pentest）写入函数
// ---------------------------------------------------------------------------

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// 记录 Agent 的一次工具调用（事件 `tool_call`，类别 `pentest`）。`params` 为工具入参（敏感
/// 字段会自动遮盖）；`result_summary` 为结果摘要；失败时 `error` 填错误信息。
pub fn log_tool_call(
    context: &LogContext,
    tool_name: &str,
    params: &Value,
    result_summary: &str,
    duration_ms: u64,
    success: bool,
    error: Option<&str>,
) -> LogRecord {
    let level = if success { LogLevel::Info } else { LogLevel::Warn };
    let summary = truncate_chars(result_summary.trim(), 500);
    let error_text = error.map(|err| truncate_chars(err.trim(), 500));
    let message = if success {
        format!("工具调用 {tool_name} 成功（{duration_ms} ms）")
    } else {
        let detail = error_text
            .as_deref()
            .filter(|text| !text.is_empty())
            .unwrap_or(summary.as_str());
        if detail.is_empty() {
            format!("工具调用 {tool_name} 失败（{duration_ms} ms）")
        } else {
            format!(
                "工具调用 {tool_name} 失败：{}",
                truncate_chars(&detail.replace('\n', " "), 160)
            )
        }
    };
    log(
        LogCategory::Pentest,
        level,
        "tool_call",
        message,
        context,
        json!({
            "tool": tool_name,
            "params": params,
            "result_summary": summary,
            "duration_ms": duration_ms,
            "success": success,
            "error": error_text,
        }),
    )
}

/// 记录被授权范围检查拒绝的命令（事件 `scope_reject`，类别 `pentest`，级别 `warn`）。
pub fn log_scope_reject(
    context: &LogContext,
    tool_name: &str,
    command: &str,
    reason: &str,
) -> LogRecord {
    log(
        LogCategory::Pentest,
        LogLevel::Warn,
        "scope_reject",
        format!("授权范围检查拒绝命令：{}", truncate_chars(reason, 160)),
        context,
        json!({
            "tool": tool_name,
            "command": command,
            "reason": reason,
        }),
    )
}

/// 记录被危险操作检查拦截的操作（事件 `risk_block`，类别 `pentest`，级别 `warn`）。
/// `action` 可为 `denied`（直接拒绝）或 `requires_approval`（转审批）；
/// `request_id` 为本次拦截生成的编号，审批记录通过同一编号与它关联。
#[allow(clippy::too_many_arguments)]
pub fn log_risk_block(
    context: &LogContext,
    tool_name: &str,
    operation: &Value,
    reason: &str,
    risk_level: &str,
    category: &str,
    target: &str,
    action: &str,
    request_id: &str,
) -> LogRecord {
    log(
        LogCategory::Pentest,
        LogLevel::Warn,
        "risk_block",
        format!("危险操作检查拦截 {tool_name}：{}", truncate_chars(reason, 160)),
        context,
        json!({
            "tool": tool_name,
            "operation": operation,
            "reason": reason,
            "risk_level": risk_level,
            "category": category,
            "target": redact_text(target),
            "action": action,
            "request_id": request_id,
        }),
    )
}

/// 记录一次审批决定（事件 `approval`，类别 `pentest`）。批准为 `info`、拒绝/超时/取消失败
/// 为 `warn`。`actor` 为决定人（例如 `user`），`channel` 为渠道（`web` / `cli`）。
/// `request_id` 对应危险操作拦截编号（普通审批为 `None`）；`reused` 表示沿用本会话已允许
/// 的规则直接放行（没有弹窗）。
#[allow(clippy::too_many_arguments)]
pub fn log_approval(
    context: &LogContext,
    actor: &str,
    channel: &str,
    tool_name: &str,
    operation: &str,
    reason: &str,
    decision: &str,
    approved: bool,
    request_id: Option<&str>,
    reused: bool,
) -> LogRecord {
    let level = if approved { LogLevel::Info } else { LogLevel::Warn };
    let verb = if approved { "批准" } else { "拒绝" };
    let operation_summary = truncate_chars(operation.trim().replace('\n', " ").as_str(), 160);
    let message = if operation_summary.is_empty() {
        format!("{actor}（{channel}）{verb}了 {tool_name} 操作（{decision}）")
    } else {
        format!("{actor}（{channel}）{verb}了 {tool_name} 操作：{operation_summary}（{decision}）")
    };
    let risk_request_id = request_id.map(str::trim).filter(|id| !id.is_empty());
    let mut detail = json!({
        "actor": actor,
        "channel": channel,
        "tool": tool_name,
        "operation": operation,
        "reason": reason,
        "decision": decision,
        "approved": approved,
        "request_id": risk_request_id,
    });
    if risk_request_id.is_some() {
        detail["risk"] = json!(true);
    }
    if reused {
        detail["reused"] = json!(true);
    }
    log(
        LogCategory::Pentest,
        level,
        "approval",
        message,
        context,
        detail,
    )
}

// ---------------------------------------------------------------------------
// 模型调用（类别 model）写入函数
// ---------------------------------------------------------------------------

/// 记录一次模型调用（事件 `llm_request`，类别 `model`）。只记录模型名称、Token 用量、耗时
/// 与错误信息，**不记录模型返回的完整正文**。成功 `info`、失败 `error`。
#[allow(clippy::too_many_arguments)]
pub fn log_llm_request(
    context: &LogContext,
    model: &str,
    input_tokens: i64,
    output_tokens: i64,
    cache_read_input_tokens: i64,
    cache_creation_input_tokens: i64,
    duration_ms: u64,
    error: Option<&str>,
) -> LogRecord {
    let total_tokens = input_tokens
        .saturating_add(output_tokens)
        .saturating_add(cache_read_input_tokens)
        .saturating_add(cache_creation_input_tokens);
    let (level, message) = match error {
        Some(err) if !err.trim().is_empty() => (
            LogLevel::Error,
            format!(
                "模型调用失败：{model}：{}",
                truncate_chars(&err.trim().replace('\n', " "), 200)
            ),
        ),
        _ => (
            LogLevel::Info,
            format!(
                "模型调用完成：{model}，输入 {input_tokens} tokens，输出 {output_tokens} tokens，耗时 {duration_ms} ms"
            ),
        ),
    };
    log(
        LogCategory::Model,
        level,
        "llm_request",
        message,
        context,
        json!({
            "model": model,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cache_read_input_tokens": cache_read_input_tokens,
            "cache_creation_input_tokens": cache_creation_input_tokens,
            "total_tokens": total_tokens,
            "duration_ms": duration_ms,
            "error": error.map(|err| truncate_chars(err.trim(), 500)),
        }),
    )
}

// ---------------------------------------------------------------------------
// 系统运行（类别 system）写入函数
// ---------------------------------------------------------------------------

/// 记录一条系统运行日志（类别 `system`）。
pub fn log_system(
    level: LogLevel,
    event: &str,
    message: impl Into<String>,
    context: &LogContext,
    detail: Value,
) -> LogRecord {
    log(LogCategory::System, level, event, message, context, detail)
}

/// 记录一条无归属上下文的系统运行日志（级别 `info`）。
pub fn log_system_event(event: &str, message: impl Into<String>, detail: Value) -> LogRecord {
    log(
        LogCategory::System,
        LogLevel::Info,
        event,
        message,
        &LogContext::default(),
        detail,
    )
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Mutex;

    static OVERRIDE: OnceLock<Mutex<Option<Arc<LogStore>>>> = OnceLock::new();
    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn override_slot() -> &'static Mutex<Option<Arc<LogStore>>> {
        OVERRIDE.get_or_init(|| Mutex::new(None))
    }

    pub(crate) fn override_store() -> Option<Arc<LogStore>> {
        override_slot()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// 测试用：把默认日志存储临时指向独立临时目录，并在 Drop 时恢复（串行化使用）。
    pub(crate) struct GlobalLogGuard {
        _lock: tokio::sync::MutexGuard<'static, ()>,
        store: Arc<LogStore>,
        dir: PathBuf,
    }

    impl GlobalLogGuard {
        pub(crate) async fn new(label: &str) -> Self {
            let lock = TEST_LOCK.lock().await;
            let dir = std::env::temp_dir()
                .join(format!("oxsy-logs-{label}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("create test log dir");
            let store = Arc::new(LogStore::open(&dir));
            *override_slot()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&store));
            Self { _lock: lock, store, dir }
        }

        pub(crate) fn store(&self) -> Arc<LogStore> {
            Arc::clone(&self.store)
        }
    }

    impl Drop for GlobalLogGuard {
        fn drop(&mut self) {
            *override_slot()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn category_and_level_roundtrip() {
        for category in LogCategory::ALL {
            assert_eq!(LogCategory::parse(category.as_str()), Some(category));
        }
        for level in LogLevel::ALL {
            assert_eq!(LogLevel::parse(level.as_str()), Some(level));
        }
        assert_eq!(LogCategory::parse("unknown"), None);
        assert_eq!(LogLevel::parse("fatal"), None);
        assert_eq!(LogLevel::parse("WARN"), Some(LogLevel::Warn));
    }

    #[test]
    fn asset_helpers_build_expected_events_and_details() {
        let ctx = LogContext::new()
            .with_project("proj-1")
            .with_session("sess-1")
            .with_task("task-1");
        let mut query = AssetSourceQuery::new("fofa", "domain=\"example.com\"");
        query.result_count = 7;
        query.duration_ms = 123;
        let record = log_asset_source_query(&ctx, query);
        assert_eq!(record.category, LogCategory::Asset);
        assert_eq!(record.level, LogLevel::Info);
        assert_eq!(record.event, "source_query");
        assert_eq!(record.project_id.as_deref(), Some("proj-1"));
        assert_eq!(record.session_id.as_deref(), Some("sess-1"));
        assert_eq!(record.task_id.as_deref(), Some("task-1"));
        assert_eq!(record.detail["source"], "fofa");
        assert_eq!(record.detail["result_count"], 7);
        assert_eq!(record.detail["success"], true);
        assert_eq!(record.detail["skipped"], false);

        let skipped = log_asset_source_query(
            &ctx,
            AssetSourceQuery {
                source: "quake",
                query: "domain:\"example.com\"",
                request_count: 0,
                result_count: 0,
                duration_ms: 0,
                success: false,
                skipped: true,
                reason: Some("未配置 Key"),
            },
        );
        assert_eq!(skipped.detail["skipped"], true);
        assert_eq!(skipped.detail["reason"], "未配置 Key");
        assert!(skipped.message.contains("跳过"));

        let raw = log_asset_platform_raw_response(&ctx, "shodan", "example.com", &json!({"subdomains": ["a.example.com"]}));
        assert_eq!(raw.event, "platform_raw_response");
        assert_eq!(raw.detail["raw_response"]["subdomains"][0], "a.example.com");

        let dict = log_asset_dictionary_extract(
            &ctx,
            &DictionaryExtraction {
                domain_count: 3,
                added: 2,
                existing: 10,
                words: vec![DictionaryWord::new("dev-shop", ["dev-shop.example.com"])],
            },
        );
        assert_eq!(dict.event, "dictionary_extract");
        assert_eq!(dict.detail["domain_count"], 3);
        assert_eq!(dict.detail["added"], 2);
        assert_eq!(dict.detail["existing"], 10);
        assert_eq!(dict.detail["words"][0]["word"], "dev-shop");
        assert_eq!(dict.detail["words"][0]["source_domains"][0], "dev-shop.example.com");

        let start = log_asset_task_step_start(&ctx, "source_query", "开始查询来源", json!({"sources": ["fofa"]}));
        assert_eq!(start.event, "task_step_start");
        assert_eq!(start.detail["step"], "source_query");
        assert_eq!(start.detail["sources"][0], "fofa");
        let end = log_asset_task_step_end(&ctx, "source_query", false, "来源查询失败", json!({"error": "timeout"}));
        assert_eq!(end.event, "task_step_end");
        assert_eq!(end.level, LogLevel::Error);
        assert_eq!(end.detail["success"], false);
        assert_eq!(end.detail["step"], "source_query");
    }

    #[test]
    fn pentest_and_model_helpers_mask_secrets_and_omit_model_body() {
        let ctx = LogContext::new().with_project("p1").with_session("s1");
        let tool = log_tool_call(
            &ctx,
            "bash",
            &json!({"command": "curl -H 'Authorization: Bearer sk-live-secret-123456' https://x.test/?apikey=PLACEHOLDER_QUERY_KEY"}),
            "exit 0",
            42,
            true,
            None,
        );
        assert_eq!(tool.category, LogCategory::Pentest);
        assert_eq!(tool.event, "tool_call");
        assert_eq!(tool.level, LogLevel::Info);
        let text = serde_json::to_string(&tool).unwrap();
        assert!(!text.contains("sk-live-secret-123456"), "{text}");
        assert!(!text.contains("PLACEHOLDER_QUERY_KEY"), "{text}");

        let approval = log_approval(
            &ctx,
            "user",
            "web",
            "bash",
            "rm -rf /tmp/x",
            "危险操作（高风险）：递归删除",
            "allow",
            true,
            Some("risk-req-1"),
            false,
        );
        assert_eq!(approval.event, "approval");
        assert_eq!(approval.detail["actor"], "user");
        assert_eq!(approval.detail["approved"], true);
        assert_eq!(approval.detail["decision"], "allow");
        assert_eq!(approval.detail["request_id"], "risk-req-1");
        assert_eq!(approval.detail["risk"], true);
        assert!(approval.detail.get("reused").is_none());

        let deny = log_approval(
            &ctx,
            "user",
            "web",
            "bash",
            "rm -rf /",
            "danger",
            "deny",
            false,
            None,
            false,
        );
        assert_eq!(deny.level, LogLevel::Warn);
        assert!(deny.detail["request_id"].is_null());
        assert!(deny.detail.get("risk").is_none());

        let reused = log_approval(
            &ctx,
            "user",
            "web",
            "bash",
            "rm -rf /tmp/x",
            "danger",
            "allow_session",
            true,
            Some("risk-req-1"),
            true,
        );
        assert_eq!(reused.detail["reused"], true);
        assert_eq!(reused.detail["request_id"], "risk-req-1");

        let block = log_risk_block(
            &ctx,
            "bash",
            &json!({"command": "rm -rf /tmp/x", "token": "PLACEHOLDER_BLOCK_TOKEN_1234"}),
            "递归删除",
            "high",
            "delete",
            "/tmp/x?token=PLACEHOLDER_TARGET_TOKEN_5678",
            "requires_approval",
            "risk-req-1",
        );
        assert_eq!(block.event, "risk_block");
        assert_eq!(block.detail["request_id"], "risk-req-1");
        assert_eq!(block.detail["category"], "delete");
        assert_eq!(block.detail["target"], "/tmp/x?token=PLAC****");
        let block_text = serde_json::to_string(&block).unwrap();
        assert!(!block_text.contains("PLACEHOLDER_TARGET_TOKEN_5678"), "{block_text}");
        assert!(!block_text.contains("PLACEHOLDER_BLOCK_TOKEN_1234"), "{block_text}");

        let llm = log_llm_request(&ctx, "claude-test", 120, 30, 10, 5, 500, None);
        assert_eq!(llm.category, LogCategory::Model);
        assert_eq!(llm.event, "llm_request");
        assert_eq!(llm.detail["input_tokens"], 120);
        assert_eq!(llm.detail["output_tokens"], 30);
        assert_eq!(llm.detail["cache_read_input_tokens"], 10);
        assert_eq!(llm.detail["total_tokens"], 165);
        assert!(llm.detail.get("response").is_none());
        assert!(llm.detail.get("content").is_none());

        let failed = log_llm_request(&ctx, "claude-test", 0, 0, 0, 0, 100, Some("upstream error"));
        assert_eq!(failed.level, LogLevel::Error);
        assert_eq!(failed.detail["error"], "upstream error");
    }

    #[tokio::test]
    async fn write_goes_to_global_store_and_is_sanitized() {
        // Pin the default store to an isolated temp store for the duration of the test so a
        // concurrent test's override cannot swap stores between `write` and `recent`.
        let guard = test_support::GlobalLogGuard::new("write-global").await;
        let record = log(
            LogCategory::System,
            LogLevel::Info,
            "unit_test_event",
            "token sk-live-test-abcdef should be hidden",
            &LogContext::new(),
            json!({"fofa_key": "PLACEHOLDER_FOFA_KEY_VALUE"}),
        );
        let text = serde_json::to_string(&record).unwrap();
        assert!(!text.contains("sk-live-test-abcdef"), "{text}");
        assert!(!text.contains("PLACEHOLDER_FOFA_KEY_VALUE"), "{text}");
        let recent = guard.store().recent();
        assert!(recent.iter().any(|r| r.id == record.id));
    }
}
