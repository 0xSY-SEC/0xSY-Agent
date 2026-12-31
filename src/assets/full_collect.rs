//! One-click full asset collection (spec §4.3).
//!
//! Steps: source queries -> dictionary extraction -> domain brute-force -> address resolution ->
//! port scan -> certificate query (with up to two supplement rounds when new domains are found)
//! -> JS endpoint extraction. Each step is independent: a failure is recorded and later steps
//! still run. Structured per-step progress and log entries are returned and persisted by the
//! HTTP task layer.

use super::brute::{DomainBruteOptions, run_domain_brute};
use super::domain::{
    DomainCollectOptions, DomainSourceContext, RateLimiter, collect_domain_report,
    normalize_target_domain, resolve_ips_via_cancellable, resolver_for_options_checked,
    scoped_http_request,
};
use super::port_scan::{
    NaabuExecutor, PortScanMode, PortScanOptions, SystemNaabu, run_port_scan,
};
use super::{
    AssetDraft, AssetFilter, AssetKind, AssetSource, AssetSourceRecord, AssetStore,
    DEFAULT_QUERY_BUDGET, DEFAULT_RATE_LIMIT_PER_SEC, address_policy, cancel, now_unix_ms,
};
use crate::browser::policy::BrowserPolicyConfig;
use crate::scope::ScopePolicy;
use crate::traffic::TrafficStore;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const FULL_COLLECT_STEP_NAMES: [&str; 7] = [
    "source_query",
    "dictionary_extraction",
    "domain_brute",
    "address_resolution",
    "port_scan",
    "certificate_query",
    "js_endpoint_extraction",
];
pub const FULL_COLLECT_STEP_LABELS: [&str; 7] = [
    "来源查询",
    "字典提取",
    "域名爆破",
    "地址解析",
    "端口扫描",
    "证书查询",
    "JS 接口提取",
];

const DEFAULT_TIMEOUT_MS: u64 = 8_000;
const MAX_SUPPLEMENT_ROUNDS: u32 = 2;
const MAX_TARGET_ENTRIES: usize = 1_000;
const MAX_COLLECT_TIMEOUT_MS: u64 = 120_000;
const MAX_CONCURRENCY: usize = 32;

fn default_round() -> u32 {
    1
}

/// One step record in a full-collection task snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullCollectStep {
    pub name: String,
    pub label: String,
    /// pending | running | completed | failed | skipped
    pub status: String,
    #[serde(default)]
    pub started_at: Option<u64>,
    #[serde(default)]
    pub finished_at: Option<u64>,
    #[serde(default)]
    pub result_count: usize,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub details: Value,
    #[serde(default = "default_round")]
    pub round: u32,
}

/// Initial seven pending steps.
pub fn initial_steps() -> Vec<FullCollectStep> {
    FULL_COLLECT_STEP_NAMES
        .iter()
        .zip(FULL_COLLECT_STEP_LABELS.iter())
        .map(|(name, label)| FullCollectStep {
            name: (*name).to_string(),
            label: (*label).to_string(),
            status: "pending".to_string(),
            started_at: None,
            finished_at: None,
            result_count: 0,
            error: None,
            details: json!({}),
            round: 1,
        })
        .collect()
}

/// Per-step enable flags (all default true).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FullCollectStepFlags {
    pub sources: bool,
    pub dictionary: bool,
    pub brute: bool,
    pub resolve: bool,
    pub port_scan: bool,
    pub certificate: bool,
    pub js: bool,
}

impl Default for FullCollectStepFlags {
    fn default() -> Self {
        Self {
            sources: true,
            dictionary: true,
            brute: true,
            resolve: true,
            port_scan: true,
            certificate: true,
            js: true,
        }
    }
}

impl FullCollectStepFlags {
    pub fn enabled(&self, index: usize) -> bool {
        match index {
            0 => self.sources,
            1 => self.dictionary,
            2 => self.brute,
            3 => self.resolve,
            4 => self.port_scan,
            5 => self.certificate,
            6 => self.js,
            _ => false,
        }
    }
}

/// Parsed `POST /api/assets/collect/full` request inputs.
#[derive(Debug, Clone)]
pub struct FullCollectRequest {
    pub project_id: Option<String>,
    pub targets: Vec<String>,
    pub steps: FullCollectStepFlags,
    pub rate_per_sec: Option<f64>,
    pub concurrency: usize,
    pub timeout_ms: u64,
}

fn parse_step_flags(value: &Value) -> Result<FullCollectStepFlags, String> {
    let mut flags = FullCollectStepFlags::default();
    let Some(obj) = value.as_object() else {
        return Err("`steps` must be an object of boolean step flags".to_string());
    };
    for (key, value) in obj {
        let Some(enabled) = value.as_bool() else {
            return Err(format!("`steps.{key}` must be a boolean"));
        };
        match key.as_str() {
            "sources" | "source_query" => flags.sources = enabled,
            "dictionary" | "dictionary_extraction" => flags.dictionary = enabled,
            "brute" | "domain_brute" => flags.brute = enabled,
            "resolve" | "address_resolution" => flags.resolve = enabled,
            "port_scan" => flags.port_scan = enabled,
            "certificate" | "certificate_query" => flags.certificate = enabled,
            "js" | "js_endpoint_extraction" => flags.js = enabled,
            other => return Err(format!("unknown step `{other}` in `steps`")),
        }
    }
    Ok(flags)
}

/// Parse and validate a full-collection request body.
pub fn parse_full_collect_request(value: &Value) -> Result<FullCollectRequest, String> {
    let Some(obj) = value.as_object() else {
        return Err("request body must be a JSON object".to_string());
    };
    let project_id = match obj.get("project_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Some(_) => return Err("`project_id` must be a string".to_string()),
    };
    let targets = match obj.get("targets") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > MAX_TARGET_ENTRIES {
                return Err(format!("`targets` accepts at most {MAX_TARGET_ENTRIES} entries"));
            }
            let mut out = Vec::new();
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err("`targets` must be an array of strings".to_string());
                };
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err("`targets` must not contain empty values".to_string());
                }
                if !out.iter().any(|v: &String| v == trimmed) {
                    out.push(trimmed.to_string());
                }
            }
            out
        }
        Some(_) => return Err("`targets` must be an array of strings".to_string()),
    };
    let steps = match obj.get("steps").filter(|v| !v.is_null()) {
        None => FullCollectStepFlags::default(),
        Some(value) => parse_step_flags(value)?,
    };
    let rate_per_sec = match obj.get("rate_per_sec").filter(|v| !v.is_null()) {
        None => None,
        Some(v) => {
            let Some(rate) = v.as_f64() else {
                return Err("`rate_per_sec` must be a positive number".to_string());
            };
            if !rate.is_finite() || rate <= 0.0 {
                return Err("`rate_per_sec` must be a positive number".to_string());
            }
            Some(rate)
        }
    };
    let concurrency = match obj.get("concurrency").filter(|v| !v.is_null()) {
        None => 4usize,
        Some(v) => {
            let Some(n) = v.as_u64() else {
                return Err(format!("`concurrency` must be an integer between 1 and {MAX_CONCURRENCY}"));
            };
            if n == 0 || n as usize > MAX_CONCURRENCY {
                return Err(format!("`concurrency` must be an integer between 1 and {MAX_CONCURRENCY}"));
            }
            n as usize
        }
    };
    let timeout_ms = match obj.get("timeout_ms").filter(|v| !v.is_null()) {
        None => DEFAULT_TIMEOUT_MS,
        Some(v) => {
            let Some(n) = v.as_u64() else {
                return Err(format!(
                    "`timeout_ms` must be an integer between 1000 and {MAX_COLLECT_TIMEOUT_MS}"
                ));
            };
            if !(1_000..=MAX_COLLECT_TIMEOUT_MS).contains(&n) {
                return Err(format!(
                    "`timeout_ms` must be an integer between 1000 and {MAX_COLLECT_TIMEOUT_MS}"
                ));
            }
            n
        }
    };
    Ok(FullCollectRequest {
        project_id,
        targets,
        steps,
        rate_per_sec,
        concurrency,
        timeout_ms,
    })
}

/// Fetch certificate SAN/CN domains for an address (injectable for tests).
#[async_trait]
pub trait CertFetcher: Send + Sync {
    async fn fetch(&self, host: &str, context: &CertFetchContext) -> Result<Vec<String>, String>;
}

pub struct CertFetchContext {
    pub policy: BrowserPolicyConfig,
    pub scope: Option<ScopePolicy>,
    pub timeout_ms: u64,
    pub rate_limiter: Arc<RateLimiter>,
}

/// Default TLS certificate fetcher: connects to `https://<host>/` through the scope/policy
/// checked HTTP helper and extracts SAN/CN domains from the peer certificate.
pub struct TlsCertFetcher;

#[async_trait]
impl CertFetcher for TlsCertFetcher {
    async fn fetch(&self, host: &str, context: &CertFetchContext) -> Result<Vec<String>, String> {
        let host = host.trim();
        if host.is_empty() {
            return Err("empty certificate host".to_string());
        }
        let url_host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let url = format!("https://{url_host}/");
        let resp = scoped_http_request(
            "GET",
            &url,
            &[],
            &context.policy,
            context.scope.as_ref(),
            &[],
            context.timeout_ms.max(5_000),
            16 * 1024,
            Some(&context.rate_limiter),
            None,
            false,
        )
        .await?;
        let Some(der) = resp.tls_cert_der.as_deref() else {
            return Err(format!("no TLS certificate returned for {host}"));
        };
        Ok(super::host_collide::extract_certificate_domains(der))
    }
}

/// Options controlling one full collection run.
#[derive(Clone)]
pub struct FullCollectOptions {
    pub targets: Vec<String>,
    pub steps: FullCollectStepFlags,
    pub rate_per_sec: f64,
    pub concurrency: usize,
    pub timeout_ms: u64,
    pub max_candidates: usize,
    pub dns_resolver: Option<SocketAddr>,
    pub crt_base_url: Option<String>,
    pub auto_add_dictionary: bool,
    pub cert_fetcher: Option<Arc<dyn CertFetcher>>,
    pub port_scan_executor: Option<Arc<dyn NaabuExecutor>>,
    /// Task id attached to structured logs (when running as a background task).
    pub task_id: Option<String>,
    /// Shared one-shot flag guarding that the cancelled running step's `task_step_end` log is
    /// emitted exactly once between the registry cancel endpoint and the runner finalizer.
    pub cancel_step_logged: Option<Arc<AtomicBool>>,
}

impl std::fmt::Debug for FullCollectOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FullCollectOptions")
            .field("targets", &self.targets)
            .field("steps", &self.steps)
            .field("rate_per_sec", &self.rate_per_sec)
            .field("concurrency", &self.concurrency)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_candidates", &self.max_candidates)
            .field("dns_resolver", &self.dns_resolver)
            .field("auto_add_dictionary", &self.auto_add_dictionary)
            .finish()
    }
}

impl Default for FullCollectOptions {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            steps: FullCollectStepFlags::default(),
            rate_per_sec: DEFAULT_RATE_LIMIT_PER_SEC,
            concurrency: 4,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_candidates: 300,
            dns_resolver: None,
            crt_base_url: None,
            auto_add_dictionary: true,
            cert_fetcher: None,
            port_scan_executor: None,
            task_id: None,
            cancel_step_logged: None,
        }
    }
}

/// Update pushed to the task registry after every step transition.
#[derive(Debug, Clone)]
pub struct FullCollectUpdate {
    pub steps: Vec<FullCollectStep>,
    pub logs: Vec<Value>,
    pub done: usize,
    pub total: usize,
    pub message: String,
}

pub type FullCollectUpdateFn = Arc<dyn Fn(FullCollectUpdate) + Send + Sync>;

/// Runtime context for [`run_full_collect`].
pub struct FullCollectContext {
    pub assets: Arc<AssetStore>,
    pub policy: BrowserPolicyConfig,
    pub scope: Option<ScopePolicy>,
    pub project_id: String,
    pub session_id: Option<String>,
    pub traffic: Option<Arc<TrafficStore>>,
    pub cancel_flag: Arc<AtomicBool>,
    pub options: FullCollectOptions,
    pub on_update: Option<FullCollectUpdateFn>,
}

/// Final outcome of a full collection run.
#[derive(Debug, Clone, Serialize)]
pub struct FullCollectOutcome {
    pub ok: bool,
    pub cancelled: bool,
    pub steps: Vec<FullCollectStep>,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub cidrs: Vec<String>,
    pub logs: Vec<Value>,
    pub queried_at: u64,
}

#[derive(Debug, Clone, Default)]
struct TargetSet {
    domains: Vec<String>,
    ips: Vec<String>,
    cidrs: Vec<String>,
}

fn parse_cidr_target(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let (addr, prefix) = lower.split_once('/')?;
    let ip: IpAddr = addr.parse().ok()?;
    let prefix_num: u8 = prefix.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (prefix_num <= max).then(|| format!("{ip}/{prefix_num}"))
}

fn classify_targets(raw: &[String]) -> Result<TargetSet, String> {
    let mut set = TargetSet::default();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('/') {
            let cidr = parse_cidr_target(trimmed)
                .ok_or_else(|| format!("invalid CIDR target `{trimmed}`"))?;
            if !set.cidrs.contains(&cidr) {
                set.cidrs.push(cidr);
            }
            continue;
        }
        let bracketless = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        if let Ok(ip) = bracketless.parse::<IpAddr>() {
            let value = ip.to_string();
            if !set.ips.contains(&value) {
                set.ips.push(value);
            }
            continue;
        }
        let domain = normalize_target_domain(trimmed)?;
        if !set.domains.contains(&domain) {
            set.domains.push(domain);
        }
    }
    Ok(set)
}

fn ipv4_cidr_24(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.0/24", o[0], o[1], o[2])
}

fn ipv6_cidr_64(ip: Ipv6Addr) -> String {
    let segs = ip.segments();
    format!(
        "{:x}:{:x}:{:x}:{:x}::/64",
        segs[0], segs[1], segs[2], segs[3]
    )
}

fn aggregate_ip_cidrs(ips: &[String]) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for raw in ips {
        if let Ok(ip) = raw.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    out.insert(ipv4_cidr_24(v4));
                }
                IpAddr::V6(v6) => {
                    out.insert(ipv6_cidr_64(v6));
                }
            }
        }
    }
    out.into_iter().collect()
}

fn root_for_host<'a>(host: &'a str, roots: &'a [String]) -> &'a str {
    for root in roots {
        if host == root || host.ends_with(&format!(".{root}")) {
            return root.as_str();
        }
    }
    roots.first().map(String::as_str).unwrap_or(host)
}

fn push_log(logs: &mut Vec<Value>, step: &str, round: u32, event: &str, detail: Value) {
    if logs.len() >= 4_000 {
        return;
    }
    logs.push(json!({
        "time": now_unix_ms(),
        "step": step,
        "round": round,
        "event": event,
        "detail": detail,
    }));
}

fn step_done_count(steps: &[FullCollectStep]) -> usize {
    steps
        .iter()
        .filter(|s| matches!(s.status.as_str(), "completed" | "failed" | "skipped"))
        .count()
}

fn emit_update(
    ctx: &FullCollectContext,
    steps: &[FullCollectStep],
    logs: &[Value],
    message: &str,
) {
    if let Some(cb) = ctx.on_update.as_ref() {
        cb(FullCollectUpdate {
            steps: steps.to_vec(),
            logs: logs.to_vec(),
            done: step_done_count(steps),
            total: steps.len(),
            message: message.to_string(),
        });
    }
}

fn step_start(
    log_ctx: &crate::logs::LogContext,
    steps: &mut [FullCollectStep],
    idx: usize,
    round: u32,
    logs: &mut Vec<Value>,
) {
    let step = &mut steps[idx];
    step.status = "running".to_string();
    step.started_at = Some(now_unix_ms());
    step.finished_at = None;
    step.error = None;
    step.details = json!({});
    step.round = round;
    let name = step.name.clone();
    let label = step.label.clone();
    let detail = json!({"name": name, "label": label, "round": round});
    crate::logs::log_asset_task_step_start(
        log_ctx,
        &name,
        format!("{label}开始（第 {round} 轮）"),
        detail.clone(),
    );
    push_log(
        logs,
        &name,
        round,
        "step_started",
        detail,
    );
}

#[allow(clippy::too_many_arguments)]
fn step_finish(
    log_ctx: &crate::logs::LogContext,
    steps: &mut [FullCollectStep],
    idx: usize,
    round: u32,
    status: &str,
    result_count: usize,
    error: Option<String>,
    details: Value,
    logs: &mut Vec<Value>,
) {
    let step = &mut steps[idx];
    step.status = status.to_string();
    step.finished_at = Some(now_unix_ms());
    step.result_count = step.result_count.saturating_add(result_count);
    step.error = error.clone();
    step.details = details.clone();
    step.round = round;
    let name = step.name.clone();
    let label = step.label.clone();
    let success = status != "failed";
    let message = match status {
        "failed" => format!(
            "{label}失败{}",
            error
                .as_deref()
                .filter(|e| !e.trim().is_empty())
                .map(|e| format!("：{e}"))
                .unwrap_or_default()
        ),
        "skipped" => format!("{label}已跳过"),
        _ => format!("{label}完成"),
    };
    let detail = json!({
        "name": name,
        "label": label,
        "round": round,
        "status": status,
        "result_count": result_count,
        "error": error,
        "details": details,
    });
    crate::logs::log_asset_task_step_end(log_ctx, &name, success, message, detail.clone());
    push_log(
        logs,
        &name,
        round,
        "step_finished",
        detail,
    );
}

/// Finalize step states after a user cancellation: the step that is currently `running`
/// becomes `cancelled` (with one `task_step_end` log, `success=false`) and every still-`pending`
/// step becomes `skipped`. Idempotent: terminal/completed steps are left untouched, and a
/// shared `cancel_step_logged` flag prevents duplicate logs between the registry cancel
/// endpoint and the background runner.
pub fn finalize_cancelled_steps(
    steps: &mut [FullCollectStep],
    logs: &mut Vec<Value>,
    log_ctx: &crate::logs::LogContext,
    cancel_step_logged: Option<&AtomicBool>,
) -> bool {
    let now = now_unix_ms();
    let mut changed = false;
    let mut running_cancelled: Option<FullCollectStep> = None;
    for step in steps.iter_mut() {
        match step.status.as_str() {
            "running" => {
                step.status = "cancelled".to_string();
                step.finished_at = Some(now);
                step.error = Some("用户取消任务".to_string());
                if let Value::Object(map) = &mut step.details {
                    map.insert("cancelled".to_string(), json!(true));
                    map.insert("reason".to_string(), json!("用户取消"));
                } else {
                    step.details = json!({"cancelled": true, "reason": "用户取消"});
                }
                running_cancelled = Some(step.clone());
                changed = true;
            }
            "pending" => {
                step.status = "skipped".to_string();
                step.finished_at = Some(now);
                step.error = Some("任务已取消".to_string());
                if let Value::Object(map) = &mut step.details {
                    map.insert("reason".to_string(), json!("cancelled"));
                } else {
                    step.details = json!({"reason": "cancelled"});
                }
                changed = true;
            }
            _ => {}
        }
    }
    if let Some(step) = running_cancelled {
        let detail = json!({
            "name": step.name,
            "label": step.label,
            "round": step.round,
            "status": "cancelled",
            "result_count": step.result_count,
            "error": step.error,
            "details": step.details,
            "reason": "用户取消",
        });
        let should_log = cancel_step_logged
            .map(|flag| !flag.swap(true, Ordering::SeqCst))
            .unwrap_or(true);
        if should_log {
            crate::logs::log_asset_task_step_end(
                log_ctx,
                &step.name,
                false,
                format!("{}：用户取消任务", step.label),
                detail.clone(),
            );
        }
        // Always keep the structured task log record (the external log sink is
        // guarded once by the shared flag above).
        push_log(logs, &step.name, step.round, "step_finished", detail);
    }
    changed
}

/// Run the full collection pipeline.
pub async fn run_full_collect(ctx: FullCollectContext) -> Result<FullCollectOutcome, String> {
    let queried_at = now_unix_ms();
    let mut log_ctx = crate::logs::LogContext::new();
    if !ctx.project_id.trim().is_empty() {
        log_ctx = log_ctx.with_project(ctx.project_id.clone());
    }
    if let Some(sid) = ctx.session_id.as_deref() {
        log_ctx = log_ctx.with_session(sid);
    }
    if let Some(tid) = ctx.options.task_id.as_deref() {
        log_ctx = log_ctx.with_task(tid);
    }
    let targets = classify_targets(&ctx.options.targets)?;
    if targets.domains.is_empty() && targets.ips.is_empty() && targets.cidrs.is_empty() {
        return Err("no targets: provide `targets` or configure a project scope".to_string());
    }
    let rate_per_sec = if ctx.options.rate_per_sec.is_finite() && ctx.options.rate_per_sec > 0.0 {
        ctx.options.rate_per_sec
    } else {
        DEFAULT_RATE_LIMIT_PER_SEC
    };
    let timeout_ms = ctx.options.timeout_ms.clamp(200, MAX_COLLECT_TIMEOUT_MS);
    let rate_limiter = Arc::new(RateLimiter::new(rate_per_sec));
    let mut steps = initial_steps();
    let mut logs: Vec<Value> = Vec::new();
    let flags = ctx.options.steps;

    let mut known_domains: Vec<String> = targets.domains.clone();
    let mut known_ips: Vec<String> = targets.ips.clone();
    let mut known_cidrs: Vec<String> = targets.cidrs.clone();
    let mut pending_query_domains: Vec<String> = targets.domains.clone();
    let mut new_domains_for_supplement: Vec<String> = Vec::new();
    let mut supplement_rounds: u32 = 0;
    let mut certificates_seen: BTreeSet<String> = BTreeSet::new();
    let mut open_443_hosts: Vec<String> = Vec::new();
    let mut port_scan_ran = false;
    let mut cancelled = false;

    emit_update(&ctx, &steps, &logs, "一键收集开始");

    let mut pass: u32 = 1;
    loop {
        if ctx.cancel_flag.load(Ordering::SeqCst) {
            cancelled = true;
            break;
        }
        let query_domains = pending_query_domains.clone();
        let mut pass_discovered_domains: Vec<String> = Vec::new();
        let mut pass_new_from_cert: Vec<String> = Vec::new();

        // ---- 1. Source queries ----
        if flags.enabled(0) {
            step_start(&log_ctx, &mut steps, 0, pass, &mut logs);
            emit_update(&ctx, &steps, &logs, "正在查询来源");
            let mut entries_total = 0usize;
            let mut source_errors: Vec<Value> = Vec::new();
            let mut reports: Vec<Value> = Vec::new();
            for domain in &query_domains {
                if ctx.cancel_flag.load(Ordering::SeqCst) {
                    cancelled = true;
                    break;
                }
                let options = DomainCollectOptions {
                    sources: Vec::new(),
                    status_probe: false,
                    whois: false,
                    timeout_ms,
                    rate_per_sec,
                    query_budget: DEFAULT_QUERY_BUDGET,
                    dns_resolver: ctx.options.dns_resolver,
                    crt_base_url: ctx.options.crt_base_url.clone(),
                    auto_add_dictionary: false,
                    extract_dictionary: false,
                    task_id: ctx.options.task_id.clone(),
                    ..Default::default()
                };
                let source_ctx = DomainSourceContext {
                    target_domain: domain.clone(),
                    project_id: Some(ctx.project_id.clone()),
                    session_id: ctx.session_id.clone(),
                    scope: ctx.scope.clone().map(Arc::new),
                    policy: ctx.policy.clone(),
                    traffic: ctx.traffic.clone(),
                    assets: Arc::clone(&ctx.assets),
                    options,
                    rate_limiter: Arc::clone(&rate_limiter),
                    query_budget: Arc::new(std::sync::atomic::AtomicUsize::new(
                        DEFAULT_QUERY_BUDGET,
                    )),
                    cancel_flag: Some(Arc::clone(&ctx.cancel_flag)),
                };
                let collect_outcome = collect_domain_report(&source_ctx).await;
                if ctx.cancel_flag.load(Ordering::SeqCst) {
                    cancelled = true;
                    break;
                }
                match collect_outcome {
                    Ok(report) => {
                        entries_total += report.entries.len();
                        let mut returned_domains: Vec<String> = Vec::new();
                        for entry in &report.entries {
                            if !known_domains.contains(&entry.domain) {
                                known_domains.push(entry.domain.clone());
                            }
                            if !pass_discovered_domains.contains(&entry.domain) {
                                pass_discovered_domains.push(entry.domain.clone());
                            }
                            if !returned_domains.contains(&entry.domain) {
                                returned_domains.push(entry.domain.clone());
                            }
                        }
                        for err in &report.source_errors {
                            source_errors.push(json!({
                                "domain": domain,
                                "source": err.source,
                                "message": err.message,
                            }));
                        }
                        reports.push(json!({
                            "domain": domain,
                            "entries": report.entries.len(),
                            "sources_used": report.sources_used,
                            "sources_skipped": report.sources_skipped,
                            "errors": report.source_errors,
                            "returned_domains": returned_domains.len(),
                        }));
                        push_log(
                            &mut logs,
                            "source_query",
                            pass,
                            "source_query",
                            json!({
                                "domain": domain,
                                "entries": report.entries.len(),
                                "sources_used": report.sources_used,
                                "sources_skipped": report.sources_skipped,
                                "errors": report.source_errors,
                            }),
                        );
                    }
                    Err(err) => {
                        source_errors.push(json!({"domain": domain, "message": err}));
                        push_log(
                            &mut logs,
                            "source_query",
                            pass,
                            "source_failed",
                            json!({"domain": domain, "message": err}),
                        );
                    }
                }
            }
            if cancelled || ctx.cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            let failed = !source_errors.is_empty() && reports.is_empty();
            let error = failed.then(|| {
                source_errors
                    .first()
                    .and_then(|e| e["message"].as_str())
                    .unwrap_or("来源查询失败")
                    .to_string()
            });
            step_finish(&log_ctx, 
                &mut steps,
                0,
                pass,
                if failed { "failed" } else { "completed" },
                entries_total,
                error,
                json!({
                    "domains_queried": query_domains.len(),
                    "entries": entries_total,
                    "reports": reports,
                    "errors": source_errors,
                    "round": pass,
                }),
                &mut logs,
            );
            emit_update(&ctx, &steps, &logs, "来源查询完成");
        } else {
            step_finish(
                &log_ctx,
                &mut steps,
                0,
                pass,
                "skipped",
                0,
                None,
                json!({"reason": "disabled"}),
                &mut logs,
            );
        }
        if ctx.cancel_flag.load(Ordering::SeqCst) {
            cancelled = true;
            break;
        }

        // ---- 2. Dictionary extraction ----
        if flags.enabled(1) {
            if ctx.cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            step_start(&log_ctx, &mut steps, 1, pass, &mut logs);
            emit_update(&ctx, &steps, &logs, "正在提取字典");
            let roots: Vec<String> = targets
                .domains
                .iter()
                .cloned()
                .chain(pass_discovered_domains.iter().cloned())
                .collect();
            let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for domain in &pass_discovered_domains {
                let root = root_for_host(domain, &targets.domains);
                let entry = grouped.entry(root.to_string()).or_default();
                if !entry.contains(domain) {
                    entry.push(domain.clone());
                }
            }
            let mut records: Vec<Value> = Vec::new();
            let mut extracted_words: BTreeSet<String> = BTreeSet::new();
            let mut new_words_total = 0usize;
            let mut extraction_errors: Vec<String> = Vec::new();
            for (root, domains) in &grouped {
                if ctx.cancel_flag.load(Ordering::SeqCst) {
                    cancelled = true;
                    break;
                }
                match super::dictionary::record_extraction(
                    Some(&ctx.project_id),
                    root,
                    domains,
                    "sources",
                    ctx.options.auto_add_dictionary,
                ) {
                    Ok(record) => {
                        new_words_total += record.new_words;
                        for word in &record.words {
                            extracted_words.insert(word.word.clone());
                        }
                        push_log(
                            &mut logs,
                            "dictionary_extraction",
                            pass,
                            "dictionary_extraction",
                            json!({
                                "root_domain": root,
                                "channel": "sources",
                                "domains_processed": record.domains_processed,
                                "new_words": record.new_words,
                                "existing_words": record.existing_words,
                                "words": record.words.iter().take(200).collect::<Vec<_>>(),
                            }),
                        );
                        records.push(json!({
                            "id": record.id,
                            "root_domain": record.root_domain,
                            "domains_processed": record.domains_processed,
                            "new_words": record.new_words,
                            "existing_words": record.existing_words,
                            "words": record.words.iter().map(|w| w.word.clone()).collect::<Vec<_>>(),
                        }));
                    }
                    Err(err) => extraction_errors.push(err),
                }
            }
            let failed = !extraction_errors.is_empty() && records.is_empty() && !grouped.is_empty();
            step_finish(&log_ctx, 
                &mut steps,
                1,
                pass,
                if failed { "failed" } else { "completed" },
                extracted_words.len(),
                failed.then(|| extraction_errors.first().cloned().unwrap_or_default()),
                json!({
                    "domains_processed": pass_discovered_domains.len(),
                    "roots": roots.len(),
                    "new_words": new_words_total,
                    "words": extracted_words.iter().take(500).collect::<Vec<_>>(),
                    "records": records,
                    "errors": extraction_errors,
                    "auto_add_dictionary": ctx.options.auto_add_dictionary,
                }),
                &mut logs,
            );
            emit_update(&ctx, &steps, &logs, "字典提取完成");
        } else {
            step_finish(&log_ctx, 
                &mut steps,
                1,
                pass,
                "skipped",
                0,
                None,
                json!({"reason": "disabled"}),
                &mut logs,
            );
        }

        // ---- 3. Domain brute-force ----
        if flags.enabled(2) {
            if ctx.cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            step_start(&log_ctx, &mut steps, 2, pass, &mut logs);
            emit_update(&ctx, &steps, &logs, "正在进行域名爆破");
            let brute_roots: Vec<String> = if pass == 1 {
                targets.domains.clone()
            } else {
                query_domains.clone()
            };
            let mut discovered_total = 0usize;
            let mut brute_errors: Vec<String> = Vec::new();
            let mut brute_details: Vec<Value> = Vec::new();
            for root in &brute_roots {
                if ctx.cancel_flag.load(Ordering::SeqCst) {
                    cancelled = true;
                    break;
                }
                let brute_options = DomainBruteOptions {
                    words: Vec::new(),
                    sources: Vec::new(),
                    status_probe: false,
                    max_candidates: ctx.options.max_candidates.clamp(1, 5_000),
                    timeout_ms,
                    rate_per_sec,
                    dns_resolver: ctx.options.dns_resolver,
                    wildcard_random_label: None,
                    probe: None,
                    auto_add_dictionary: ctx.options.auto_add_dictionary,
                };
                let brute_outcome = run_domain_brute(
                    root,
                    Some(ctx.project_id.clone()),
                    ctx.session_id.clone(),
                    Arc::clone(&ctx.assets),
                    ctx.policy.clone(),
                    ctx.scope.clone().map(Arc::new),
                    brute_options,
                    Some(Arc::clone(&ctx.cancel_flag)),
                    None,
                )
                .await;
                if ctx.cancel_flag.load(Ordering::SeqCst) {
                    cancelled = true;
                    break;
                }
                match brute_outcome {
                    Ok(result) => {
                        discovered_total += result.discovered.len();
                        for entry in &result.discovered {
                            if !known_domains.contains(&entry.domain) {
                                known_domains.push(entry.domain.clone());
                            }
                            if !pass_discovered_domains.contains(&entry.domain) {
                                pass_discovered_domains.push(entry.domain.clone());
                            }
                        }
                        push_log(
                            &mut logs,
                            "domain_brute",
                            pass,
                            "domain_brute",
                            json!({
                                "domain": root,
                                "candidates_generated": result.candidates_generated,
                                "resolved_count": result.resolved_count,
                                "discovered_count": result.discovered_count,
                                "warnings": result.warnings,
                            }),
                        );
                        brute_details.push(json!({
                            "domain": root,
                            "candidates_generated": result.candidates_generated,
                            "resolved_count": result.resolved_count,
                            "discovered_count": result.discovered_count,
                            "discovered": result.discovered.iter().map(|d| d.domain.clone()).collect::<Vec<_>>(),
                            "warnings": result.warnings,
                        }));
                    }
                    Err(err) => {
                        brute_errors.push(format!("{root}: {err}"));
                        push_log(
                            &mut logs,
                            "domain_brute",
                            pass,
                            "step_error",
                            json!({"domain": root, "message": err}),
                        );
                    }
                }
            }
            if cancelled || ctx.cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            let failed = !brute_errors.is_empty() && brute_details.is_empty();
            step_finish(&log_ctx, 
                &mut steps,
                2,
                pass,
                if failed { "failed" } else { "completed" },
                discovered_total,
                failed.then(|| brute_errors.first().cloned().unwrap_or_default()),
                json!({"results": brute_details, "errors": brute_errors, "round": pass}),
                &mut logs,
            );
            emit_update(&ctx, &steps, &logs, "域名爆破完成");
        } else {
            step_finish(&log_ctx, 
                &mut steps,
                2,
                pass,
                "skipped",
                0,
                None,
                json!({"reason": "disabled"}),
                &mut logs,
            );
        }

        // ---- 4. Address resolution ----
        if flags.enabled(3) {
            if ctx.cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            step_start(&log_ctx, &mut steps, 3, pass, &mut logs);
            emit_update(&ctx, &steps, &logs, "正在解析地址");
            let (resolver, resolver_error) = match resolver_for_options_checked(
                ctx.options.dns_resolver,
                &ctx.policy,
            ) {
                Ok(resolver) => (resolver, None),
                Err(err) => (None, Some(err)),
            };
            let lookup_timeout = Duration::from_millis(timeout_ms.max(500));
            let domains_to_resolve: Vec<String> = {
                let mut list: Vec<String> = known_domains.clone();
                list.sort();
                list.dedup();
                list
            };
            let mut resolved_now: Vec<String> = Vec::new();
            let mut resolution_errors: Vec<Value> = Vec::new();
            if let Some(err) = resolver_error {
                resolution_errors.push(json!({"domain": "<resolver>", "message": err}));
            } else {
                for domain in &domains_to_resolve {
                    if ctx.cancel_flag.load(Ordering::SeqCst) {
                        cancelled = true;
                        break;
                    }
                    let ips_result = if let Some(server) = resolver {
                        resolve_ips_via_cancellable(
                            server,
                            domain,
                            lookup_timeout,
                            Arc::clone(&rate_limiter),
                            Some(&ctx.cancel_flag),
                        )
                        .await
                    } else {
                        match cancel::race(
                            Some(&ctx.cancel_flag),
                            tokio::net::lookup_host((domain.as_str(), 0)),
                        )
                        .await
                        {
                            Ok(Ok(addrs)) => Ok(addrs
                                .map(|addr| addr.ip().to_string())
                                .collect::<Vec<_>>()),
                            Ok(Err(err)) => Err(err.to_string()),
                            Err(_) => Err(cancel::CANCELLED.to_string()),
                        }
                    };
                    if ctx.cancel_flag.load(Ordering::SeqCst)
                        || matches!(&ips_result, Err(err) if cancel::is_cancel_error(err))
                    {
                        cancelled = true;
                        break;
                    }
                    match ips_result {
                        Ok(ips) => {
                            for ip in ips {
                                if !known_ips.contains(&ip) {
                                    known_ips.push(ip.clone());
                                }
                                if !resolved_now.contains(&ip) {
                                    resolved_now.push(ip);
                                }
                            }
                        }
                        Err(err) => resolution_errors.push(json!({"domain": domain, "message": err})),
                    }
                }
            }
            if cancelled || ctx.cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            for ip in targets.ips.iter().chain(known_ips.iter()) {
                if !resolved_now.contains(ip) && known_ips.contains(ip) {
                    resolved_now.push(ip.clone());
                }
            }
            known_cidrs.extend(aggregate_ip_cidrs(&known_ips));
            known_cidrs.sort();
            known_cidrs.dedup();
            let now = now_unix_ms();
            let mut written = 0usize;
            for ip in &resolved_now {
                if ctx.cancel_flag.load(Ordering::SeqCst) {
                    cancelled = true;
                    break;
                }
                let mut attrs = serde_json::Map::new();
                attrs.insert("resolved_by".to_string(), json!("full_collect"));
                address_policy::mark_internal_ip_attribute(&mut attrs, ip);
                let draft = AssetDraft::new(
                    AssetKind::Ip,
                    ip.clone(),
                    AssetSourceRecord::new(
                        AssetSource::Dns,
                        Some("full_collect".to_string()),
                        "address resolved by full collection",
                    ),
                )
                .with_owner(Some(ctx.project_id.clone()), ctx.session_id.clone())
                .with_attributes(attrs)
                .with_seen_at(now);
                if ctx.assets.upsert(draft).is_some() {
                    written += 1;
                }
            }
            let resolution_failed =
                !resolution_errors.is_empty() && resolved_now.is_empty() && domains_to_resolve.is_empty() == false;
            step_finish(&log_ctx, 
                &mut steps,
                3,
                pass,
                if resolution_failed { "failed" } else { "completed" },
                resolved_now.len(),
                resolution_failed.then(|| {
                    resolution_errors
                        .first()
                        .and_then(|e| e["message"].as_str())
                        .unwrap_or("地址解析失败")
                        .to_string()
                }),
                json!({
                    "domains": domains_to_resolve.len(),
                    "ips": resolved_now,
                    "all_ips": known_ips,
                    "cidrs": known_cidrs,
                    "assets_written": written,
                    "errors": resolution_errors,
                }),
                &mut logs,
            );
            emit_update(&ctx, &steps, &logs, "地址解析完成");
        } else {
            step_finish(&log_ctx, 
                &mut steps,
                3,
                pass,
                "skipped",
                0,
                None,
                json!({"reason": "disabled"}),
                &mut logs,
            );
        }

        // ---- 5. Port scan ----
        if flags.enabled(4) {
            if ctx.cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            step_start(&log_ctx, &mut steps, 4, pass, &mut logs);
            emit_update(&ctx, &steps, &logs, "正在进行端口扫描");
            if !cfg!(target_os = "linux") {
                step_finish(&log_ctx, 
                    &mut steps,
                    4,
                    pass,
                    "skipped",
                    0,
                    Some("端口扫描仅在 WSL/Linux 上运行".to_string()),
                    json!({"reason": "unsupported_os"}),
                    &mut logs,
                );
            } else {
                let mut scan_targets: Vec<String> = known_ips.clone();
                for domain in targets.domains.iter().chain(query_domains.iter()) {
                    if !scan_targets.contains(domain) {
                        scan_targets.push(domain.clone());
                    }
                }
                if scan_targets.is_empty() {
                    step_finish(&log_ctx, 
                        &mut steps,
                        4,
                        pass,
                        "skipped",
                        0,
                        None,
                        json!({"reason": "no_targets"}),
                        &mut logs,
                    );
                } else {
                    let executor: Arc<dyn NaabuExecutor> = ctx
                        .options
                        .port_scan_executor
                        .clone()
                        .unwrap_or_else(|| Arc::new(SystemNaabu::new()));
                    let options = PortScanOptions {
                        targets: scan_targets,
                        ports: None,
                        mode: PortScanMode::Verify,
                        verify_out_of_scope: false,
                        max_hosts: 200,
                        rate_per_sec,
                        project_id: Some(ctx.project_id.clone()),
                        session_id: ctx.session_id.clone(),
                        scope: ctx.scope.clone(),
                        policy: ctx.policy.clone(),
                        cancel_flag: Some(Arc::clone(&ctx.cancel_flag)),
                        progress: None,
                    };
                    port_scan_ran = true;
                    let port_outcome = run_port_scan(&ctx.assets, executor.as_ref(), &options).await;
                    if ctx.cancel_flag.load(Ordering::SeqCst) {
                        cancelled = true;
                        break;
                    }
                    match port_outcome {
                        Ok(summary) => {
                            let mut open_ports: Vec<Value> = Vec::new();
                            for port in &summary.open_ports {
                                let addr = port.ip.trim().to_string();
                                if port.port == 443 && !addr.is_empty() && !open_443_hosts.contains(&addr) {
                                    open_443_hosts.push(addr.clone());
                                }
                                open_ports.push(json!({
                                    "address": addr,
                                    "port": port.port,
                                }));
                            }
                            push_log(
                                &mut logs,
                                "port_scan",
                                pass,
                                "port_scan",
                                json!({
                                    "verified": summary.verified,
                                    "open": summary.open,
                                    "closed": summary.closed,
                                    "unverified": summary.unverified,
                                    "open_ports": open_ports.iter().take(200).collect::<Vec<_>>(),
                                }),
                            );
                            step_finish(&log_ctx, 
                                &mut steps,
                                4,
                                pass,
                                "completed",
                                summary.open_ports.len(),
                                None,
                                json!({
                                    "verified": summary.verified,
                                    "open": summary.open,
                                    "closed": summary.closed,
                                    "unverified": summary.unverified,
                                    "open_ports": open_ports.iter().take(300).collect::<Vec<_>>(),
                                    "unverified_addresses": summary.unverified_addresses.iter().take(100).collect::<Vec<_>>(),
                                    "messages": summary.messages,
                                }),
                                &mut logs,
                            );
                        }
                        Err(err) => {
                            let message = err.to_string();
                            push_log(
                                &mut logs,
                                "port_scan",
                                pass,
                                "step_error",
                                json!({"message": message}),
                            );
                            step_finish(&log_ctx, 
                                &mut steps,
                                4,
                                pass,
                                "failed",
                                0,
                                Some(message),
                                json!({}),
                                &mut logs,
                            );
                        }
                    }
                }
            }
            emit_update(&ctx, &steps, &logs, "端口扫描完成");
        } else {
            step_finish(&log_ctx, 
                &mut steps,
                4,
                pass,
                "skipped",
                0,
                None,
                json!({"reason": "disabled"}),
                &mut logs,
            );
        }

        // ---- 6. Certificate query ----
        if flags.enabled(5) {
            if ctx.cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            step_start(&log_ctx, &mut steps, 5, pass, &mut logs);
            emit_update(&ctx, &steps, &logs, "正在查询证书");
            let mut cert_hosts: Vec<String> = open_443_hosts.clone();
            if cert_hosts.is_empty() && !port_scan_ran {
                for host in known_ips.iter().chain(targets.domains.iter()) {
                    if !cert_hosts.contains(host) {
                        cert_hosts.push(host.clone());
                    }
                }
            }
            cert_hosts.retain(|host| {
                host.parse::<IpAddr>()
                    .map(|_| address_policy::policy_allows_ip(&ctx.policy, host))
                    .unwrap_or(true)
            });
            let fetcher: Arc<dyn CertFetcher> = ctx
                .options
                .cert_fetcher
                .clone()
                .unwrap_or_else(|| Arc::new(TlsCertFetcher));
            let fetch_ctx = CertFetchContext {
                policy: ctx.policy.clone(),
                scope: ctx.scope.clone(),
                timeout_ms: timeout_ms.max(5_000),
                rate_limiter: Arc::clone(&rate_limiter),
            };
            let mut cert_errors: Vec<Value> = Vec::new();
            let mut success_hosts = 0usize;
            let mut host_details: Vec<Value> = Vec::new();
            for host in &cert_hosts {
                if ctx.cancel_flag.load(Ordering::SeqCst) {
                    cancelled = true;
                    break;
                }
                let fetched = cancel::race(Some(&ctx.cancel_flag), fetcher.fetch(host, &fetch_ctx)).await;
                let fetched = match fetched {
                    Ok(result) => result,
                    Err(_) => {
                        cancelled = true;
                        break;
                    }
                };
                match fetched {
                    Ok(names) => {
                        success_hosts += 1;
                        let mut new_names: Vec<String> = Vec::new();
                        for raw in names {
                            let name = raw
                                .trim()
                                .trim_start_matches("*.")
                                .trim_end_matches('.')
                                .to_ascii_lowercase();
                            if name.is_empty() || !super::domain::valid_hostname(&name) {
                                continue;
                            }
                            certificates_seen.insert(name.clone());
                            if !known_domains.contains(&name) {
                                known_domains.push(name.clone());
                                pass_new_from_cert.push(name.clone());
                                new_domains_for_supplement.push(name.clone());
                                new_names.push(name);
                            }
                        }
                        push_log(
                            &mut logs,
                            "certificate_query",
                            pass,
                            "certificate_query",
                            json!({"host": host, "new_domains": new_names}),
                        );
                        host_details.push(json!({"host": host, "new_domains": new_names}));
                    }
                    Err(err) => {
                        cert_errors.push(json!({"host": host, "message": err}));
                        push_log(
                            &mut logs,
                            "certificate_query",
                            pass,
                            "source_failed",
                            json!({"host": host, "message": err}),
                        );
                    }
                }
            }
            if cancelled || ctx.cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            for domain in &pass_new_from_cert {
                if !pass_discovered_domains.contains(domain) {
                    pass_discovered_domains.push(domain.clone());
                }
            }
            let failed = success_hosts == 0 && !cert_errors.is_empty() && !cert_hosts.is_empty();
            let error = failed.then(|| {
                cert_errors
                    .first()
                    .and_then(|e| e["message"].as_str())
                    .unwrap_or("证书查询失败")
                    .to_string()
            });
            step_finish(&log_ctx, 
                &mut steps,
                5,
                pass,
                if failed { "failed" } else { "completed" },
                pass_new_from_cert.len(),
                error,
                json!({
                    "hosts_queried": cert_hosts.len(),
                    "new_domains": pass_new_from_cert,
                    "hosts": host_details,
                    "errors": cert_errors,
                    "supplement_round": pass,
                }),
                &mut logs,
            );
            emit_update(&ctx, &steps, &logs, "证书查询完成");
        } else {
            step_finish(&log_ctx, 
                &mut steps,
                5,
                pass,
                "skipped",
                0,
                None,
                json!({"reason": "disabled"}),
                &mut logs,
            );
        }

        // Supplement loop: when certificate queries found new domains and we have not exceeded
        // the two supplement rounds, go back to step 1 for the new domains.
        let new_for_next_round: Vec<String> = {
            let mut list = pass_new_from_cert.clone();
            list.retain(|d| !targets.domains.contains(d));
            list.sort();
            list.dedup();
            list
        };
        let _ = &new_domains_for_supplement;
        if !cancelled
            && !new_for_next_round.is_empty()
            && supplement_rounds < MAX_SUPPLEMENT_ROUNDS
        {
            supplement_rounds += 1;
            pass += 1;
            pending_query_domains = new_for_next_round;
            continue;
        }
        if supplement_rounds >= MAX_SUPPLEMENT_ROUNDS && !new_for_next_round.is_empty() {
            push_log(
                &mut logs,
                "certificate_query",
                pass,
                "supplement_limit_reached",
                json!({"max_rounds": MAX_SUPPLEMENT_ROUNDS}),
            );
        }
        break;
    }

    // ---- 7. JS endpoint extraction ----
    if cancelled {
        // step states finalized below
    } else if flags.enabled(6) {
        step_start(&log_ctx, &mut steps, 6, pass, &mut logs);
        emit_update(&ctx, &steps, &logs, "正在提取 JS 接口");
        let now = now_unix_ms();
        let mut endpoints: BTreeSet<String> = BTreeSet::new();
        let (existing, _) = ctx.assets.list(&AssetFilter {
            kind: Some(AssetKind::Endpoint),
            project_id: Some(ctx.project_id.clone()),
            limit: usize::MAX / 2,
            ..Default::default()
        });
        for node in existing {
            endpoints.insert(node.value.clone());
        }
        if let Some(traffic) = ctx.traffic.as_ref() {
            let summaries = traffic.query(&crate::traffic::TrafficFilter {
                project_id: Some(ctx.project_id.clone()),
                session_id: ctx.session_id.clone(),
                limit: 2_000,
                ..Default::default()
            });
            for summary in summaries {
                let url = summary.url.trim();
                if url.is_empty() {
                    continue;
                }
                let is_js = summary
                    .mime
                    .as_deref()
                    .is_some_and(|m| m.to_ascii_lowercase().contains("javascript"))
                    || summary
                        .resource_type
                        .as_deref()
                        .is_some_and(|r| r.eq_ignore_ascii_case("script"));
                if is_js || summary.path.contains("/api") || summary.url.contains("/api") {
                    endpoints.insert(url.to_string());
                }
            }
        }
        let mut written = 0usize;
        for endpoint in &endpoints {
            if ctx.cancel_flag.load(Ordering::SeqCst) {
                cancelled = true;
                break;
            }
            let draft = AssetDraft::new(
                AssetKind::Endpoint,
                endpoint.clone(),
                AssetSourceRecord::new(
                    AssetSource::JsAnalysis,
                    Some("full_collect".to_string()),
                    "JS endpoint extracted by full collection",
                ),
            )
            .with_owner(Some(ctx.project_id.clone()), ctx.session_id.clone())
            .with_attribute("extracted_by", json!("full_collect"))
            .with_seen_at(now);
            if ctx.assets.upsert(draft).is_some() {
                written += 1;
            }
        }
        push_log(
            &mut logs,
            "js_endpoint_extraction",
            pass,
            "js_endpoint_extraction",
            json!({"endpoints": endpoints.iter().take(500).collect::<Vec<_>>(), "written": written}),
        );
        step_finish(&log_ctx, 
            &mut steps,
            6,
            pass,
            "completed",
            endpoints.len(),
            None,
            json!({
                "endpoints": endpoints.iter().take(500).collect::<Vec<_>>(),
                "assets_written": written,
            }),
            &mut logs,
        );
        emit_update(&ctx, &steps, &logs, "JS 接口提取完成");
    } else {
        step_finish(&log_ctx, 
            &mut steps,
            6,
            pass,
            "skipped",
            0,
            None,
            json!({"reason": "disabled"}),
            &mut logs,
        );
    }

    if cancelled {
        finalize_cancelled_steps(
            &mut steps,
            &mut logs,
            &log_ctx,
            ctx.options.cancel_step_logged.as_deref(),
        );
    }
    let failed_steps = steps.iter().filter(|s| s.status == "failed").count();
    emit_update(
        &ctx,
        &steps,
        &logs,
        if cancelled {
            "一键收集已取消"
        } else if failed_steps > 0 {
            "一键收集完成（部分步骤失败）"
        } else {
            "一键收集完成"
        },
    );
    Ok(FullCollectOutcome {
        ok: !cancelled,
        cancelled,
        steps,
        domains: known_domains,
        ips: known_ips,
        cidrs: known_cidrs,
        logs,
        queried_at,
    })
}

/// Validate target entries (domains, single IPs or CIDRs) for a full collection request.
pub fn validate_full_collect_targets(raw: &[String]) -> Result<(), String> {
    classify_targets(raw).map(|_| ())
}

/// Default project-scope targets helper: domains (without leading `*.`), single IPs, CIDRs.
pub fn targets_from_scope(scope: Option<&ScopePolicy>) -> Vec<String> {
    let Some(scope) = scope else { return Vec::new() };
    let mut out = Vec::new();
    for raw in &scope.domains {
        let trimmed = raw
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        // URL origins are reduced to their hostname.
        let host = if trimmed.contains("://") {
            url::Url::parse(&trimmed)
                .ok()
                .and_then(|url| url.host_str().map(str::to_string))
                .unwrap_or_default()
        } else {
            trimmed
        };
        if !host.is_empty() && !out.contains(&host) {
            out.push(host);
        }
    }
    for ip in scope.ips.iter().chain(scope.cidrs.iter()) {
        let trimmed = ip.trim();
        if !trimmed.is_empty() && !out.contains(&trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Seconds elapsed helper for structured logs (reserved for log integration).
pub fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::dictionary::DictionaryStore;
    use crate::assets::port_scan::{NaabuError, NaabuOutput, NaabuRequest, NaabuScanKind};
    use std::sync::Mutex as StdMutex;

    struct StaticSource {
        id: String,
        domains: Vec<String>,
    }

    #[async_trait]
    impl crate::assets::DomainSource for StaticSource {
        fn id(&self) -> &str {
            &self.id
        }
        async fn collect(
            &self,
            ctx: &DomainSourceContext,
        ) -> Result<Vec<super::super::domain::DomainCandidate>, String> {
            Ok(self
                .domains
                .iter()
                .map(|d| {
                    let mut cand = super::super::domain::DomainCandidate::new(
                        d.clone(),
                        AssetSource::MappingPlatform,
                    );
                    cand.resolved_ips = vec!["10.0.0.5".to_string()];
                    let _ = ctx;
                    cand
                })
                .collect())
        }
    }

    struct FakeNaabu {
        calls: StdMutex<usize>,
    }

    #[async_trait]
    impl NaabuExecutor for FakeNaabu {
        async fn run(&self, request: NaabuRequest) -> Result<NaabuOutput, NaabuError> {
            *self.calls.lock().unwrap() += 1;
            let stdout = match request.kind {
                NaabuScanKind::Active => "{\"ip\":\"10.0.0.5\",\"port\":443}\n".to_string(),
                NaabuScanKind::Passive => String::new(),
            };
            Ok(NaabuOutput { stdout, stderr: String::new() })
        }
    }

    struct FakeCert {
        calls: StdMutex<usize>,
        responses: Vec<Vec<String>>,
    }

    #[async_trait]
    impl CertFetcher for FakeCert {
        async fn fetch(&self, _host: &str, _ctx: &CertFetchContext) -> Result<Vec<String>, String> {
            let mut n = self.calls.lock().unwrap();
            let idx = (*n).min(self.responses.len().saturating_sub(1));
            *n += 1;
            Ok(self.responses.get(idx).cloned().unwrap_or_default())
        }
    }

    async fn start_empty_dns() -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else { break };
                if n < 12 {
                    continue;
                }
                let mut idx = 12usize;
                while idx < n && buf[idx] != 0 {
                    idx += 1 + buf[idx] as usize;
                }
                if idx >= n || idx + 5 > n {
                    continue;
                }
                let qend = idx + 5;
                let mut response = Vec::with_capacity(qend);
                response.extend_from_slice(&buf[..2]);
                response.extend_from_slice(&[0x81, 0x80]);
                response.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
                response.extend_from_slice(&buf[12..qend]);
                let _ = socket.send_to(&response, peer).await;
            }
        });
        addr
    }

    async fn start_empty_http() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback(|| async { ("[]").to_string() });
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn full_collect_runs_steps_in_order_and_stops_supplement_after_two_rounds() {
        let mut sources_guard = crate::assets::test_support::DomainSourceTestGuard::new().await;
        let _home = crate::config::test_support::IsolatedOxsyHome::new("full-collect-order").await;
        let source_id = format!("full-fake-{}", uuid::Uuid::new_v4().simple());
        sources_guard.register(Arc::new(StaticSource {
            id: source_id.clone(),
            domains: vec!["api.example.test".into()],
        }));
        let dns = start_empty_dns().await;
        let (ct_addr, ct_handle) = start_empty_http().await;
        let assets = Arc::new(AssetStore::new(super::super::AssetStoreConfig::default()));
        let fake_cert = Arc::new(FakeCert {
            calls: StdMutex::new(0),
            responses: vec![
                vec!["round2.example.test".into()],
                vec!["round3.example.test".into()],
                vec!["round4.example.test".into()],
            ],
        });
        let fake_naabu = Arc::new(FakeNaabu { calls: StdMutex::new(0) });
        let ctx = FullCollectContext {
            assets: Arc::clone(&assets),
            policy: BrowserPolicyConfig { block_private: false, ..Default::default() },
            scope: None,
            project_id: "proj-full".into(),
            session_id: None,
            traffic: None,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            options: FullCollectOptions {
                targets: vec!["example.test".into(), "10.0.0.5".into()],
                steps: FullCollectStepFlags::default(),
                rate_per_sec: 10_000.0,
                concurrency: 1,
                timeout_ms: 2_000,
                max_candidates: 20,
                dns_resolver: Some(dns),
                crt_base_url: Some(format!("http://127.0.0.1:{}", ct_addr.port())),
                auto_add_dictionary: true,
                cert_fetcher: Some(fake_cert.clone()),
                port_scan_executor: Some(fake_naabu.clone()),
                task_id: None,
                cancel_step_logged: None,
            },
            on_update: None,
        };
        let outcome = run_full_collect(ctx).await.expect("full collect");
        ct_handle.abort();
        sources_guard.unregister(&source_id);
        assert!(outcome.ok && !outcome.cancelled);
        assert_eq!(outcome.steps.len(), 7);
        let names: Vec<&str> = outcome.steps.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, FULL_COLLECT_STEP_NAMES.to_vec());
        // Initial + at most two supplement rounds => certificate queried at most 3 times.
        assert_eq!(*fake_cert.calls.lock().unwrap(), 3);
        let cert_step = &outcome.steps[5];
        assert_eq!(cert_step.status, "completed", "{cert_step:?}");
        assert!(cert_step.result_count >= 3, "{cert_step:?}");
        assert!(outcome.domains.contains(&"round3.example.test".to_string()), "{:?}", outcome.domains);
        // Dictionary extraction step produced words from api.example.test.
        let dict = DictionaryStore::open_default();
        assert!(dict.project_map("proj-full").is_some_and(|m| m.contains_key("api")));
        let _ = &fake_naabu;
    }

    #[tokio::test]
    async fn full_collect_failure_in_one_step_continues_later_steps() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("full-collect-fail").await;
        let assets = Arc::new(AssetStore::new(super::super::AssetStoreConfig::default()));
        let ctx = FullCollectContext {
            assets,
            policy: BrowserPolicyConfig { block_private: false, ..Default::default() },
            scope: None,
            project_id: "proj-fail".into(),
            session_id: None,
            traffic: None,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            options: FullCollectOptions {
                targets: vec!["10.0.0.5".into()],
                steps: FullCollectStepFlags {
                    sources: false,
                    dictionary: false,
                    brute: false,
                    resolve: false,
                    port_scan: true,
                    certificate: false,
                    js: true,
                },
                rate_per_sec: 10_000.0,
                concurrency: 1,
                timeout_ms: 1_000,
                max_candidates: 10,
                dns_resolver: None,
                crt_base_url: None,
                auto_add_dictionary: false,
                cert_fetcher: None,
                port_scan_executor: Some(Arc::new(FailingNaabu)),
                task_id: None,
                cancel_step_logged: None,
            },
            on_update: None,
        };
        let outcome = run_full_collect(ctx).await.unwrap();
        assert!(outcome.ok);
        assert_eq!(outcome.steps[0].status, "skipped");
        assert_eq!(outcome.steps[4].status, "failed", "{:?}", outcome.steps);
        assert_eq!(outcome.steps[6].status, "completed", "{:?}", outcome.steps);
    }

    struct FailingNaabu;

    #[async_trait]
    impl NaabuExecutor for FailingNaabu {
        async fn run(&self, _request: NaabuRequest) -> Result<NaabuOutput, NaabuError> {
            Err(NaabuError::NotInstalled { hint: "no naabu".into() })
        }
    }

    struct SlowCert {
        calls: StdMutex<usize>,
    }

    #[async_trait]
    impl CertFetcher for SlowCert {
        async fn fetch(&self, _host: &str, _context: &CertFetchContext) -> Result<Vec<String>, String> {
            *self.calls.lock().unwrap() += 1;
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(vec!["late.example.test".into()])
        }
    }

    #[tokio::test]
    async fn cancel_aborts_inflight_certificate_fetch_and_writes_nothing() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("full-collect-cancel-slow").await;
        let assets = Arc::new(AssetStore::new(super::super::AssetStoreConfig::default()));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let slow = Arc::new(SlowCert { calls: StdMutex::new(0) });
        let ctx = FullCollectContext {
            assets: Arc::clone(&assets),
            policy: BrowserPolicyConfig { block_private: false, ..Default::default() },
            scope: None,
            project_id: "proj-cancel".into(),
            session_id: None,
            traffic: None,
            cancel_flag: Arc::clone(&cancel_flag),
            options: FullCollectOptions {
                targets: vec!["example.test".into()],
                steps: FullCollectStepFlags {
                    sources: false,
                    dictionary: false,
                    brute: false,
                    resolve: false,
                    port_scan: false,
                    certificate: true,
                    js: false,
                },
                rate_per_sec: 10_000.0,
                concurrency: 1,
                timeout_ms: 5_000,
                max_candidates: 10,
                dns_resolver: None,
                crt_base_url: None,
                auto_add_dictionary: false,
                cert_fetcher: Some(slow.clone()),
                port_scan_executor: None,
                task_id: None,
                cancel_step_logged: None,
            },
            on_update: None,
        };
        let trigger = Arc::clone(&cancel_flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            trigger.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let outcome = run_full_collect(ctx).await.unwrap();
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_millis(1500), "cancel should abort slow cert fetch: {elapsed:?}");
        assert!(outcome.cancelled && !outcome.ok);
        let (_, total) = assets.list(&AssetFilter {
            project_id: Some("proj-cancel".into()),
            limit: 20,
            ..Default::default()
        });
        assert_eq!(total, 0, "no assets written after cancel");
    }
}
