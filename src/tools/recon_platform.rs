//! `recon_platform` tool: control the 0xSY Recon asset-discovery platform from an Agent.
//!
//! The tool talks to the configured `recon_base_url` (a 0xSY Recon service, not a target URL)
//! and exposes its project/scope/task/asset/site APIs: list Recon projects, inspect a
//! project's scope, dispatch collection tasks (`domain_brute`, `space_search`, `ip_range`,
//! `port_scan`, `js_extract`), wait for / cancel tasks, and fetch assets / summaries / sites.
//! The Recon service itself enforces its project scope hard gate for every active task.

use crate::recon::{HttpReconClient, ReconClient, ReconClientError};
use crate::scope::ScopePolicy;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub const RECON_PLATFORM_TOOL_NAME: &str = "recon_platform";

const TASK_KINDS: [&str; 5] = [
    "domain_brute",
    "space_search",
    "ip_range",
    "port_scan",
    "js_extract",
];
const TERMINAL_STATUSES: [&str; 3] = ["completed", "failed", "cancelled"];

const DESCRIPTION: &str = "Connect to the 0xSY Recon asset-discovery platform (configured `recon_base_url`, default http://127.0.0.1:18090) to dispatch collection tasks and fetch their data. Use this instead of crawling targets by hand when you need large-scale asset discovery: subdomain brute force, cyberspace search (FOFA/Quake/Yingtu/Shodan), IP-range discovery, port scanning, or JS extraction. Actions: `list_projects` (list Recon projects with scope), `project_scope` (Recon project scope + asset counts), `dispatch_task` (create a task: project_id + kind + params), `list_tasks`, `get_task`, `wait_task` (poll until terminal or wait_seconds timeout, max 120s), `cancel_task`, `list_assets` (paged assets; filters project_id/task_id/kind/q), `asset_summary` (counts by kind + sites_total), `list_sites` (paged aggregated sites). All active Recon tasks are gated by the Recon project's own authorized Scope; never use this tool to scan targets outside the authorized project scope. This tool accesses the Recon platform service, not target URLs.";

/// `recon_platform` tool. Production instances read `recon_base_url` from the effective config
/// and use the SSRF-hardened `HttpReconClient`; tests inject a fake client + base URL.
#[derive(Clone)]
pub struct ReconPlatformTool {
    client: Option<Arc<dyn ReconClient>>,
    base_url: Option<String>,
}

impl Default for ReconPlatformTool {
    fn default() -> Self {
        Self::new()
    }
}

impl ReconPlatformTool {
    pub fn new() -> Self {
        Self { client: None, base_url: None }
    }

    /// Test/deployment seam: use an explicit Recon client and base URL.
    pub fn with_client(client: Arc<dyn ReconClient>, base_url: impl Into<String>) -> Self {
        Self { client: Some(client), base_url: Some(base_url.into()) }
    }

    fn client(&self) -> Result<Arc<dyn ReconClient>, String> {
        if let Some(client) = &self.client {
            return Ok(Arc::clone(client));
        }
        static CLIENT: OnceLock<Result<HttpReconClient, String>> = OnceLock::new();
        match CLIENT.get_or_init(HttpReconClient::new) {
            Ok(client) => Ok(Arc::new(client.clone())),
            Err(err) => Err(format!("failed to initialize Recon HTTP client: {err}")),
        }
    }

    fn base_url(&self, ctx: &ToolContext) -> Result<String, String> {
        if let Some(base) = &self.base_url {
            return crate::config::normalize_recon_base_url(base);
        }
        let cfg = crate::config::Config::load(&ctx.cwd).unwrap_or_default();
        crate::config::normalize_recon_base_url(&cfg.recon_base_url)
    }
}

fn required_action(input: &Value) -> Result<&str, String> {
    input
        .get("action")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "`action` is required".to_string())
}

fn action_is_known(action: &str) -> bool {
    matches!(
        action,
        "list_projects"
            | "project_scope"
            | "dispatch_task"
            | "list_tasks"
            | "get_task"
            | "wait_task"
            | "cancel_task"
            | "list_assets"
            | "asset_summary"
            | "list_sites"
    )
}

fn validate_identifier(raw: &str, label: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(format!("`{label}` must not be empty"));
    }
    if value.len() > 200 {
        return Err(format!("`{label}` is too long (max 200 characters)"));
    }
    if value.contains("..")
        || !value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return Err(format!("`{label}` contains invalid characters"));
    }
    Ok(value.to_string())
}

fn required_id(input: &Value, key: &str) -> Result<String, String> {
    let raw = input
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("`{key}` is required and must be a string"))?;
    validate_identifier(raw, key)
}

fn optional_id(input: &Value, key: &str) -> Result<Option<String>, String> {
    match input.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) if raw.trim().is_empty() => Ok(None),
        Some(Value::String(raw)) => validate_identifier(raw, key).map(Some),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn optional_string(input: &Value, key: &str) -> Result<Option<String>, String> {
    match input.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn parse_non_negative(input: &Value, key: &str, default: usize, max: usize) -> Result<usize, String> {
    match input.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => {
            let Some(n) = value.as_u64() else {
                return Err(format!("`{key}` must be a non-negative integer"));
            };
            let n = n as usize;
            if n > max {
                return Err(format!("`{key}` must be between 0 and {max}"));
            }
            Ok(n)
        }
    }
}

fn parse_count(input: &Value, key: &str, default: usize, max: usize) -> Result<usize, String> {
    match input.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => {
            let Some(n) = value.as_u64() else {
                return Err(format!("`{key}` must be a positive integer"));
            };
            let n = n as usize;
            if n == 0 || n > max {
                return Err(format!("`{key}` must be between 1 and {max}"));
            }
            Ok(n)
        }
    }
}

fn validate_task_kind(raw: &str) -> Result<String, String> {
    let kind = raw.trim();
    if !TASK_KINDS.contains(&kind) {
        return Err(format!(
            "`kind` must be one of: {}",
            TASK_KINDS.join(", ")
        ));
    }
    Ok(kind.to_string())
}

fn map_recon_error(err: ReconClientError) -> String {
    match err {
        ReconClientError::HttpStatus(400) => {
            "Recon rejected the request (HTTP 400); check the project scope and task parameters (targets must be inside the authorized scope)".to_string()
        }
        ReconClientError::HttpStatus(404) => {
            "Recon resource not found (HTTP 404); check project_id / task_id".to_string()
        }
        ReconClientError::HttpStatus(code) => format!("Recon returned HTTP {code}"),
        ReconClientError::DeadlineExceeded | ReconClientError::RequestTimeout => {
            "Recon request timed out".to_string()
        }
        ReconClientError::ResponseTooLarge => {
            "Recon response exceeded the 8 MiB limit; reduce limit/offset or narrow the query".to_string()
        }
        ReconClientError::PaginationLimit => {
            "Recon asset pagination exceeded the supported page limit".to_string()
        }
        ReconClientError::InvalidJson => "Recon returned invalid JSON".to_string(),
        ReconClientError::Transport(message) | ReconClientError::Other(message) => {
            format!("Recon unreachable: {message}")
        }
    }
}

fn truncate_output(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        return text.to_string();
    }
    let kept: String = text.chars().take(max_chars.saturating_sub(80)).collect();
    format!("{kept}\n… [recon_platform output truncated; {total} chars total]")
}

fn render(action: &str, value: &Value, ctx: &ToolContext) -> String {
    let pretty = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    let max = ctx.max_result_size_chars.clamp(2_000, 24_000);
    truncate_output(&format!("0xSY Recon {action}:\n{pretty}"), max)
}

/// Whether the action is a read-only query (no state change on the Recon platform).
fn action_read_only(action: &str) -> bool {
    matches!(
        action,
        "list_projects"
            | "project_scope"
            | "list_tasks"
            | "get_task"
            | "wait_task"
            | "list_assets"
            | "asset_summary"
            | "list_sites"
    )
}

// ---------------------------------------------------------------------------
// Session scope boundary for Recon project access
// ---------------------------------------------------------------------------

fn sanitize_target(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_control()).take(80).collect();
    if raw.chars().count() > 80 {
        format!("{cleaned}...")
    } else {
        cleaned
    }
}

#[derive(Debug, Default)]
struct ReconScopeTargets {
    domains: Vec<String>,
    ips: Vec<String>,
    cidrs: Vec<String>,
}

fn parse_recon_scope_list(
    map: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Vec<String>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(text) = item.as_str() else {
                    return Err(format!("`scope.{key}` contains a non-string entry"));
                };
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    return Err(format!("`scope.{key}` contains an empty entry"));
                }
                out.push(trimmed.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(format!("`scope.{key}` is not an array")),
    }
}

/// Parse `/api/sync/scope` response into target lists. Canonical shape is
/// `{project, scope: {domains, ips, cidr}, counts}`; tolerate `cidrs` as an alias for `cidr`
/// and top-level scope fields when the response has no `scope` object. Any unexpected shape is
/// an error so callers fail closed instead of assuming an empty or permissive scope.
fn parse_recon_scope_targets(value: &Value) -> Result<ReconScopeTargets, String> {
    let Some(root) = value.as_object() else {
        return Err("scope response is not a JSON object".to_string());
    };
    let scope_map = match root.get("scope") {
        Some(Value::Object(map)) => map,
        Some(Value::Null) => return Err("`scope` is null".to_string()),
        Some(_) => return Err("`scope` is not a JSON object".to_string()),
        None => {
            if root.contains_key("domains")
                || root.contains_key("ips")
                || root.contains_key("cidr")
                || root.contains_key("cidrs")
            {
                root
            } else {
                return Err("response is missing the `scope` object".to_string());
            }
        }
    };
    let domains = parse_recon_scope_list(scope_map, "domains")?;
    let ips = parse_recon_scope_list(scope_map, "ips")?;
    let mut cidrs = parse_recon_scope_list(scope_map, "cidr")?;
    if scope_map.contains_key("cidrs") {
        cidrs.extend(parse_recon_scope_list(scope_map, "cidrs")?);
    }
    Ok(ReconScopeTargets { domains, ips, cidrs })
}

enum ReconHostTarget {
    Ip(IpAddr),
    Domain { host: String, wildcard: bool },
}

fn parse_recon_domain_target(raw: &str) -> Result<ReconHostTarget, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("empty entry".to_string());
    }
    if text.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || text.contains("://")
        || text.contains(['/', '\\', '?', '#', '@', '!', ',', ';'])
    {
        return Err("contains unsupported characters".to_string());
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(ReconHostTarget::Ip(ip));
    }
    if text.contains(':') || text.contains('[') || text.contains(']') {
        return Err("port/bracket forms are not supported for domain entries".to_string());
    }
    let (wildcard, host_raw) = match text.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if host_raw.contains('*') {
        return Err("wildcard is only allowed as a leading `*.`".to_string());
    }
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return Err("invalid hostname".to_string());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err("a wildcard cannot be combined with an IP address".to_string());
    }
    if !host.contains('.') && host.chars().all(|ch| ch.is_ascii_digit()) {
        return Err("invalid hostname".to_string());
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("invalid hostname label".to_string());
        }
    }
    Ok(ReconHostTarget::Domain { host, wildcard })
}

#[derive(Debug, Clone)]
struct SessionDomainRule {
    pattern: String,
    port: Option<u16>,
    ip: Option<IpAddr>,
}

fn parse_scope_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let n: u32 = raw.parse().ok()?;
    if n == 0 || n > 65535 {
        return None;
    }
    Some(n as u16)
}

/// Mirror the accepted `ScopePolicy.domains` / `exclude_domains` entry syntax closely enough
/// to evaluate containment conservatively. Invalid entries are ignored (they never match in
/// `ScopePolicy` either).
fn parse_scope_domain_rule(raw: &str) -> Option<SessionDomainRule> {
    let text = raw.trim();
    if text.is_empty()
        || text != raw
        || text.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || text.contains("://")
        || text == "*"
        || text == "*."
        || text.contains(['/', '\\', '?', '#', '@', '!', ',', ';'])
    {
        return None;
    }
    let (host_raw, port): (String, Option<u16>) = if let Some(rest) = text.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if host.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(parse_scope_port(p)?)
        } else {
            return None;
        };
        (host.to_string(), port)
    } else if text.parse::<Ipv6Addr>().is_ok() {
        (text.to_string(), None)
    } else if let Some((host, p)) = text.rsplit_once(':') {
        if host.contains(':') {
            return None;
        }
        (host.to_string(), Some(parse_scope_port(p)?))
    } else {
        (text.to_string(), None)
    };
    if host_raw.is_empty() {
        return None;
    }
    if let Ok(ip) = host_raw.parse::<IpAddr>() {
        return Some(SessionDomainRule { pattern: ip.to_string(), port, ip: Some(ip) });
    }
    let (wildcard, domain_raw) = match host_raw.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, host_raw.as_str()),
    };
    if domain_raw.contains('*') || (wildcard && domain_raw.is_empty()) {
        return None;
    }
    if wildcard && domain_raw.parse::<IpAddr>().is_ok() {
        return None;
    }
    let domain_norm = domain_raw.trim_end_matches('.').to_ascii_lowercase();
    if domain_norm.is_empty() || domain_norm.len() > 253 {
        return None;
    }
    if !domain_norm.contains('.') && domain_norm.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    for label in domain_norm.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
    }
    let pattern = if wildcard {
        format!("*.{domain_norm}")
    } else {
        domain_norm
    };
    Some(SessionDomainRule { pattern, port, ip: None })
}

fn host_within_suffix(host: &str, suffix: &str) -> bool {
    !suffix.is_empty()
        && (host == suffix
            || (host.len() > suffix.len()
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'))
}

fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    if pattern == "*" || pattern.is_empty() {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host_within_suffix(host, suffix);
    }
    host == pattern
}

fn validate_recon_domain(session: &ScopePolicy, host: &str, wildcard: bool) -> Result<(), String> {
    let label = if wildcard {
        format!("*.{host}")
    } else {
        host.to_string()
    };
    let rules: Vec<SessionDomainRule> = session
        .domains
        .iter()
        .filter_map(|raw| parse_scope_domain_rule(raw))
        .collect();
    let covered = rules.iter().any(|rule| {
        if rule.ip.is_some() || rule.port.is_some() {
            // An explicit IP or a port-restricted rule cannot cover a hostname on all ports
            // (the Recon project scope has no port restriction).
            return false;
        }
        if wildcard {
            match rule.pattern.strip_prefix("*.") {
                Some(rule_suffix) => host_within_suffix(host, rule_suffix),
                None => false,
            }
        } else {
            host_pattern_matches(&rule.pattern, host)
        }
    });
    if !covered {
        return Err(format!("domain `{label}` is not covered by the session scope"));
    }

    for raw in &session.exclude_domains {
        let Some(rule) = parse_scope_domain_rule(raw) else {
            continue;
        };
        if rule.ip.is_some() {
            continue;
        }
        let overlaps = if wildcard {
            match rule.pattern.strip_prefix("*.") {
                Some(exclude_suffix) => {
                    host_within_suffix(host, exclude_suffix)
                        || host_within_suffix(exclude_suffix, host)
                }
                None => host_within_suffix(&rule.pattern, host),
            }
        } else {
            host_pattern_matches(&rule.pattern, host)
        };
        if overlaps {
            return Err(format!(
                "domain `{label}` overlaps excluded domain `{}` in the session scope",
                sanitize_target(raw)
            ));
        }
    }

    // Cross-check with the public ScopePolicy URL gate. Ports are rejected globally above and
    // only unrestricted rules cover a Recon domain, so both schemes must pass here.
    if wildcard {
        for candidate in [host.to_string(), format!("recon-scope-probe.{host}")] {
            for scheme in ["http", "https"] {
                session
                    .check_url(&format!("{scheme}://{candidate}/"))
                    .map_err(|err| {
                        format!("domain `{label}` is not allowed by the session scope ({err})")
                    })?;
            }
        }
    } else {
        if !session.host_in_scope(host) {
            return Err(format!("domain `{label}` is not allowed by the session scope"));
        }
        for scheme in ["http", "https"] {
            session
                .check_url(&format!("{scheme}://{host}/"))
                .map_err(|err| {
                    format!("domain `{label}` is not allowed by the session scope ({err})")
                })?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy)]
struct IpRange {
    family: IpFamily,
    start: u128,
    end: u128,
}

impl IpRange {
    fn single(ip: IpAddr) -> Self {
        let (family, bits) = ip_family_bits(ip);
        Self { family, start: bits, end: bits }
    }

    fn cidr(ip: IpAddr, prefix: u8) -> Self {
        let (family, bits) = ip_family_bits(ip);
        let width: u8 = match family {
            IpFamily::V4 => 32,
            IpFamily::V6 => 128,
        };
        if prefix == 0 {
            let max = match family {
                IpFamily::V4 => u32::MAX as u128,
                IpFamily::V6 => u128::MAX,
            };
            return Self { family, start: 0, end: max };
        }
        let shift = u32::from(width - prefix);
        let host_mask = if shift >= 128 {
            u128::MAX
        } else {
            (1u128 << shift) - 1
        };
        let start = bits & !host_mask;
        Self { family, start, end: start | host_mask }
    }

    fn contains(&self, family: IpFamily, bits: u128) -> bool {
        self.family == family && bits >= self.start && bits <= self.end
    }
}

fn ip_family_bits(ip: IpAddr) -> (IpFamily, u128) {
    match ip {
        IpAddr::V4(v4) => (IpFamily::V4, u32::from(v4) as u128),
        IpAddr::V6(v6) => (IpFamily::V6, u128::from(v6)),
    }
}

fn parse_recon_ip(raw: &str) -> Result<IpAddr, String> {
    raw.trim()
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid IP address `{}`", sanitize_target(raw)))
}

fn parse_recon_cidr(raw: &str) -> Result<(IpAddr, u8), String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("empty CIDR entry".to_string());
    }
    let (addr_text, prefix_text) = match text.split_once('/') {
        Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
        None => (text, None),
    };
    let ip: IpAddr = addr_text
        .parse()
        .map_err(|_| format!("invalid CIDR `{}`", sanitize_target(raw)))?;
    let width: u16 = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_text {
        None => width as u8,
        Some(prefix) => {
            if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(format!("invalid CIDR `{}`", sanitize_target(raw)));
            }
            let n: u16 = prefix
                .parse()
                .map_err(|_| format!("invalid CIDR `{}`", sanitize_target(raw)))?;
            if n > width {
                return Err(format!("invalid CIDR `{}`", sanitize_target(raw)));
            }
            n as u8
        }
    };
    Ok((ip, prefix))
}

struct IpAllowance {
    direct_ip_allowed: bool,
    ranges: Vec<IpRange>,
    excluded_ips: Vec<IpAddr>,
}

/// Mirror `ScopePolicy`'s IP allowance: explicit CIDRs, explicit `ips`, bare IP entries in
/// `domains` (without port restriction), and `allow_ip_direct` only when no hostname rules
/// exist. Excluded IP entries are tracked separately so no recon target can include them.
fn session_ip_allowance(session: &ScopePolicy) -> IpAllowance {
    let domain_rules: Vec<SessionDomainRule> = session
        .domains
        .iter()
        .filter_map(|raw| parse_scope_domain_rule(raw))
        .collect();
    let has_hostname_rules = domain_rules.iter().any(|rule| rule.ip.is_none());
    let direct_ip_allowed = session.allow_ip_direct && !has_hostname_rules;
    let mut ranges = Vec::new();
    for cidr in &session.cidrs {
        if let Ok((ip, prefix)) = parse_recon_cidr(cidr) {
            ranges.push(IpRange::cidr(ip, prefix));
        }
    }
    for ip_text in &session.ips {
        if let Ok(ip) = ip_text.trim().parse::<IpAddr>() {
            ranges.push(IpRange::single(ip));
        }
    }
    for rule in &domain_rules {
        if rule.port.is_none()
            && let Some(ip) = rule.ip
        {
            ranges.push(IpRange::single(ip));
        }
    }
    let mut excluded_ips = Vec::new();
    for raw in &session.exclude_domains {
        if let Some(rule) = parse_scope_domain_rule(raw)
            && let Some(ip) = rule.ip
        {
            excluded_ips.push(ip);
        }
    }
    IpAllowance { direct_ip_allowed, ranges, excluded_ips }
}

fn validate_recon_ip_range(
    session: &ScopePolicy,
    target: IpRange,
    label: &str,
) -> Result<(), String> {
    let allowance = session_ip_allowance(session);
    for excluded in &allowance.excluded_ips {
        let (family, bits) = ip_family_bits(*excluded);
        if target.contains(family, bits) {
            return Err(format!(
                "{label} includes IP `{excluded}` which is excluded by the session scope"
            ));
        }
    }
    if allowance.direct_ip_allowed {
        return Ok(());
    }
    let mut ranges: Vec<IpRange> = allowance
        .ranges
        .into_iter()
        .filter(|range| {
            range.family == target.family
                && range.end >= target.start
                && range.start <= target.end
        })
        .collect();
    ranges.sort_by_key(|range| range.start);
    let mut cursor = target.start;
    for range in ranges {
        if range.end < cursor {
            continue;
        }
        if range.start > cursor {
            break;
        }
        if range.end >= target.end {
            return Ok(());
        }
        cursor = range.end + 1;
    }
    Err(format!(
        "{label} is not fully covered by the session scope CIDRs/IPs"
    ))
}

fn validate_recon_scope_targets(
    session: &ScopePolicy,
    targets: &ReconScopeTargets,
) -> Result<(), String> {
    if targets.domains.is_empty() && targets.ips.is_empty() && targets.cidrs.is_empty() {
        return Err(
            "Recon project has no authorized scope configured (empty domains/ips/cidr); refusing operation (fail-closed)"
                .to_string(),
        );
    }
    if !session.ports.is_empty() {
        return Err(
            "recon project scope exceeds the current session scope: the session scope restricts allowed ports, while the Recon project scope defines no port restriction"
                .to_string(),
        );
    }
    for raw in &targets.domains {
        match parse_recon_domain_target(raw) {
            Ok(ReconHostTarget::Ip(ip)) => {
                validate_recon_ip_range(
                    session,
                    IpRange::single(ip),
                    &format!("IP `{ip}` (from domains)"),
                )
                .map_err(|detail| {
                    format!("recon project scope exceeds the current session scope: {detail}")
                })?;
            }
            Ok(ReconHostTarget::Domain { host, wildcard }) => {
                validate_recon_domain(session, &host, wildcard).map_err(|detail| {
                    format!("recon project scope exceeds the current session scope: {detail}")
                })?;
            }
            Err(reason) => {
                return Err(format!(
                    "recon project scope could not be verified (fail-closed): invalid domain entry `{}` ({reason})",
                    sanitize_target(raw)
                ));
            }
        }
    }
    for raw in &targets.ips {
        let ip = parse_recon_ip(raw).map_err(|reason| {
            format!("recon project scope could not be verified (fail-closed): {reason}")
        })?;
        validate_recon_ip_range(session, IpRange::single(ip), &format!("IP `{}`", raw.trim()))
            .map_err(|detail| {
                format!("recon project scope exceeds the current session scope: {detail}")
            })?;
    }
    for raw in &targets.cidrs {
        let (ip, prefix) = parse_recon_cidr(raw).map_err(|reason| {
            format!("recon project scope could not be verified (fail-closed): {reason}")
        })?;
        validate_recon_ip_range(
            session,
            IpRange::cidr(ip, prefix),
            &format!("CIDR `{}`", raw.trim()),
        )
        .map_err(|detail| {
            format!("recon project scope exceeds the current session scope: {detail}")
        })?;
    }
    Ok(())
}

fn validate_recon_scope_value(session: &ScopePolicy, value: &Value) -> Result<(), String> {
    let targets = parse_recon_scope_targets(value)
        .map_err(|reason| format!("recon project scope could not be verified (fail-closed): {reason}"))?;
    validate_recon_scope_targets(session, &targets)
}

fn task_owner_project_id(value: &Value, task_id: &str) -> Result<String, String> {
    let raw = value
        .get("project_id")
        .and_then(Value::as_str)
        .or_else(|| value.get("projectId").and_then(Value::as_str))
        .or_else(|| {
            value
                .get("task")
                .and_then(Value::as_object)
                .and_then(|task| task.get("project_id"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            value
                .get("project")
                .and_then(Value::as_object)
                .and_then(|project| project.get("id"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|id| !id.is_empty());
    let Some(raw) = raw else {
        return Err(format!(
            "cannot determine the owning Recon project for task `{task_id}`; refusing operation under an enforced session scope (fail-closed)"
        ));
    };
    validate_identifier(raw, "project_id").map_err(|reason| {
        format!(
            "cannot verify the owning Recon project for task `{task_id}`: {reason} (fail-closed)"
        )
    })
}

/// Per-call scope gate. Validates a Recon project by fetching `/api/sync/scope` and proving
/// its entire authorized scope is contained in the session [`ScopePolicy`]. Results are
/// cached only for the lifetime of one tool call (Recon scope may change between calls).
struct ScopeGate<'a> {
    session: Option<Arc<ScopePolicy>>,
    client: &'a Arc<dyn ReconClient>,
    base_url: &'a str,
    validated: HashMap<String, Result<(), String>>,
}

impl<'a> ScopeGate<'a> {
    fn new(client: &'a Arc<dyn ReconClient>, base_url: &'a str, ctx: &ToolContext) -> Self {
        let session = ctx.scope().filter(|scope| scope.is_enforced());
        Self { session, client, base_url, validated: HashMap::new() }
    }

    fn enforced(&self) -> bool {
        self.session.is_some()
    }

    async fn fetch_scope_value(&self, project_id: &str) -> Result<Value, String> {
        self.client
            .get_json_value(
                self.base_url,
                "/api/sync/scope",
                &[("project_id", project_id.to_string())],
            )
            .await
            .map_err(|err| {
                format!(
                    "failed to fetch Recon project scope for `{project_id}`: {}",
                    map_recon_error(err)
                )
            })
    }

    async fn ensure_project(&mut self, project_id: &str) -> Result<(), String> {
        let Some(session) = self.session.clone() else {
            return Ok(());
        };
        if let Some(result) = self.validated.get(project_id) {
            return result.clone();
        }
        let result = match self.fetch_scope_value(project_id).await {
            Ok(value) => validate_recon_scope_value(&session, &value),
            Err(err) => Err(err),
        };
        self.validated.insert(project_id.to_string(), result.clone());
        result
    }

    async fn fetch_checked_scope_value(&self, project_id: &str) -> Result<Value, String> {
        let value = self.fetch_scope_value(project_id).await?;
        if let Some(session) = &self.session {
            validate_recon_scope_value(session, &value)?;
        }
        Ok(value)
    }
}

#[async_trait]
impl Tool for ReconPlatformTool {
    fn name(&self) -> &str {
        RECON_PLATFORM_TOOL_NAME
    }

    fn description(&self) -> &str {
        DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list_projects",
                        "project_scope",
                        "dispatch_task",
                        "list_tasks",
                        "get_task",
                        "wait_task",
                        "cancel_task",
                        "list_assets",
                        "asset_summary",
                        "list_sites"
                    ],
                    "description": "Operation to perform against the 0xSY Recon platform."
                },
                "project_id": {
                    "type": "string",
                    "description": "Recon project id (required for project_scope, dispatch_task, list_assets, asset_summary, list_sites; optional filter for list_tasks)."
                },
                "task_id": {
                    "type": "string",
                    "description": "Recon task id (required for get_task, wait_task, cancel_task; optional filter for list_assets / asset_summary / list_sites)."
                },
                "kind": {
                    "type": "string",
                    "enum": TASK_KINDS,
                    "description": "Task kind for dispatch_task, or optional kind filter for list_tasks / list_assets."
                },
                "params": {
                    "type": "object",
                    "description": "Task parameters for dispatch_task (e.g. domain_brute: {root_domains, dict_name|dict, qps, concurrency, timeout_ms}; space_search: {provider, query, max_results, page_size}; ip_range: {targets, ...}; port_scan: {targets, ports, ...}; js_extract: {urls, ...})."
                },
                "status": {
                    "type": "string",
                    "description": "Optional task status filter for list_tasks (pending|running|completed|failed|cancelled)."
                },
                "q": {
                    "type": "string",
                    "description": "Optional keyword filter for list_assets (asset value/label) or list_sites."
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Pagination offset (default 0)."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "Page size: list_tasks default 20 max 100; list_assets default 50 max 500; list_sites default 50 max 200."
                },
                "wait_seconds": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 120,
                    "description": "For wait_task: maximum seconds to poll before returning the current task state (default 30, max 120)."
                }
            },
            "required": ["action"]
        })
    }

    fn is_read_only(&self, input: &Value) -> bool {
        required_action(input).map(action_read_only).unwrap_or(false)
    }

    fn is_concurrency_safe(&self, input: &Value) -> bool {
        self.is_read_only(input)
    }

    fn max_result_size_chars(&self) -> usize {
        32_000
    }

    fn permission_subject(&self, input: &Value) -> Option<String> {
        input
            .get("project_id")
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, ctx: &ToolContext) -> Result<(), String> {
        let action = required_action(input)?;
        if !action_is_known(action) {
            return Err(format!(
                "unknown action `{action}`; expected one of list_projects, project_scope, dispatch_task, list_tasks, get_task, wait_task, cancel_task, list_assets, asset_summary, list_sites"
            ));
        }
        match action {
            "project_scope" | "asset_summary" => {
                required_id(input, "project_id")?;
            }
            "dispatch_task" => {
                required_id(input, "project_id")?;
                let kind = input
                    .get("kind")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`kind` is required for dispatch_task".to_string())?;
                validate_task_kind(kind)?;
                if let Some(params) = input.get("params")
                    && !params.is_null()
                    && !params.is_object()
                {
                    return Err("`params` must be a JSON object".to_string());
                }
                if let Some(task_id) = optional_id(input, "task_id")? {
                    let _ = task_id;
                }
            }
            "get_task" | "wait_task" | "cancel_task" => {
                required_id(input, "task_id")?;
                if action == "wait_task" {
                    parse_non_negative(input, "wait_seconds", 30, 120)?;
                }
            }
            "list_tasks" => {
                let project_id = optional_id(input, "project_id")?;
                if project_id.is_none()
                    && ctx.scope().is_some_and(|scope| scope.is_enforced())
                {
                    return Err(
                        "`project_id` is required for list_tasks when a session scope is enforced; global task listing is refused to enforce project isolation"
                            .to_string(),
                    );
                }
                if let Some(kind) = input.get("kind").and_then(Value::as_str) {
                    validate_task_kind(kind)?;
                }
                parse_non_negative(input, "offset", 0, 1_000_000)?;
                parse_count(input, "limit", 20, 100)?;
            }
            "list_assets" => {
                required_id(input, "project_id")?;
                optional_id(input, "task_id")?;
                parse_non_negative(input, "offset", 0, 10_000_000)?;
                parse_count(input, "limit", 50, 500)?;
            }
            "list_sites" => {
                required_id(input, "project_id")?;
                optional_id(input, "task_id")?;
                parse_non_negative(input, "offset", 0, 10_000_000)?;
                parse_count(input, "limit", 50, 200)?;
            }
            _ => {}
        }
        Ok(())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(message) = self.validate_input(&input, ctx) {
            return Ok(ToolResult::error(message).with_summary("recon_platform: invalid input"));
        }
        let action = required_action(&input).map_err(ToolError::new)?;
        let client = match self.client() {
            Ok(client) => client,
            Err(message) => {
                return Ok(ToolResult::error(message).with_summary("recon_platform: client error"));
            }
        };
        let base_url = match self.base_url(ctx) {
            Ok(base) => base,
            Err(message) => {
                return Ok(
                    ToolResult::error(format!("invalid recon_base_url: {message}"))
                        .with_summary("recon_platform: invalid recon_base_url"),
                );
            }
        };
        match run_action(&client, &base_url, action, &input, ctx).await {
            Ok((summary, text)) => Ok(ToolResult::ok(text).with_summary(summary)),
            Err(message) => Ok(ToolResult::error(message).with_summary("recon_platform: failed")),
        }
    }
}

async fn run_action(
    client: &Arc<dyn ReconClient>,
    base_url: &str,
    action: &str,
    input: &Value,
    ctx: &ToolContext,
) -> Result<(String, String), String> {
    let map_err = |err: ReconClientError| map_recon_error(err);
    let mut gate = ScopeGate::new(client, base_url, ctx);
    match action {
        "list_projects" => {
            let value = client
                .get_json_value(base_url, "/api/projects", &[])
                .await
                .map_err(map_err)?;
            if gate.enforced() {
                let items = value
                    .get("items")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        "recon project list response is missing an `items` array; refusing to list projects under an enforced session scope (fail-closed)"
                            .to_string()
                    })?
                    .clone();
                let mut kept = Vec::with_capacity(items.len());
                let mut filtered_out = 0usize;
                for item in &items {
                    let raw_id = item.get("id").and_then(Value::as_str).unwrap_or("");
                    let project_id = match validate_identifier(raw_id, "project_id") {
                        Ok(id) => id,
                        Err(_) => {
                            filtered_out += 1;
                            continue;
                        }
                    };
                    match gate.ensure_project(&project_id).await {
                        Ok(()) => kept.push(item.clone()),
                        Err(_) => filtered_out += 1,
                    }
                }
                let shown = kept.len();
                let mut object = value.as_object().cloned().unwrap_or_default();
                object.insert("items".to_string(), Value::Array(kept));
                object.insert("total".to_string(), json!(shown));
                if filtered_out > 0 {
                    object.insert("filtered_out_by_scope".to_string(), json!(filtered_out));
                }
                let value = Value::Object(object);
                let text = render(action, &value, ctx);
                Ok((format!("recon_platform: {shown} project(s)"), text))
            } else {
                let total = value.get("total").and_then(Value::as_u64).unwrap_or(0);
                let text = render(action, &value, ctx);
                Ok((format!("recon_platform: {total} project(s)"), text))
            }
        }
        "project_scope" => {
            let project_id = required_id(input, "project_id")?;
            let value = gate.fetch_checked_scope_value(&project_id).await?;
            let text = render(action, &value, ctx);
            Ok(("recon_platform: project scope".to_string(), text))
        }
        "dispatch_task" => {
            let project_id = required_id(input, "project_id")?;
            let kind_raw = input
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| "`kind` is required".to_string())?;
            let kind = validate_task_kind(kind_raw)?;
            let params = input.get("params").cloned().unwrap_or_else(|| json!({}));
            gate.ensure_project(&project_id).await?;
            let body = json!({
                "kind": kind,
                "project_id": project_id,
                "params": params,
            });
            let value = client
                .post_json_value(base_url, "/api/tasks", &body)
                .await
                .map_err(map_err)?;
            let task_id = value.get("id").and_then(Value::as_str).unwrap_or("");
            let status = value.get("status").and_then(Value::as_str).unwrap_or("");
            let text = render(action, &value, ctx);
            Ok((
                format!("recon_platform: dispatched {kind} task {task_id} ({status})"),
                text,
            ))
        }
        "list_tasks" => {
            let project_id = optional_id(input, "project_id")?;
            if gate.enforced() && project_id.is_none() {
                return Err(
                    "`project_id` is required for list_tasks when a session scope is enforced; global task listing is refused to enforce project isolation"
                        .to_string(),
                );
            }
            if let Some(project_id) = &project_id {
                gate.ensure_project(project_id).await?;
            }
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(project_id) = project_id {
                query.push(("project_id", project_id));
            }
            if let Some(kind) = optional_string(input, "kind")? {
                query.push(("kind", validate_task_kind(&kind)?));
            }
            if let Some(status) = optional_string(input, "status")? {
                query.push(("status", status));
            }
            let offset = parse_non_negative(input, "offset", 0, 1_000_000)?;
            let limit = parse_count(input, "limit", 20, 100)?;
            query.push(("offset", offset.to_string()));
            query.push(("limit", limit.to_string()));
            let value = client
                .get_json_value(base_url, "/api/tasks", &query)
                .await
                .map_err(map_err)?;
            let total = value.get("total").and_then(Value::as_u64).unwrap_or(0);
            let text = render(action, &value, ctx);
            Ok((format!("recon_platform: {total} task(s)"), text))
        }
        "get_task" => {
            let task_id = required_id(input, "task_id")?;
            let value = client
                .get_json_value(base_url, &format!("/api/tasks/{task_id}"), &[])
                .await
                .map_err(map_err)?;
            if gate.enforced() {
                let project_id = task_owner_project_id(&value, &task_id)?;
                gate.ensure_project(&project_id).await?;
            }
            let status = value.get("status").and_then(Value::as_str).unwrap_or("unknown");
            let text = render(action, &value, ctx);
            Ok((format!("recon_platform: task {task_id} {status}"), text))
        }
        "wait_task" => {
            let task_id = required_id(input, "task_id")?;
            let wait_seconds = parse_non_negative(input, "wait_seconds", 30, 120)?;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_seconds as u64);
            let mut verified_project: Option<String> = None;
            loop {
                if ctx
                    .cancel_flag()
                    .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst))
                {
                    return Err("cancelled while waiting for Recon task".to_string());
                }
                let value = client
                    .get_json_value(base_url, &format!("/api/tasks/{task_id}"), &[])
                    .await
                    .map_err(map_err)?;
                if gate.enforced() {
                    let project_id = task_owner_project_id(&value, &task_id)?;
                    if verified_project.as_deref() != Some(project_id.as_str()) {
                        gate.ensure_project(&project_id).await?;
                        verified_project = Some(project_id);
                    }
                }
                let status = value
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                if TERMINAL_STATUSES.contains(&status) {
                    let text = render("wait_task", &value, ctx);
                    return Ok((
                        format!("recon_platform: task {task_id} {status}"),
                        text,
                    ));
                }
                if tokio::time::Instant::now() >= deadline {
                    let text = render("wait_task", &value, ctx);
                    return Ok((
                        format!("recon_platform: task {task_id} still {status} after {wait_seconds}s"),
                        format!(
                            "0xSY Recon wait_task timed out after {wait_seconds}s (task is still {status}); call wait_task or get_task again later.\n{text}"
                        ),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(1_000)).await;
            }
        }
        "cancel_task" => {
            let task_id = required_id(input, "task_id")?;
            if gate.enforced() {
                let task = client
                    .get_json_value(base_url, &format!("/api/tasks/{task_id}"), &[])
                    .await
                    .map_err(map_err)?;
                let project_id = task_owner_project_id(&task, &task_id)?;
                gate.ensure_project(&project_id).await?;
            }
            let value = client
                .post_json_value(
                    base_url,
                    &format!("/api/tasks/{task_id}/cancel"),
                    &json!({}),
                )
                .await
                .map_err(map_err)?;
            let status = value.get("status").and_then(Value::as_str).unwrap_or("cancelled");
            let text = render(action, &value, ctx);
            Ok((format!("recon_platform: task {task_id} {status}"), text))
        }
        "list_assets" => {
            let project_id = required_id(input, "project_id")?;
            gate.ensure_project(&project_id).await?;
            let mut query: Vec<(&str, String)> = vec![("project_id", project_id)];
            if let Some(task_id) = optional_id(input, "task_id")? {
                query.push(("task_id", task_id));
            }
            if let Some(kind) = optional_string(input, "kind")? {
                query.push(("kind", kind));
            }
            if let Some(q) = optional_string(input, "q")? {
                query.push(("q", q));
            }
            let offset = parse_non_negative(input, "offset", 0, 10_000_000)?;
            let limit = parse_count(input, "limit", 50, 500)?;
            query.push(("offset", offset.to_string()));
            query.push(("limit", limit.to_string()));
            let value = client
                .get_json_value(base_url, "/api/assets", &query)
                .await
                .map_err(map_err)?;
            let total = value.get("total").and_then(Value::as_u64).unwrap_or(0);
            let items = value
                .get("items")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            let text = render(action, &value, ctx);
            Ok((
                format!("recon_platform: {items} asset(s) shown, {total} total"),
                text,
            ))
        }
        "asset_summary" => {
            let project_id = required_id(input, "project_id")?;
            gate.ensure_project(&project_id).await?;
            let mut query: Vec<(&str, String)> = vec![("project_id", project_id)];
            if let Some(task_id) = optional_id(input, "task_id")? {
                query.push(("task_id", task_id));
            }
            let value = client
                .get_json_value(base_url, "/api/assets/summary", &query)
                .await
                .map_err(map_err)?;
            let total = value.get("total").and_then(Value::as_u64).unwrap_or(0);
            let text = render(action, &value, ctx);
            Ok((format!("recon_platform: {total} assets"), text))
        }
        "list_sites" => {
            let project_id = required_id(input, "project_id")?;
            gate.ensure_project(&project_id).await?;
            let mut query: Vec<(&str, String)> = vec![("project_id", project_id)];
            if let Some(task_id) = optional_id(input, "task_id")? {
                query.push(("task_id", task_id));
            }
            if let Some(q) = optional_string(input, "q")? {
                query.push(("q", q));
            }
            let offset = parse_non_negative(input, "offset", 0, 10_000_000)?;
            let limit = parse_count(input, "limit", 50, 200)?;
            query.push(("offset", offset.to_string()));
            query.push(("limit", limit.to_string()));
            let value = client
                .get_json_value(base_url, "/api/sites", &query)
                .await
                .map_err(map_err)?;
            let total = value.get("total").and_then(Value::as_u64).unwrap_or(0);
            let text = render(action, &value, ctx);
            Ok((format!("recon_platform: {total} site(s)"), text))
        }
        other => Err(format!("unknown action `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recon::{
        ReconAssetsPage, ReconClientError, ReconProject, ReconScopeResponse,
    };
    use serde_json::json;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    struct FakeReconClient {
        gets: Mutex<Vec<(String, Vec<(String, String)>)>>,
        posts: Mutex<Vec<(String, Value)>>,
        responses: Mutex<VecDeque<Value>>,
    }

    impl FakeReconClient {
        fn new(responses: Vec<Value>) -> Self {
            Self {
                gets: Mutex::new(Vec::new()),
                posts: Mutex::new(Vec::new()),
                responses: Mutex::new(responses.into()),
            }
        }
    }

    #[async_trait]
    impl ReconClient for FakeReconClient {
        async fn list_projects(&self, _base_url: &str) -> Result<Vec<ReconProject>, ReconClientError> {
            Ok(Vec::new())
        }
        async fn fetch_scope(
            &self,
            _base_url: &str,
            _project_id: &str,
            _timeout: Duration,
        ) -> Result<ReconScopeResponse, ReconClientError> {
            Err(ReconClientError::Other("not used".into()))
        }
        async fn fetch_assets(
            &self,
            _base_url: &str,
            _project_id: &str,
            _kind: Option<&str>,
            _offset: usize,
            _limit: usize,
            _timeout: Duration,
        ) -> Result<ReconAssetsPage, ReconClientError> {
            Err(ReconClientError::Other("not used".into()))
        }
        async fn get_json_value(
            &self,
            _base_url: &str,
            path: &str,
            query: &[(&str, String)],
        ) -> Result<Value, ReconClientError> {
            self.gets.lock().unwrap().push((
                path.to_string(),
                query.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
            ));
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| ReconClientError::Other("no response".into()))
        }
        async fn post_json_value(
            &self,
            _base_url: &str,
            path: &str,
            body: &Value,
        ) -> Result<Value, ReconClientError> {
            self.posts.lock().unwrap().push((path.to_string(), body.clone()));
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| ReconClientError::Other("no response".into()))
        }
    }

    fn ctx(dir: &std::path::Path) -> ToolContext {
        ToolContext {
            cwd: dir.to_path_buf(),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 12_000,
            tool_output_dir: dir.to_path_buf(),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            session_id: None,
            project_id: None,
            caller_id: None,
            traffic: None,
        }
    }

    #[tokio::test]
    async fn dispatches_task_and_reads_assets_through_recon_client() {
        let dir = std::env::temp_dir().join(format!("oxsy-rp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let client = Arc::new(FakeReconClient::new(vec![
            json!({"id": "t1", "status": "pending", "kind": "domain_brute"}),
            json!({"items": [{"kind": "subdomain", "value": "a.example.com"}], "total": 1}),
        ]));
        let tool = ReconPlatformTool::with_client(client.clone(), "http://127.0.0.1:18090");
        let c = ctx(&dir);

        let res = tool
            .call(
                json!({
                    "action": "dispatch_task",
                    "project_id": "p1",
                    "kind": "domain_brute",
                    "params": {"root_domains": ["example.com"], "dict_name": "top100"}
                }),
                &c,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("t1"));
        let posts = client.posts.lock().unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].0, "/api/tasks");
        assert_eq!(posts[0].1["project_id"], json!("p1"));
        assert_eq!(posts[0].1["kind"], json!("domain_brute"));
        drop(posts);

        let res = tool
            .call(
                json!({
                    "action": "list_assets",
                    "project_id": "p1",
                    "task_id": "t1",
                    "kind": "subdomain",
                    "limit": 10
                }),
                &c,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("a.example.com"));
        let gets = client.gets.lock().unwrap();
        assert_eq!(gets.len(), 1);
        assert_eq!(gets[0].0, "/api/assets");
        assert!(gets[0].1.iter().any(|(k, v)| k == "project_id" && v == "p1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wait_task_returns_terminal_task_and_validation_rejects_bad_input() {
        let dir = std::env::temp_dir().join(format!("oxsy-rp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let client = Arc::new(FakeReconClient::new(vec![json!({"id": "t1", "status": "completed"})]));
        let tool = ReconPlatformTool::with_client(client, "http://127.0.0.1:18090");
        let c = ctx(&dir);

        let res = tool
            .call(json!({"action": "wait_task", "task_id": "t1", "wait_seconds": 1}), &c)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.summary.unwrap_or_default().contains("completed"));

        let bad = tool
            .call(json!({"action": "dispatch_task", "project_id": "p1", "kind": "nope"}), &c)
            .await
            .unwrap();
        assert!(bad.is_error);
        let traversal = tool
            .call(json!({"action": "get_task", "task_id": "../projects"}), &c)
            .await
            .unwrap();
        assert!(traversal.is_error);

        assert!(tool.is_read_only(&json!({"action": "list_assets", "project_id": "p1"})));
        assert!(!tool.is_read_only(&json!({"action": "dispatch_task", "project_id": "p1", "kind": "space_search"})));
        assert!(tool.validate_input(&json!({"action": "list_projects"}), &c).is_ok());
        assert!(tool.validate_input(&json!({"action": "list_assets"}), &c).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn scoped_ctx(dir: &std::path::Path, scope: ScopePolicy) -> ToolContext {
        crate::tools::contract::tool_ctx_with_test_scope(ctx(dir), scope)
    }

    #[tokio::test]
    async fn enforced_scope_filters_projects_and_blocks_out_of_scope_actions() {
        let dir = std::env::temp_dir().join(format!("oxsy-rp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = scoped_ctx(
            &dir,
            ScopePolicy { domains: vec!["example.com".into()], ..Default::default() },
        );

        let client = Arc::new(FakeReconClient::new(vec![
            json!({
                "items": [
                    {"id": "p1", "name": "Allowed"},
                    {"id": "p2", "name": "Other"}
                ],
                "total": 2
            }),
            json!({"project": {"id": "p1", "name": "Allowed"}, "scope": {"domains": ["example.com"]}}),
            json!({"project": {"id": "p2", "name": "Other"}, "scope": {"domains": ["other.com"]}}),
        ]));
        let tool = ReconPlatformTool::with_client(client.clone(), "http://127.0.0.1:18090");
        let res = tool.call(json!({"action": "list_projects"}), &c).await.unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("p1"), "{}", res.content);
        assert!(res.content.contains("Allowed"), "{}", res.content);
        assert!(!res.content.contains("p2"), "{}", res.content);
        assert!(!res.content.contains("Other"), "{}", res.content);
        assert!(!res.content.contains("other.com"), "{}", res.content);
        assert_eq!(res.summary.as_deref(), Some("recon_platform: 1 project(s)"));
        assert!(res.content.contains("filtered_out_by_scope"), "{}", res.content);
        {
            let gets = client.gets.lock().unwrap();
            assert_eq!(gets.len(), 3, "{gets:?}");
            assert_eq!(gets[0].0, "/api/projects");
            assert_eq!(gets[1].0, "/api/sync/scope");
            assert!(gets[1].1.iter().any(|(k, v)| k == "project_id" && v == "p1"));
            assert!(gets[2].1.iter().any(|(k, v)| k == "project_id" && v == "p2"));
        }

        // list_assets is refused before the assets endpoint is called.
        let blocked_assets = Arc::new(FakeReconClient::new(vec![json!({
            "project": {"id": "p2", "name": "Other"},
            "scope": {"domains": ["other.com"]}
        })]));
        let assets_tool =
            ReconPlatformTool::with_client(blocked_assets.clone(), "http://127.0.0.1:18090");
        let res = assets_tool
            .call(json!({"action": "list_assets", "project_id": "p2"}), &c)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("exceeds the current session scope"), "{}", res.content);
        {
            let gets = blocked_assets.gets.lock().unwrap();
            assert_eq!(gets.len(), 1, "{gets:?}");
            assert_eq!(gets[0].0, "/api/sync/scope");
        }
        assert!(blocked_assets.posts.lock().unwrap().is_empty());

        // dispatch_task is refused before POST /api/tasks is called.
        let blocked_dispatch = Arc::new(FakeReconClient::new(vec![json!({
            "scope": {"domains": ["other.com"]}
        })]));
        let dispatch_tool =
            ReconPlatformTool::with_client(blocked_dispatch.clone(), "http://127.0.0.1:18090");
        let res = dispatch_tool
            .call(
                json!({
                    "action": "dispatch_task",
                    "project_id": "p2",
                    "kind": "domain_brute",
                    "params": {"root_domains": ["other.com"]}
                }),
                &c,
            )
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("exceeds the current session scope"), "{}", res.content);
        assert_eq!(blocked_dispatch.gets.lock().unwrap().len(), 1);
        assert!(blocked_dispatch.posts.lock().unwrap().is_empty());

        // project_scope is refused when the Recon scope exceeds the session scope.
        let blocked_scope = Arc::new(FakeReconClient::new(vec![json!({
            "scope": {"domains": ["other.com"]}
        })]));
        let scope_tool =
            ReconPlatformTool::with_client(blocked_scope.clone(), "http://127.0.0.1:18090");
        let res = scope_tool
            .call(json!({"action": "project_scope", "project_id": "p2"}), &c)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("exceeds the current session scope"), "{}", res.content);

        // asset_summary and list_sites are also gated.
        for action in ["asset_summary", "list_sites"] {
            let blocked = Arc::new(FakeReconClient::new(vec![json!({
                "scope": {"domains": ["other.com"]}
            })]));
            let t = ReconPlatformTool::with_client(blocked.clone(), "http://127.0.0.1:18090");
            let res = t
                .call(json!({"action": action, "project_id": "p2"}), &c)
                .await
                .unwrap();
            assert!(res.is_error, "{action}: {}", res.content);
            assert_eq!(blocked.gets.lock().unwrap().len(), 1, "{action}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn enforced_scope_allows_contained_recon_project() {
        let dir = std::env::temp_dir().join(format!("oxsy-rp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = scoped_ctx(
            &dir,
            ScopePolicy {
                domains: vec!["*.example.com".into()],
                cidrs: vec!["10.0.0.0/24".into(), "192.0.2.0/24".into()],
                ..Default::default()
            },
        );
        let contained_scope = json!({
            "project": {"id": "p1", "name": "Allowed"},
            "scope": {
                "domains": ["app.example.com", "*.api.example.com"],
                "ips": ["192.0.2.10"],
                "cidr": ["10.0.0.128/25"]
            }
        });
        let client = Arc::new(FakeReconClient::new(vec![
            contained_scope.clone(),
            json!({"items": [{"kind": "subdomain", "value": "app.example.com"}], "total": 1}),
            contained_scope.clone(),
            json!({"id": "t1", "status": "pending", "kind": "domain_brute"}),
            contained_scope,
        ]));
        let tool = ReconPlatformTool::with_client(client.clone(), "http://127.0.0.1:18090");

        let res = tool
            .call(json!({"action": "list_assets", "project_id": "p1"}), &c)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("app.example.com"), "{}", res.content);

        let res = tool
            .call(
                json!({
                    "action": "dispatch_task",
                    "project_id": "p1",
                    "kind": "domain_brute",
                    "params": {"root_domains": ["app.example.com"]}
                }),
                &c,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("t1"), "{}", res.content);

        let res = tool
            .call(json!({"action": "project_scope", "project_id": "p1"}), &c)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("app.example.com"), "{}", res.content);

        {
            let gets = client.gets.lock().unwrap();
            assert_eq!(gets.len(), 4, "{gets:?}");
            assert_eq!(gets[0].0, "/api/sync/scope");
            assert_eq!(gets[1].0, "/api/assets");
            assert_eq!(gets[2].0, "/api/sync/scope");
            assert_eq!(gets[3].0, "/api/sync/scope");
        }
        let posts = client.posts.lock().unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].0, "/api/tasks");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn list_tasks_requires_project_id_under_enforced_scope() {
        let dir = std::env::temp_dir().join(format!("oxsy-rp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = scoped_ctx(
            &dir,
            ScopePolicy { domains: vec!["example.com".into()], ..Default::default() },
        );
        let client = Arc::new(FakeReconClient::new(vec![
            json!({"scope": {"domains": ["example.com"]}}),
            json!({"items": [], "total": 0}),
        ]));
        let tool = ReconPlatformTool::with_client(client.clone(), "http://127.0.0.1:18090");

        let res = tool.call(json!({"action": "list_tasks"}), &c).await.unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("project_id"), "{}", res.content);
        assert!(client.gets.lock().unwrap().is_empty());

        let res = tool
            .call(json!({"action": "list_tasks", "project_id": "p1"}), &c)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let gets = client.gets.lock().unwrap();
        assert_eq!(gets.len(), 2, "{gets:?}");
        assert_eq!(gets[0].0, "/api/sync/scope");
        assert_eq!(gets[1].0, "/api/tasks");
        assert!(gets[1].1.iter().any(|(k, v)| k == "project_id" && v == "p1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn task_actions_verify_owning_project_scope() {
        let dir = std::env::temp_dir().join(format!("oxsy-rp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = scoped_ctx(
            &dir,
            ScopePolicy { domains: vec!["example.com".into()], ..Default::default() },
        );

        // get_task: out-of-scope owning project is refused after the task + scope GETs.
        let client = Arc::new(FakeReconClient::new(vec![
            json!({"id": "t1", "project_id": "p2", "status": "running"}),
            json!({"scope": {"domains": ["other.com"]}}),
        ]));
        let tool = ReconPlatformTool::with_client(client.clone(), "http://127.0.0.1:18090");
        let res = tool
            .call(json!({"action": "get_task", "task_id": "t1"}), &c)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("exceeds the current session scope"), "{}", res.content);
        {
            let gets = client.gets.lock().unwrap();
            assert_eq!(gets.len(), 2, "{gets:?}");
            assert_eq!(gets[0].0, "/api/tasks/t1");
            assert_eq!(gets[1].0, "/api/sync/scope");
        }

        // get_task: missing project_id fails closed.
        let missing_owner = Arc::new(FakeReconClient::new(vec![
            json!({"id": "t1", "status": "running"}),
        ]));
        let tool = ReconPlatformTool::with_client(missing_owner.clone(), "http://127.0.0.1:18090");
        let res = tool
            .call(json!({"action": "get_task", "task_id": "t1"}), &c)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("cannot determine the owning Recon project"), "{}", res.content);
        assert_eq!(missing_owner.gets.lock().unwrap().len(), 1);

        // cancel_task: out-of-scope owning project is refused before POST /cancel.
        let cancel_client = Arc::new(FakeReconClient::new(vec![
            json!({"id": "t1", "project_id": "p2", "status": "running"}),
            json!({"scope": {"domains": ["other.com"]}}),
        ]));
        let cancel_tool =
            ReconPlatformTool::with_client(cancel_client.clone(), "http://127.0.0.1:18090");
        let res = cancel_tool
            .call(json!({"action": "cancel_task", "task_id": "t1"}), &c)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("exceeds the current session scope"), "{}", res.content);
        assert_eq!(cancel_client.gets.lock().unwrap().len(), 2);
        assert!(cancel_client.posts.lock().unwrap().is_empty());

        // wait_task: in-scope owning project completes normally.
        let wait_ok = Arc::new(FakeReconClient::new(vec![
            json!({"id": "t1", "project_id": "p1", "status": "completed"}),
            json!({"scope": {"domains": ["example.com"]}}),
        ]));
        let wait_tool = ReconPlatformTool::with_client(wait_ok.clone(), "http://127.0.0.1:18090");
        let res = wait_tool
            .call(json!({"action": "wait_task", "task_id": "t1", "wait_seconds": 1}), &c)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.summary.unwrap_or_default().contains("completed"));
        assert_eq!(wait_ok.gets.lock().unwrap().len(), 2);

        // wait_task: out-of-scope owning project is refused.
        let wait_blocked = Arc::new(FakeReconClient::new(vec![
            json!({"id": "t1", "project_id": "p2", "status": "completed"}),
            json!({"scope": {"domains": ["other.com"]}}),
        ]));
        let wait_tool =
            ReconPlatformTool::with_client(wait_blocked.clone(), "http://127.0.0.1:18090");
        let res = wait_tool
            .call(json!({"action": "wait_task", "task_id": "t1", "wait_seconds": 1}), &c)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("exceeds the current session scope"), "{}", res.content);
        assert_eq!(wait_blocked.gets.lock().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unenforced_scope_keeps_legacy_behaviour() {
        let dir = std::env::temp_dir().join(format!("oxsy-rp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = scoped_ctx(&dir, ScopePolicy::default());
        let client = Arc::new(FakeReconClient::new(vec![
            json!({"items": [{"kind": "subdomain", "value": "a.example.com"}], "total": 1}),
            json!({"id": "t1", "status": "cancelled"}),
        ]));
        let tool = ReconPlatformTool::with_client(client.clone(), "http://127.0.0.1:18090");

        let res = tool
            .call(json!({"action": "list_assets", "project_id": "p2"}), &c)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("a.example.com"));

        let res = tool
            .call(json!({"action": "cancel_task", "task_id": "t1"}), &c)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);

        let gets = client.gets.lock().unwrap();
        assert_eq!(gets.len(), 1, "{gets:?}");
        assert_eq!(gets[0].0, "/api/assets");
        let posts = client.posts.lock().unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].0, "/api/tasks/t1/cancel");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scope_containment_rejects_unprovable_wildcards_cidrs_and_empty_scope() {
        let session = ScopePolicy {
            domains: vec!["*.example.com".into()],
            exclude_domains: vec!["secret.example.com".into()],
            cidrs: vec!["10.0.0.0/24".into()],
            ..Default::default()
        };
        // Contained exact + wildcard domains, IP and strict subnet.
        let ok = json!({
            "scope": {
                "domains": ["app.example.com", "*.api.example.com"],
                "ips": ["10.0.0.5"],
                "cidr": ["10.0.0.128/25"]
            }
        });
        assert!(validate_recon_scope_value(&session, &ok).is_ok());
        // `cidrs` alias and top-level scope fields are tolerated.
        let alias = json!({
            "scope": {
                "domains": ["app.example.com"],
                "ips": [],
                "cidrs": ["10.0.0.128/25"]
            }
        });
        assert!(validate_recon_scope_value(&session, &alias).is_ok());
        let top_level = json!({
            "domains": ["app.example.com"],
            "ips": [],
            "cidr": ["10.0.0.128/25"]
        });
        assert!(validate_recon_scope_value(&session, &top_level).is_ok());

        // Wildcard touching an excluded host is not fully contained.
        let excluded = json!({"scope": {"domains": ["*.example.com"]}});
        let err = validate_recon_scope_value(&session, &excluded).unwrap_err();
        assert!(err.contains("excluded"), "{err}");

        // Broader domain and narrower session wildcard are rejected.
        let other_domain = json!({"scope": {"domains": ["*.other.com"]}});
        assert!(validate_recon_scope_value(&session, &other_domain).is_err());
        let narrow_session = ScopePolicy {
            domains: vec!["*.api.example.com".into()],
            ..Default::default()
        };
        let broad_recon = json!({"scope": {"domains": ["*.example.com"]}});
        assert!(validate_recon_scope_value(&narrow_session, &broad_recon).is_err());
        let exact_session = ScopePolicy {
            domains: vec!["example.com".into()],
            ..Default::default()
        };
        let exact_ok = json!({"scope": {"domains": ["example.com"]}});
        assert!(validate_recon_scope_value(&exact_session, &exact_ok).is_ok());
        let subdomain_recon = json!({"scope": {"domains": ["app.example.com"]}});
        assert!(validate_recon_scope_value(&exact_session, &subdomain_recon).is_err());
        let wildcard_recon = json!({"scope": {"domains": ["*.example.com"]}});
        assert!(validate_recon_scope_value(&exact_session, &wildcard_recon).is_err());

        // A CIDR that is only partially covered must be rejected.
        let cidr_session = ScopePolicy {
            cidrs: vec!["10.0.0.0/24".into()],
            ..Default::default()
        };
        let wide_cidr = json!({"scope": {"cidr": ["10.0.0.0/23"]}});
        let err = validate_recon_scope_value(&cidr_session, &wide_cidr).unwrap_err();
        assert!(err.contains("not fully covered"), "{err}");
        let wrong_family = json!({"scope": {"cidr": ["2001:db8::/32"]}});
        assert!(validate_recon_scope_value(&cidr_session, &wrong_family).is_err());

        // Empty and malformed Recon scopes fail closed.
        let empty = json!({"scope": {"domains": [], "ips": [], "cidr": []}});
        let err = validate_recon_scope_value(&cidr_session, &empty).unwrap_err();
        assert!(err.contains("no authorized scope"), "{err}");
        let malformed = json!({"scope": {"domains": "example.com"}});
        let err = validate_recon_scope_value(&cidr_session, &malformed).unwrap_err();
        assert!(err.contains("could not be verified"), "{err}");
        let missing = json!({"project": {"id": "p1"}});
        let err = validate_recon_scope_value(&cidr_session, &missing).unwrap_err();
        assert!(err.contains("could not be verified"), "{err}");
        let invalid_entry = json!({"scope": {"domains": ["not a host"]}});
        let err = validate_recon_scope_value(&cidr_session, &invalid_entry).unwrap_err();
        assert!(err.contains("could not be verified"), "{err}");

        // Port-restricted session scopes cannot be proven to contain a Recon project scope.
        let port_scope = ScopePolicy {
            domains: vec!["example.com".into()],
            ports: vec![443],
            ..Default::default()
        };
        let err = validate_recon_scope_value(
            &port_scope,
            &json!({"scope": {"domains": ["example.com"]}}),
        )
        .unwrap_err();
        assert!(err.contains("ports"), "{err}");

        // allow_ip_direct follows ScopePolicy semantics (disabled by hostname rules).
        let direct = ScopePolicy {
            cidrs: vec!["10.0.0.0/24".into()],
            allow_ip_direct: true,
            ..Default::default()
        };
        assert!(
            validate_recon_scope_value(&direct, &json!({"scope": {"ips": ["192.0.2.5"]}})).is_ok()
        );
        let no_direct = ScopePolicy {
            domains: vec!["example.com".into()],
            allow_ip_direct: true,
            ..Default::default()
        };
        assert!(
            validate_recon_scope_value(&no_direct, &json!({"scope": {"ips": ["192.0.2.5"]}})).is_err()
        );
        // Excluded IP inside a Recon CIDR is rejected.
        let excluded_ip = ScopePolicy {
            cidrs: vec!["10.0.0.0/24".into()],
            exclude_domains: vec!["10.0.0.5".into()],
            ..Default::default()
        };
        let err = validate_recon_scope_value(
            &excluded_ip,
            &json!({"scope": {"cidr": ["10.0.0.0/25"]}}),
        )
        .unwrap_err();
        assert!(err.contains("excluded"), "{err}");
    }
}
