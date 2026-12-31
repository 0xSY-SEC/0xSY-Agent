//! 端口扫描（naabu）：Shodan 公开端口导入 + 授权范围内地址的主动验证 + 资产数据层写入。
//!
//! 工作流程（施工方案第 8 节）：
//! 1. **导入**（`mode=import` / `both`）：调用 `naabu -passive` 从 Shodan InternetDB 获取已公开
//!    的端口信息（不需要 API Key），解析 JSON lines 输出后写入资产数据层：类型
//!    [`AssetKind::PortService`]，来源 `port_scan`，来源记录 detail 为 `shodan`，并记录查询时间。
//! 2. **验证**（`mode=verify` / `both`）：只对授权范围内的地址调用 `naabu` 主动扫描（CONNECT
//!    扫描）确认端口是否仍然开放；开放端口更新验证时间；已有关闭端口不删除，在属性中标记
//!    `status=closed`、`verified=true` 并记录 `last_verified_at` / `closed_at`。
//! 3. **授权范围**：可主动扫描的地址只有两类——授权范围内的域名解析出的 IP，以及用户明确写进
//!    授权范围的网段（`ScopePolicy` 的 `cidrs` / IP 域名规则，复用 `src/scope.rs` 的匹配能力）。
//!    从 Shodan 导入的范围外地址只列出并标注未验证；引擎只在内部选项 `verify_out_of_scope=true`
//!    时扫描范围外地址——该选项只能由 HTTP 接口在用户界面确认（携带确认请求头）后设置，
//!    模型工具入参不提供该开关（固定为 false），每次任务都需要用户重新确认。
//! 4. **安全**：目标地址与端口在拼接进命令行参数前都经过严格格式校验；通过
//!    `tokio::process::Command` 直接传参（不经过 shell），丢弃标准输入；中止时向 naabu 的整个
//!    进程组发送信号（`process_group(0)` + `killpg`）。
//! 5. **运行环境**：只在 WSL / Linux 上运行；未安装 naabu 时返回明确的安装提示，不自动下载安装。
//! 6. **测试**：外部命令调用通过 [`NaabuExecutor`] 接口可替换；测试使用模拟执行器与本地构造
//!    输出，不依赖本机 naabu，也不发起真实端口扫描。

use super::{
    AssetDraft, AssetFilter, AssetKind, AssetNode, AssetSource, AssetSourceRecord, AssetStore,
    DEFAULT_RATE_LIMIT_PER_SEC, address_policy, cancel, now_unix_ms,
};
use crate::browser::policy::BrowserPolicyConfig;
use crate::scope::ScopePolicy;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// 默认常用端口列表（`ports` 未提供时用于主动扫描）。
pub const DEFAULT_PORT_SCAN_PORTS: &str = "21,22,23,25,53,80,110,111,135,139,143,161,389,443,445,465,587,631,993,995,1433,1521,2049,2181,2375,2376,3000,3306,3389,5000,5432,5672,5900,5984,6379,6443,7001,8000,8008,8080,8081,8088,8443,8888,9000,9042,9090,9200,9300,11211,27017,50000";
/// `max_hosts` 默认值。
pub const DEFAULT_MAX_HOSTS: usize = 256;
/// `max_hosts` 硬上限。
pub const MAX_HOSTS_HARD_LIMIT: usize = 1024;
/// 可覆盖 naabu 二进制路径的环境变量（测试或自定义安装位置使用）。
pub const NAABU_BIN_ENV: &str = "OXSY_NAABU_BIN";
/// 未安装 naabu 时的安装提示（不自动下载安装）。
pub const NAABU_INSTALL_HINT: &str = "本机未找到 naabu，请先手动安装并加入 PATH（本工具不会自动下载安装）：go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest，或从 https://github.com/projectdiscovery/naabu/releases 下载二进制。端口扫描仅在 WSL 或 Linux 上运行。";

const MAX_STDOUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 256 * 1024;
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const KILL_WAIT: Duration = Duration::from_secs(2);
const MAX_SUMMARY_LIST: usize = 200;
const MAX_TARGET_ENTRIES: usize = MAX_HOSTS_HARD_LIMIT;

/// 端口扫描模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortScanMode {
    Import,
    Verify,
    Both,
}

impl PortScanMode {
    pub const ALL: [PortScanMode; 3] = [PortScanMode::Import, PortScanMode::Verify, PortScanMode::Both];

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "import" => Some(PortScanMode::Import),
            "verify" => Some(PortScanMode::Verify),
            "both" => Some(PortScanMode::Both),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PortScanMode::Import => "import",
            PortScanMode::Verify => "verify",
            PortScanMode::Both => "both",
        }
    }

    pub fn imports(self) -> bool {
        matches!(self, PortScanMode::Import | PortScanMode::Both)
    }

    pub fn verifies(self) -> bool {
        matches!(self, PortScanMode::Verify | PortScanMode::Both)
    }
}

/// 校验后的扫描目标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanTarget {
    Ip(IpAddr),
    Cidr { network: IpAddr, prefix: u8 },
    Domain(String),
}

/// JSON 入参（工具与 HTTP 接口共用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortScanInput {
    pub targets: Vec<String>,
    pub ports: Option<String>,
    pub mode: PortScanMode,
    pub verify_out_of_scope: bool,
    pub max_hosts: usize,
    pub project_id: Option<String>,
    pub session_id: Option<String>,
}

fn json_string_field(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn json_bool_field(obj: &Map<String, Value>, key: &str, default: bool) -> Result<bool, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(v)) => Ok(*v),
        Some(_) => Err(format!("`{key}` must be a boolean")),
    }
}

/// 解析并校验 `port_scan` HTTP 接口入参（允许声明 `verify_out_of_scope`；处理器必须再校验
/// 用户确认请求头后才可把该值置为 true）。
pub fn parse_port_scan_input(value: &Value) -> Result<PortScanInput, String> {
    parse_port_scan_input_inner(value, true)
}

/// 解析并校验模型工具 `port_scan` 入参：不解析、不接受 `verify_out_of_scope`，该值固定为
/// false（模型不能自行开启范围外主动扫描；范围外验证只能由用户在界面上确认后发起）。
pub fn parse_port_scan_tool_input(value: &Value) -> Result<PortScanInput, String> {
    parse_port_scan_input_inner(value, false)
}

fn parse_port_scan_input_inner(
    value: &Value,
    allow_verify_out_of_scope: bool,
) -> Result<PortScanInput, String> {
    let Some(obj) = value.as_object() else {
        return Err("input must be a JSON object".to_string());
    };
    let mode_raw = obj
        .get("mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "`mode` is required (one of import, verify, both)".to_string())?;
    let mode = PortScanMode::parse(mode_raw)
        .ok_or_else(|| format!("invalid `mode` `{mode_raw}` (expected import, verify or both)"))?;

    let targets = match obj.get("targets") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > MAX_TARGET_ENTRIES {
                return Err(format!("`targets` accepts at most {MAX_TARGET_ENTRIES} entries"));
            }
            let mut out: Vec<String> = Vec::new();
            for item in items {
                let raw = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "`targets` must be an array of non-empty strings (domain, IP or CIDR)".to_string())?;
                validate_target(raw)?;
                if !out.iter().any(|existing| existing.eq_ignore_ascii_case(raw)) {
                    out.push(raw.to_string());
                }
            }
            out
        }
        Some(Value::String(raw)) => {
            // Be forgiving in the UI/CLI: a single comma/space separated string is accepted.
            let mut out: Vec<String> = Vec::new();
            for part in raw.split([',', ' ', '\n', '\t']).map(str::trim).filter(|s| !s.is_empty()) {
                validate_target(part)?;
                if !out.iter().any(|existing| existing.eq_ignore_ascii_case(part)) {
                    out.push(part.to_string());
                }
            }
            if out.len() > MAX_TARGET_ENTRIES {
                return Err(format!("`targets` accepts at most {MAX_TARGET_ENTRIES} entries"));
            }
            out
        }
        Some(_) => return Err("`targets` must be an array of strings (domain, IP or CIDR)".to_string()),
    };

    let ports = match obj.get("ports") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(validate_ports(trimmed)?)
            }
        }
        Some(_) => return Err("`ports` must be a string such as \"80,443,1000-2000\"".to_string()),
    };

    let verify_out_of_scope = if allow_verify_out_of_scope {
        json_bool_field(obj, "verify_out_of_scope", false)?
    } else {
        // Tool path: ignore any model-supplied value; out-of-scope verification is fixed off.
        false
    };
    let max_hosts = match obj.get("max_hosts") {
        None | Some(Value::Null) => DEFAULT_MAX_HOSTS,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("`max_hosts` must be an integer between 1 and {MAX_HOSTS_HARD_LIMIT}"))?;
            if n == 0 || n > MAX_HOSTS_HARD_LIMIT as u64 {
                return Err(format!("`max_hosts` must be an integer between 1 and {MAX_HOSTS_HARD_LIMIT}"));
            }
            n as usize
        }
    };
    let project_id = json_string_field(obj, "project_id")?;
    let session_id = json_string_field(obj, "session_id")?;
    Ok(PortScanInput {
        targets,
        ports,
        mode,
        verify_out_of_scope,
        max_hosts,
        project_id,
        session_id,
    })
}

/// 校验单个目标（域名 / IP / CIDR），拒绝空白、引号、shell 元字符等。
pub fn validate_target(raw: &str) -> Result<ScanTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("目标地址不能为空".to_string());
    }
    if trimmed.len() > 300 {
        return Err(format!("目标地址过长：`{}`", trimmed.chars().take(80).collect::<String>()));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '(' | ')' | '"' | '\'' | '\\' | ','))
    {
        return Err(format!("目标地址包含不支持的字符：`{trimmed}`"));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ScanTarget::Ip(ip));
    }
    if let Some((addr_raw, prefix_raw)) = trimmed.split_once('/') {
        if prefix_raw.contains('/') || addr_raw.is_empty() || prefix_raw.is_empty() {
            return Err(format!("网段格式不合法：`{trimmed}`"));
        }
        let network = addr_raw
            .parse::<IpAddr>()
            .map_err(|_| format!("网段地址不合法：`{trimmed}`"))?;
        let prefix = prefix_raw
            .parse::<u8>()
            .map_err(|_| format!("网段前缀不合法：`{trimmed}`"))?;
        let max_prefix = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(format!("网段前缀超出范围：`{trimmed}`"));
        }
        return Ok(ScanTarget::Cidr { network, prefix });
    }
    let host = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if !valid_domain_name(&host) {
        return Err(format!("目标 `{trimmed}` 不是合法的域名、IP 或网段"));
    }
    Ok(ScanTarget::Domain(host))
}

fn valid_domain_name(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.contains("..") {
        return false;
    }
    if !host.contains('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

/// 校验并规范化端口列表（`80,443,1000-2000`）。
pub fn validate_ports(raw: &str) -> Result<String, String> {
    let ranges = parse_port_ranges(raw)?;
    let mut parts: Vec<String> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if start == end {
            parts.push(start.to_string());
        } else {
            parts.push(format!("{start}-{end}"));
        }
    }
    Ok(parts.join(","))
}

fn parse_port_ranges(raw: &str) -> Result<Vec<(u16, u16)>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("端口列表不能为空".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(format!("端口列表包含不支持的空白或控制字符：`{trimmed}`"));
    }
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    let mut total: usize = 0;
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return Err(format!("端口列表格式不合法：`{trimmed}`"));
        }
        let (start, end) = if let Some((a, b)) = token.split_once('-') {
            if b.contains('-') {
                return Err(format!("端口范围格式不合法：`{token}`"));
            }
            let start = parse_port_number(a, token)?;
            let end = parse_port_number(b, token)?;
            if start > end {
                return Err(format!("端口范围起止颠倒：`{token}`"));
            }
            (start, end)
        } else {
            let port = parse_port_number(token, token)?;
            (port, port)
        };
        total = total.saturating_add((end - start) as usize + 1);
        if total > 65_535 {
            return Err("端口列表展开后超过 65535 个端口".to_string());
        }
        if ranges.len() >= 1024 {
            return Err("端口列表条目过多".to_string());
        }
        ranges.push((start, end));
    }
    if ranges.is_empty() {
        return Err("端口列表不能为空".to_string());
    }
    Ok(ranges)
}

fn parse_port_number(raw: &str, whole: &str) -> Result<u16, String> {
    if raw.is_empty() || raw.len() > 5 || !raw.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("端口格式不合法：`{whole}`"));
    }
    let value: u32 = raw
        .parse()
        .map_err(|_| format!("端口格式不合法：`{whole}`"))?;
    if value == 0 || value > 65_535 {
        return Err(format!("端口超出范围（1-65535）：`{whole}`"));
    }
    Ok(value as u16)
}

/// 把已校验的端口列表展开为具体端口数组（用于验证时判断哪些已知端口没有被扫描到）。
pub fn expand_ports(raw: &str) -> Result<Vec<u16>, String> {
    let ranges = parse_port_ranges(raw)?;
    let mut ports: Vec<u16> = Vec::new();
    for (start, end) in ranges {
        for port in start..=end {
            ports.push(port);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// 展开 CIDR（受 `max_hosts` 限制，超过上限直接报错而不是静默截断）。
fn expand_cidr(network: IpAddr, prefix: u8, max_hosts: usize) -> Result<Vec<IpAddr>, String> {
    match network {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(format!("IPv4 前缀超出范围：/{prefix}"));
            }
            let host_bits = 32 - prefix as u32;
            let count = 1u64 << host_bits;
            if count > max_hosts as u64 {
                return Err(format!(
                    "目标网段 {} 展开后共 {count} 个地址，超过 max_hosts 上限 {max_hosts}",
                    network
                ));
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            let base = u32::from(v4) & mask;
            let mut out = Vec::with_capacity(count as usize);
            for offset in 0..count {
                out.push(IpAddr::V4(Ipv4Addr::from(base.wrapping_add(offset as u32))));
            }
            Ok(out)
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(format!("IPv6 前缀超出范围：/{prefix}"));
            }
            let host_bits = 128 - prefix as u32;
            if host_bits > 64 {
                return Err(format!(
                    "目标网段 {network}/{prefix} 地址数量过大，超过 max_hosts 上限 {max_hosts}"
                ));
            }
            let count = 1u128 << host_bits;
            if count > max_hosts as u128 {
                return Err(format!(
                    "目标网段 {network}/{prefix} 展开后共 {count} 个地址，超过 max_hosts 上限 {max_hosts}"
                ));
            }
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            let base = u128::from(v6) & mask;
            let mut out = Vec::with_capacity(count as usize);
            for offset in 0..count {
                out.push(IpAddr::V6(Ipv6Addr::from(base.wrapping_add(offset))));
            }
            Ok(out)
        }
    }
}

async fn resolve_host_ips(host: &str, cancel_flag: Option<&Arc<AtomicBool>>) -> Vec<IpAddr> {
    let lookup = cancel::race(
        cancel_flag,
        tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, 0))),
    )
    .await;
    let mut out: Vec<IpAddr> = Vec::new();
    if let Ok(Ok(Ok(addrs))) = lookup {
        for addr in addrs {
            let ip = addr.ip();
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

fn scope_domain_hostname(entry: &str) -> Option<String> {
    let raw = entry.trim();
    if raw.is_empty() || raw.contains('*') {
        // Wildcards cannot be enumerated; in-scope target domains are resolved separately.
        return None;
    }
    let host = if raw.contains("://") {
        url::Url::parse(raw).ok()?.host_str()?.to_string()
    } else {
        raw.split(['/', ':', '?', '#']).next()?.to_string()
    };
    let host = host.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains('*') || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(host)
}

struct ScopeAuthorizer {
    scope: Option<ScopePolicy>,
    resolved_ips: HashSet<IpAddr>,
}

impl ScopeAuthorizer {
    async fn build(scope: Option<&ScopePolicy>, extra_domains: &[String]) -> Self {
        let Some(active) = scope.filter(|s| s.is_enforced()).cloned() else {
            return Self { scope: None, resolved_ips: HashSet::new() };
        };
        let mut names: Vec<String> = Vec::new();
        for entry in &active.domains {
            if let Some(host) = scope_domain_hostname(entry) {
                names.push(host);
            }
        }
        for domain in extra_domains {
            let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if !host.is_empty() && active.host_in_scope(&host) && !names.contains(&host) {
                names.push(host);
            }
        }
        names.sort();
        names.dedup();
        let mut resolved_ips: HashSet<IpAddr> = HashSet::new();
        for name in names {
            for ip in resolve_host_ips(&name, None).await {
                resolved_ips.insert(ip);
            }
        }
        Self { scope: Some(active), resolved_ips }
    }

    fn is_authorized_ip(&self, ip: IpAddr) -> bool {
        let Some(scope) = &self.scope else {
            return true;
        };
        if self.resolved_ips.contains(&ip) {
            return true;
        }
        scope.host_in_scope(&ip.to_string())
    }

    fn is_authorized_address(&self, address: &str) -> bool {
        let trimmed = address.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return self.is_authorized_ip(ip);
        }
        match &self.scope {
            None => true,
            Some(scope) => scope.host_in_scope(trimmed.trim_end_matches('.')),
        }
    }
}

// ---------------------------------------------------------------------------
// naabu 命令与执行器接口
// ---------------------------------------------------------------------------

/// naabu 输出中的一条开放端口记录（只保留结构化字段，不把原始输出交给模型）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NaabuOpenPort {
    pub ip: Option<String>,
    pub host: Option<String>,
    pub port: u16,
    pub protocol: String,
}

impl NaabuOpenPort {
    pub fn address(&self) -> Option<&str> {
        self.ip.as_deref().or(self.host.as_deref())
    }
}

fn normalize_domain_candidate(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    valid_domain_name(&host).then_some(host)
}

fn canonical_address(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    normalize_domain_candidate(trimmed)
}

/// 解析 naabu `-json` 输出（JSON lines）。每行必须是 JSON 对象且包含合法 `port` 与 `ip`/`host`。
pub fn parse_naabu_output(stdout: &str) -> Result<Vec<NaabuOpenPort>, String> {
    let mut out: Vec<NaabuOpenPort> = Vec::new();
    let mut seen: HashSet<(String, u16, String)> = HashSet::new();
    for (index, line) in stdout.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(trimmed)
            .map_err(|err| format!("naabu 输出第 {} 行不是合法 JSON：{err}", index + 1))?;
        let Some(obj) = value.as_object() else {
            return Err(format!("naabu 输出第 {} 行不是 JSON 对象", index + 1));
        };
        let port_value = match obj.get("port") {
            Some(Value::Number(n)) => n.as_u64(),
            Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
            _ => None,
        };
        let port = port_value
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0)
            .ok_or_else(|| format!("naabu 输出第 {} 行缺少合法 port", index + 1))?;
        let ip = obj
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(|ip| ip.to_string());
        let host = obj
            .get("host")
            .and_then(Value::as_str)
            .and_then(canonical_address);
        if ip.is_none() && host.is_none() {
            return Err(format!("naabu 输出第 {} 行缺少合法 ip 或 host", index + 1));
        }
        let protocol = obj
            .get("protocol")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "tcp".to_string());
        let address_key = ip.clone().or_else(|| host.clone()).unwrap_or_default();
        if seen.insert((address_key, port, protocol.clone())) {
            out.push(NaabuOpenPort { ip, host, port, protocol });
        }
    }
    Ok(out)
}

/// naabu 调用类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NaabuScanKind {
    /// Shodan InternetDB 被动导入（`-passive`，不需要 API Key，不直接连接目标）。
    Passive,
    /// 主动端口扫描（仅授权范围内地址 / 用户确认的范围外地址）。
    Active,
}

/// 一次 naabu 调用请求。
#[derive(Debug, Clone)]
pub struct NaabuRequest {
    pub kind: NaabuScanKind,
    /// 已校验的主机列表（IP 或域名；CIDR 必须先展开）。
    pub hosts: Vec<String>,
    /// 主动扫描端口列表（`Passive` 时忽略）。
    pub ports: Option<String>,
    /// 每秒数据包速率（传给 `-rate`）。
    pub rate_per_sec: u32,
    pub cancel_flag: Option<Arc<AtomicBool>>,
}

/// 一次 naabu 调用输出（仍为 JSON lines 文本，由 [`parse_naabu_output`] 解析后写入资产层）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NaabuOutput {
    pub stdout: String,
    pub stderr: String,
}

/// naabu 执行错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NaabuError {
    NotInstalled { hint: String },
    UnsupportedPlatform,
    InvalidRequest(String),
    Spawn(String),
    Failed { message: String },
    Cancelled,
}

impl std::fmt::Display for NaabuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NaabuError::NotInstalled { hint } => f.write_str(hint),
            NaabuError::UnsupportedPlatform => {
                f.write_str("端口扫描仅支持 WSL 或 Linux 环境（当前平台不受支持）")
            }
            NaabuError::InvalidRequest(msg) => write!(f, "naabu 参数不合法：{msg}"),
            NaabuError::Spawn(msg) => write!(f, "无法启动 naabu：{msg}"),
            NaabuError::Failed { message } => write!(f, "naabu 执行失败：{message}"),
            NaabuError::Cancelled => f.write_str("naabu 扫描已取消"),
        }
    }
}

impl std::error::Error for NaabuError {}

/// 可替换的 naabu 执行器接口（测试中用模拟实现返回构造输出）。
#[async_trait]
pub trait NaabuExecutor: Send + Sync {
    async fn run(&self, request: NaabuRequest) -> Result<NaabuOutput, NaabuError>;
}

/// 构造 naabu 命令行参数（不经过 shell；主机与端口在拼接前再次严格校验）。
pub fn build_naabu_args(request: &NaabuRequest) -> Result<Vec<String>, String> {
    if request.hosts.is_empty() {
        return Err("没有可扫描的目标地址".to_string());
    }
    if request.hosts.len() > MAX_HOSTS_HARD_LIMIT {
        return Err(format!(
            "目标地址数量超过 max_hosts 上限 {MAX_HOSTS_HARD_LIMIT}"
        ));
    }
    let mut hosts: Vec<String> = Vec::with_capacity(request.hosts.len());
    for raw in &request.hosts {
        match validate_target(raw)? {
            ScanTarget::Ip(ip) => hosts.push(ip.to_string()),
            ScanTarget::Domain(host) => hosts.push(host),
            ScanTarget::Cidr { .. } => {
                return Err("命令目标必须是已展开的 IP 或域名，不接受 CIDR".to_string());
            }
        }
    }
    let hosts_arg = hosts.join(",");
    let mut args: Vec<String> = Vec::new();
    match request.kind {
        NaabuScanKind::Passive => {
            args.push("-passive".to_string());
            args.push("-json".to_string());
            args.push("-silent".to_string());
            args.push("-duc".to_string());
            args.push("-no-stdin".to_string());
            args.push("-host".to_string());
            args.push(hosts_arg);
        }
        NaabuScanKind::Active => {
            let ports = validate_ports(request.ports.as_deref().unwrap_or(DEFAULT_PORT_SCAN_PORTS))?;
            let rate = request.rate_per_sec.max(1);
            args.push("-json".to_string());
            args.push("-silent".to_string());
            args.push("-duc".to_string());
            args.push("-no-stdin".to_string());
            args.push("-host".to_string());
            args.push(hosts_arg);
            args.push("-p".to_string());
            args.push(ports);
            args.push("-rate".to_string());
            args.push(rate.to_string());
            args.push("-scan-type".to_string());
            args.push("c".to_string());
        }
    }
    Ok(args)
}

/// 在 PATH 中查找 naabu 可执行文件。
pub fn find_naabu_in_path(path_var: Option<&OsStr>) -> Option<PathBuf> {
    let path_var = path_var?;
    for dir in std::env::split_paths(path_var) {
        let candidate = dir.join("naabu");
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// 真实系统执行器：通过命令行调用 naabu；独立进程组，取消时结束整个进程组。
pub struct SystemNaabu {
    binary: Option<PathBuf>,
}

impl Default for SystemNaabu {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemNaabu {
    pub fn new() -> Self {
        Self { binary: None }
    }

    /// 指定 naabu 二进制路径（测试/自定义安装位置使用）。
    pub fn with_binary(path: impl Into<PathBuf>) -> Self {
        Self { binary: Some(path.into()) }
    }

    fn resolve_binary(&self) -> Result<PathBuf, NaabuError> {
        #[cfg(not(unix))]
        {
            return Err(NaabuError::UnsupportedPlatform);
        }
        #[cfg(unix)]
        {
            if let Some(binary) = &self.binary {
                return if is_executable_file(binary) {
                    Ok(binary.clone())
                } else {
                    Err(NaabuError::NotInstalled { hint: NAABU_INSTALL_HINT.to_string() })
                };
            }
            if let Some(env_binary) = std::env::var_os(NAABU_BIN_ENV)
                .map(PathBuf::from)
                .filter(|p| !p.as_os_str().is_empty())
            {
                return if is_executable_file(&env_binary) {
                    Ok(env_binary)
                } else {
                    Err(NaabuError::NotInstalled { hint: NAABU_INSTALL_HINT.to_string() })
                };
            }
            find_naabu_in_path(std::env::var_os("PATH").as_deref())
                .ok_or_else(|| NaabuError::NotInstalled { hint: NAABU_INSTALL_HINT.to_string() })
        }
    }
}

#[cfg(unix)]
fn kill_process_group(pid: Option<u32>, force: bool) {
    use nix::sys::signal::{killpg, Signal};
    use nix::unistd::Pid;
    let Some(pid) = pid else { return };
    let signal = if force { Signal::SIGKILL } else { Signal::SIGTERM };
    let _ = killpg(Pid::from_raw(pid as i32), signal);
}

#[cfg(not(unix))]
fn kill_process_group(_pid: Option<u32>, _force: bool) {}

async fn read_limited<R: tokio::io::AsyncRead + Unpin>(reader: Option<R>, limit: usize) -> String {
    let Some(reader) = reader else {
        return String::new();
    };
    let mut buf: Vec<u8> = Vec::new();
    let mut reader = reader.take(limit as u64);
    let _ = reader.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).into_owned()
}

#[async_trait]
impl NaabuExecutor for SystemNaabu {
    async fn run(&self, request: NaabuRequest) -> Result<NaabuOutput, NaabuError> {
        if request
            .cancel_flag
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Err(NaabuError::Cancelled);
        }
        let binary = self.resolve_binary()?;
        let args = build_naabu_args(&request).map_err(NaabuError::InvalidRequest)?;
        #[cfg(not(unix))]
        {
            let _ = (binary, args);
            return Err(NaabuError::UnsupportedPlatform);
        }
        #[cfg(unix)]
        {
            let mut command = tokio::process::Command::new(&binary);
            command
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .process_group(0)
                // Run from the system temp dir so naabu resume/config artifacts never land in
                // the user's working directory (stream/passive mode disables resume anyway).
                .current_dir(std::env::temp_dir());
            let mut child = command.spawn().map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    NaabuError::NotInstalled { hint: NAABU_INSTALL_HINT.to_string() }
                } else {
                    NaabuError::Spawn(err.to_string())
                }
            })?;
            let pid = child.id();
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let stdout_task = tokio::spawn(read_limited(stdout, MAX_STDOUT_BYTES));
            let stderr_task = tokio::spawn(read_limited(stderr, MAX_STDERR_BYTES));
            let status = loop {
                if request
                    .cancel_flag
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::SeqCst))
                {
                    kill_process_group(pid, false);
                    match tokio::time::timeout(KILL_WAIT, child.wait()).await {
                        Ok(_) => {}
                        Err(_) => {
                            kill_process_group(pid, true);
                            let _ = child.wait().await;
                        }
                    }
                    // Dropping the detached reader tasks closes the pipes once the group exits.
                    return Err(NaabuError::Cancelled);
                }
                match tokio::time::timeout(Duration::from_millis(100), child.wait()).await {
                    Ok(Ok(status)) => break status,
                    Ok(Err(err)) => {
                        kill_process_group(pid, true);
                        return Err(NaabuError::Spawn(format!("等待 naabu 进程失败：{err}")));
                    }
                    Err(_) => continue,
                }
            };
            let stdout_text = stdout_task.await.unwrap_or_default();
            let stderr_text = stderr_task.await.unwrap_or_default();
            if !status.success() {
                let code = status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string());
                let excerpt: String = stderr_text.trim().chars().take(500).collect();
                return Err(NaabuError::Failed {
                    message: if excerpt.is_empty() {
                        format!("退出码 {code}")
                    } else {
                        format!("退出码 {code}：{excerpt}")
                    },
                });
            }
            Ok(NaabuOutput { stdout: stdout_text, stderr: stderr_text })
        }
    }
}

// ---------------------------------------------------------------------------
// 端口扫描引擎（导入、验证、资产写入）
// ---------------------------------------------------------------------------

/// 端口扫描选项。
#[derive(Clone)]
pub struct PortScanOptions {
    pub targets: Vec<String>,
    pub ports: Option<String>,
    pub mode: PortScanMode,
    pub verify_out_of_scope: bool,
    pub max_hosts: usize,
    pub rate_per_sec: f64,
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub scope: Option<ScopePolicy>,
    /// URL safety policy (determines whether internal/management addresses may be probed).
    pub policy: BrowserPolicyConfig,
    pub cancel_flag: Option<Arc<AtomicBool>>,
    pub progress: Option<ProgressCallback>,
}

impl Default for PortScanOptions {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            ports: None,
            mode: PortScanMode::Both,
            verify_out_of_scope: false,
            max_hosts: DEFAULT_MAX_HOSTS,
            rate_per_sec: DEFAULT_RATE_LIMIT_PER_SEC,
            project_id: None,
            session_id: None,
            scope: None,
            policy: BrowserPolicyConfig::default(),
            cancel_flag: None,
            progress: None,
        }
    }
}

impl std::fmt::Debug for PortScanOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortScanOptions")
            .field("targets", &self.targets)
            .field("ports", &self.ports)
            .field("mode", &self.mode)
            .field("verify_out_of_scope", &self.verify_out_of_scope)
            .field("max_hosts", &self.max_hosts)
            .field("rate_per_sec", &self.rate_per_sec)
            .field("project_id", &self.project_id)
            .field("session_id", &self.session_id)
            .field("scope_enforced", &self.scope.as_ref().is_some_and(|s| s.is_enforced()))
            .field("block_private", &self.policy.block_private)
            .finish()
    }
}

/// 进度回调。
pub type ProgressCallback = Arc<dyn Fn(PortScanProgress) + Send + Sync>;

/// 端口扫描进度。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortScanProgress {
    pub done: usize,
    pub total: usize,
    pub percent: u32,
    pub message: String,
}

impl PortScanProgress {
    pub fn new(done: usize, total: usize, message: impl Into<String>) -> Self {
        let total = total.max(1);
        let percent = ((done.min(total) * 100) / total) as u32;
        Self { done, total, percent, message: message.into() }
    }
}

fn emit_progress(options: &PortScanOptions, done: usize, total: usize, message: &str) {
    if let Some(callback) = &options.progress {
        callback(PortScanProgress::new(done, total, message));
    }
}

/// 一条端口结果摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortScanRecord {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub status: String,
    pub in_scope: bool,
}

/// 端口扫描结果摘要（返回给工具/调用方；不包含 naabu 原始输出）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortScanSummary {
    pub mode: String,
    pub imported: usize,
    pub verified: usize,
    pub open: usize,
    pub closed: usize,
    pub unverified: usize,
    pub unverified_addresses: Vec<String>,
    pub open_ports: Vec<PortScanRecord>,
    pub closed_ports: Vec<PortScanRecord>,
    pub messages: Vec<String>,
    pub truncated: bool,
}

/// 端口扫描错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortScanError {
    Cancelled,
    InvalidInput(String),
    InputTooLarge(String),
    Parse(String),
    Naabu(NaabuError),
}

impl From<NaabuError> for PortScanError {
    fn from(err: NaabuError) -> Self {
        match err {
            NaabuError::Cancelled => PortScanError::Cancelled,
            other => PortScanError::Naabu(other),
        }
    }
}

impl std::fmt::Display for PortScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PortScanError::Cancelled => f.write_str("端口扫描已取消"),
            PortScanError::InvalidInput(msg) => f.write_str(msg),
            PortScanError::InputTooLarge(msg) => f.write_str(msg),
            PortScanError::Parse(msg) => f.write_str(msg),
            PortScanError::Naabu(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for PortScanError {}

/// 生成端口服务节点标识值（IPv4: `ip:port`，IPv6: `[ip]:port`，域名: `host:port`）。
pub fn port_service_value(address: &str, port: u16) -> String {
    let trimmed = address.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => format!("{v4}:{port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        }
    } else {
        format!("{}:{port}", trimmed.trim_end_matches('.').to_ascii_lowercase())
    }
}

/// 从节点标识值解析 `(address, port)`。
pub fn parse_port_service_value(value: &str) -> Option<(String, u16)> {
    let trimmed = value.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, port_part) = rest.split_once("]:")?;
        let ip = ip.parse::<IpAddr>().ok()?.to_string();
        let port = port_part.parse::<u16>().ok().filter(|p| *p > 0)?;
        return Some((ip, port));
    }
    let (addr, port_part) = trimmed.rsplit_once(':')?;
    if addr.is_empty() || addr.contains(':') {
        return None;
    }
    let port = port_part.parse::<u16>().ok().filter(|p| *p > 0)?;
    Some((addr.trim_end_matches('.').to_ascii_lowercase(), port))
}

#[derive(Clone)]
struct PortAssetInfo {
    ip: String,
    port: u16,
    status: String,
    verified: bool,
}

fn parse_port_asset_node(node: &AssetNode) -> Option<PortAssetInfo> {
    let mut ip = node
        .attributes
        .get("ip")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut port = node
        .attributes
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0);
    if ip.is_none() || port.is_none() {
        if let Some((value_ip, value_port)) = parse_port_service_value(&node.value) {
            ip.get_or_insert(value_ip);
            port.get_or_insert(value_port);
        }
    }
    let ip = canonical_address(&ip?)?;
    let port = port?;
    let status = node
        .attributes
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unverified")
        .to_string();
    let verified = node
        .attributes
        .get("verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Some(PortAssetInfo { ip, port, status, verified })
}

fn load_existing_assets(
    store: &AssetStore,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> Vec<AssetNode> {
    let unassigned = project_id.is_none() && session_id.is_none();
    let filter = AssetFilter {
        project_id: project_id.map(str::to_string),
        session_id: session_id.map(str::to_string),
        unassigned,
        limit: usize::MAX,
        ..Default::default()
    };
    store.list(&filter).0
}

fn build_port_maps(
    assets: &[AssetNode],
) -> (BTreeMap<String, PortAssetInfo>, BTreeMap<String, BTreeSet<u16>>) {
    let mut by_value: BTreeMap<String, PortAssetInfo> = BTreeMap::new();
    let mut ports_by_addr: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    for node in assets {
        if node.kind != AssetKind::PortService {
            continue;
        }
        let Some(info) = parse_port_asset_node(node) else { continue };
        let value = port_service_value(&info.ip, info.port);
        ports_by_addr.entry(info.ip.clone()).or_default().insert(info.port);
        by_value.insert(value, info);
    }
    (by_value, ports_by_addr)
}

fn existing_import_addresses(assets: &[AssetNode]) -> BTreeSet<String> {
    let mut addrs: BTreeSet<String> = BTreeSet::new();
    for node in assets {
        if node.kind != AssetKind::PortService {
            continue;
        }
        if let Some(info) = parse_port_asset_node(node) {
            addrs.insert(info.ip);
        }
    }
    addrs
}

fn format_ports_set(ports: &BTreeSet<u16>) -> String {
    ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
}

fn is_cancelled(options: &PortScanOptions) -> bool {
    options
        .cancel_flag
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::SeqCst))
}

async fn expand_targets(
    targets: &[ScanTarget],
    max_hosts: usize,
    messages: &mut Vec<String>,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<Vec<IpAddr>, PortScanError> {
    let mut ips: Vec<IpAddr> = Vec::new();
    let mut seen: HashSet<IpAddr> = HashSet::new();
    for target in targets {
        if cancel::is_cancelled(cancel_flag) {
            return Err(PortScanError::Cancelled);
        }
        match target {
            ScanTarget::Ip(ip) => {
                if seen.insert(*ip) {
                    ips.push(*ip);
                }
            }
            ScanTarget::Cidr { network, prefix } => {
                let expanded = expand_cidr(*network, *prefix, max_hosts)
                    .map_err(PortScanError::InputTooLarge)?;
                for ip in expanded {
                    if seen.insert(ip) {
                        ips.push(ip);
                    }
                }
            }
            ScanTarget::Domain(domain) => {
                let resolved = resolve_host_ips(domain, cancel_flag).await;
                if cancel::is_cancelled(cancel_flag) {
                    return Err(PortScanError::Cancelled);
                }
                if resolved.is_empty() {
                    messages.push(format!("无法解析目标域名 {domain}，已跳过"));
                }
                for ip in resolved {
                    if seen.insert(ip) {
                        ips.push(ip);
                    }
                }
            }
        }
        if ips.len() > max_hosts {
            return Err(PortScanError::InputTooLarge(format!(
                "目标地址数量超过 max_hosts 上限 {max_hosts}，请缩小目标范围"
            )));
        }
    }
    if ips.len() > max_hosts {
        return Err(PortScanError::InputTooLarge(format!(
            "目标地址数量超过 max_hosts 上限 {max_hosts}，请缩小目标范围"
        )));
    }
    Ok(ips)
}

fn push_record(list: &mut Vec<PortScanRecord>, summary_truncated: &mut bool, record: PortScanRecord) {
    if list.len() < MAX_SUMMARY_LIST {
        list.push(record);
    } else {
        *summary_truncated = true;
    }
}

/// 执行一次端口扫描（导入 / 验证 / both），结果写入 `store`。
pub async fn run_port_scan(
    store: &AssetStore,
    executor: &dyn NaabuExecutor,
    options: &PortScanOptions,
) -> Result<PortScanSummary, PortScanError> {
    if is_cancelled(options) {
        return Err(PortScanError::Cancelled);
    }
    let max_hosts = if options.max_hosts == 0 || options.max_hosts > MAX_HOSTS_HARD_LIMIT {
        return Err(PortScanError::InvalidInput(format!(
            "max_hosts 必须在 1..={MAX_HOSTS_HARD_LIMIT} 之间"
        )));
    } else {
        options.max_hosts
    };
    let ports_override = match options
        .ports
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(validate_ports(raw).map_err(PortScanError::InvalidInput)?),
        None => None,
    };
    let mut parsed_targets: Vec<ScanTarget> = Vec::new();
    for raw in &options.targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        parsed_targets.push(validate_target(trimmed).map_err(PortScanError::InvalidInput)?);
    }
    if parsed_targets.len() > MAX_TARGET_ENTRIES {
        return Err(PortScanError::InputTooLarge(format!(
            "目标条目数量超过上限 {MAX_TARGET_ENTRIES}"
        )));
    }
    let mode = options.mode;
    let rate_u32 = if options.rate_per_sec.is_finite() && options.rate_per_sec > 0.0 {
        options.rate_per_sec.round().clamp(1.0, 1_000_000.0) as u32
    } else {
        DEFAULT_RATE_LIMIT_PER_SEC.round().max(1.0) as u32
    };

    let mut summary = PortScanSummary {
        mode: mode.as_str().to_string(),
        ..Default::default()
    };
    let mut messages: Vec<String> = Vec::new();

    let target_domains: Vec<String> = parsed_targets
        .iter()
        .filter_map(|t| match t {
            ScanTarget::Domain(d) => Some(d.clone()),
            _ => None,
        })
        .collect();
    let authorizer = ScopeAuthorizer::build(options.scope.as_ref(), &target_domains).await;
    let explicit_ips = if parsed_targets.is_empty() {
        Vec::new()
    } else {
        expand_targets(
            &parsed_targets,
            max_hosts,
            &mut messages,
            options.cancel_flag.as_ref(),
        )
        .await?
    };
    if !parsed_targets.is_empty() && explicit_ips.is_empty() {
        messages.push("提供的 targets 没有解析出任何可扫描地址".to_string());
    }

    emit_progress(options, 0, 1, "正在解析目标");

    let mut out_of_scope_import: BTreeSet<String> = BTreeSet::new();
    let mut imported_addresses: BTreeSet<String> = BTreeSet::new();

    // ---- 1. Shodan 被动导入 ----
    if mode.imports() {
        let hosts: Vec<String> = if !explicit_ips.is_empty() {
            explicit_ips.iter().map(|ip| ip.to_string()).collect()
        } else {
            let existing = load_existing_assets(
                store,
                options.project_id.as_deref(),
                options.session_id.as_deref(),
            );
            let addrs = existing_import_addresses(&existing);
            if addrs.len() > max_hosts {
                return Err(PortScanError::InputTooLarge(format!(
                    "已导入地址数量 {} 超过 max_hosts 上限 {max_hosts}",
                    addrs.len()
                )));
            }
            addrs.into_iter().collect()
        };
        if hosts.is_empty() {
            return Err(PortScanError::InvalidInput(
                "import 需要提供 targets，或资产库中已有可导入的地址".to_string(),
            ));
        }
        if is_cancelled(options) {
            return Err(PortScanError::Cancelled);
        }
        emit_progress(options, 0, if mode.verifies() { 2 } else { 1 }, "正在从 Shodan 导入公开端口");
        let request = NaabuRequest {
            kind: NaabuScanKind::Passive,
            hosts,
            ports: None,
            rate_per_sec: rate_u32,
            cancel_flag: options.cancel_flag.clone(),
        };
        let output = executor.run(request).await.map_err(PortScanError::from)?;
        if is_cancelled(options) {
            return Err(PortScanError::Cancelled);
        }
        let open_ports = parse_naabu_output(&output.stdout).map_err(PortScanError::Parse)?;
        let existing = load_existing_assets(
            store,
            options.project_id.as_deref(),
            options.session_id.as_deref(),
        );
        let (existing_by_value, _) = build_port_maps(&existing);
        let now = now_unix_ms();
        for port in open_ports {
            if is_cancelled(options) {
                return Err(PortScanError::Cancelled);
            }
            let Some(raw_addr) = port.address() else { continue };
            let Some(addr) = canonical_address(raw_addr) else {
                messages.push(format!("忽略无法识别的导入地址 `{raw_addr}`"));
                continue;
            };
            let value = port_service_value(&addr, port.port);
            let in_scope = authorizer.is_authorized_address(&addr);
            let mut attrs = Map::new();
            attrs.insert("ip".to_string(), json!(addr));
            attrs.insert("port".to_string(), json!(port.port));
            attrs.insert("protocol".to_string(), json!(port.protocol));
            attrs.insert("in_scope".to_string(), json!(in_scope));
            attrs.insert("import_source".to_string(), json!("shodan"));
            attrs.insert("imported_at".to_string(), json!(now));
            address_policy::mark_internal_ip_attribute(&mut attrs, &addr);
            if let Some(existing) = existing_by_value.get(&value) {
                attrs.insert("status".to_string(), json!(existing.status));
                attrs.insert("verified".to_string(), json!(existing.verified));
            } else {
                attrs.insert("status".to_string(), json!("unverified"));
                attrs.insert("verified".to_string(), json!(false));
            }
            let record = AssetSourceRecord::new(
                AssetSource::PortScan,
                Some("shodan"),
                "Shodan 公开端口导入（naabu -passive）",
            );
            let draft = AssetDraft::new(AssetKind::PortService, value, record)
                .with_label(format!("{addr}:{}", port.port))
                .with_attributes(attrs)
                .with_owner(options.project_id.clone(), options.session_id.clone())
                .with_seen_at(now);
            if store.upsert(draft).is_some() {
                summary.imported += 1;
            }
            imported_addresses.insert(addr.clone());
            if !in_scope {
                out_of_scope_import.insert(addr);
            }
        }
        emit_progress(
            options,
            1,
            if mode.verifies() { 2 } else { 1 },
            "Shodan 导入完成",
        );
    }

    // ---- 2. 主动验证 ----
    let mut unverified_skipped: BTreeSet<String> = BTreeSet::new();
    if mode.verifies() {
        if is_cancelled(options) {
            return Err(PortScanError::Cancelled);
        }
        let existing = load_existing_assets(
            store,
            options.project_id.as_deref(),
            options.session_id.as_deref(),
        );
        let (existing_by_value, existing_ports_by_addr) = build_port_maps(&existing);
        let verify_addresses: Vec<String> = if !explicit_ips.is_empty() {
            if mode == PortScanMode::Both {
                imported_addresses.iter().cloned().collect()
            } else {
                explicit_ips.iter().map(|ip| ip.to_string()).collect()
            }
        } else if mode == PortScanMode::Both {
            imported_addresses.iter().cloned().collect()
        } else {
            let addrs = existing_import_addresses(&existing);
            if addrs.len() > max_hosts {
                return Err(PortScanError::InputTooLarge(format!(
                    "已导入地址数量 {} 超过 max_hosts 上限 {max_hosts}",
                    addrs.len()
                )));
            }
            addrs.into_iter().collect()
        };

        let mut scan_plan: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
        let mut planned_addresses: BTreeSet<String> = BTreeSet::new();
        for addr in verify_addresses {
            if is_cancelled(options) {
                return Err(PortScanError::Cancelled);
            }
            if !address_policy::policy_allows_ip(&options.policy, &addr) {
                unverified_skipped.insert(addr);
                continue;
            }
            let in_scope = authorizer.is_authorized_address(&addr);
            if !in_scope && !options.verify_out_of_scope {
                unverified_skipped.insert(addr);
                continue;
            }
            if planned_addresses.insert(addr.clone()) && planned_addresses.len() > max_hosts {
                return Err(PortScanError::InputTooLarge(format!(
                    "待验证地址数量超过 max_hosts 上限 {max_hosts}"
                )));
            }
            let ports_str = if let Some(ports) = &ports_override {
                ports.clone()
            } else if let Some(ports) = existing_ports_by_addr.get(&addr).filter(|s| !s.is_empty()) {
                format_ports_set(ports)
            } else {
                validate_ports(DEFAULT_PORT_SCAN_PORTS)
                    .expect("DEFAULT_PORT_SCAN_PORTS is valid")
            };
            scan_plan.entry(ports_str).or_default().push((addr, in_scope));
        }

        let base_done = if mode.imports() { 1 } else { 0 };
        let total_steps = base_done + scan_plan.len().max(1);
        emit_progress(options, base_done, total_steps, "正在主动验证端口");

        for (index, (ports_str, group)) in scan_plan.iter().enumerate() {
            if is_cancelled(options) {
                return Err(PortScanError::Cancelled);
            }
            let hosts: Vec<String> = group.iter().map(|(addr, _)| addr.clone()).collect();
            let request = NaabuRequest {
                kind: NaabuScanKind::Active,
                hosts,
                ports: Some(ports_str.clone()),
                rate_per_sec: rate_u32,
                cancel_flag: options.cancel_flag.clone(),
            };
            emit_progress(
                options,
                base_done + index,
                total_steps,
                &format!("正在验证端口（{}/{}）", index + 1, scan_plan.len()),
            );
            let output = executor.run(request).await.map_err(PortScanError::from)?;
            if is_cancelled(options) {
                return Err(PortScanError::Cancelled);
            }
            let open_ports = parse_naabu_output(&output.stdout).map_err(PortScanError::Parse)?;
            let mut open_by_addr: HashMap<String, BTreeMap<u16, String>> = HashMap::new();
            for port in open_ports {
                let Some(raw_addr) = port.address() else { continue };
                let Some(addr) = canonical_address(raw_addr) else { continue };
                open_by_addr
                    .entry(addr)
                    .or_default()
                    .insert(port.port, port.protocol);
            }
            let expected_ports =
                expand_ports(ports_str).map_err(PortScanError::InvalidInput)?;
            let now = now_unix_ms();
            for (addr, in_scope) in group {
                if is_cancelled(options) {
                    return Err(PortScanError::Cancelled);
                }
                let open_map = open_by_addr.get(addr);
                if let Some(open_map) = open_map {
                    for (port, protocol) in open_map {
                        if is_cancelled(options) {
                            return Err(PortScanError::Cancelled);
                        }
                        let value = port_service_value(addr, *port);
                        let mut attrs = Map::new();
                        attrs.insert("ip".to_string(), json!(addr));
                        attrs.insert("port".to_string(), json!(*port));
                        attrs.insert("protocol".to_string(), json!(protocol));
                        attrs.insert("status".to_string(), json!("open"));
                        attrs.insert("verified".to_string(), json!(true));
                        attrs.insert("open".to_string(), json!(true));
                        attrs.insert("last_verified_at".to_string(), json!(now));
                        attrs.insert("in_scope".to_string(), json!(in_scope));
                        address_policy::mark_internal_ip_attribute(&mut attrs, addr);
                        if !*in_scope && options.verify_out_of_scope {
                            attrs.insert("verified_out_of_scope".to_string(), json!(true));
                        }
                        let record = AssetSourceRecord::new(
                            AssetSource::PortScan,
                            Some("naabu"),
                            "naabu 主动验证：端口开放",
                        );
                        let draft = AssetDraft::new(AssetKind::PortService, value, record)
                            .with_label(format!("{addr}:{port}"))
                            .with_attributes(attrs)
                            .with_owner(options.project_id.clone(), options.session_id.clone())
                            .with_seen_at(now);
                        if store.upsert(draft).is_some() {
                            summary.open += 1;
                            summary.verified += 1;
                            let truncated = &mut summary.truncated;
                            push_record(
                                &mut summary.open_ports,
                                truncated,
                                PortScanRecord {
                                    ip: addr.clone(),
                                    port: *port,
                                    protocol: protocol.clone(),
                                    status: "open".to_string(),
                                    in_scope: *in_scope,
                                },
                            );
                        }
                    }
                }
                for port in &expected_ports {
                    if is_cancelled(options) {
                        return Err(PortScanError::Cancelled);
                    }
                    if open_map.is_some_and(|map| map.contains_key(port)) {
                        continue;
                    }
                    let value = port_service_value(addr, *port);
                    if !existing_by_value.contains_key(&value) {
                        continue;
                    }
                    let mut attrs = Map::new();
                    attrs.insert("ip".to_string(), json!(addr));
                    attrs.insert("port".to_string(), json!(*port));
                    attrs.insert("status".to_string(), json!("closed"));
                    attrs.insert("verified".to_string(), json!(true));
                    attrs.insert("open".to_string(), json!(false));
                    attrs.insert("last_verified_at".to_string(), json!(now));
                    attrs.insert("closed_at".to_string(), json!(now));
                    attrs.insert("in_scope".to_string(), json!(in_scope));
                    address_policy::mark_internal_ip_attribute(&mut attrs, addr);
                    if !*in_scope && options.verify_out_of_scope {
                        attrs.insert("verified_out_of_scope".to_string(), json!(true));
                    }
                    let record = AssetSourceRecord::new(
                        AssetSource::PortScan,
                        Some("naabu"),
                        "naabu 主动验证：端口已关闭",
                    );
                    let draft = AssetDraft::new(AssetKind::PortService, value, record)
                        .with_label(format!("{addr}:{port}"))
                        .with_attributes(attrs)
                        .with_owner(options.project_id.clone(), options.session_id.clone())
                        .with_seen_at(now);
                    if store.upsert(draft).is_some() {
                        summary.closed += 1;
                        summary.verified += 1;
                        let truncated = &mut summary.truncated;
                        push_record(
                            &mut summary.closed_ports,
                            truncated,
                            PortScanRecord {
                                ip: addr.clone(),
                                port: *port,
                                protocol: "tcp".to_string(),
                                status: "closed".to_string(),
                                in_scope: *in_scope,
                            },
                        );
                    }
                }
            }
            emit_progress(
                options,
                base_done + index + 1,
                total_steps,
                &format!("端口验证完成（{}/{}）", index + 1, scan_plan.len()),
            );
        }
    }

    let unverified: BTreeSet<String> = if mode.verifies() {
        // In verify/both mode, every out-of-scope address that was not explicitly confirmed
        // (verify_out_of_scope=false) was collected in `unverified_skipped`.
        unverified_skipped
    } else {
        // Import-only: out-of-scope imported addresses are listed as unverified, never scanned.
        out_of_scope_import
    };
    summary.unverified = unverified.len();
    summary.unverified_addresses = unverified.into_iter().collect();
    summary.messages = messages;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::assets::{AssetStore, AssetStoreConfig};
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeNaabu {
        passive_stdout: Mutex<String>,
        active_stdout: Mutex<String>,
        calls: Mutex<Vec<NaabuRequest>>,
        cancel_on_call: bool,
    }

    impl FakeNaabu {
        fn new(passive: &str, active: &str) -> Arc<Self> {
            Arc::new(Self {
                passive_stdout: Mutex::new(passive.to_string()),
                active_stdout: Mutex::new(active.to_string()),
                calls: Mutex::new(Vec::new()),
                cancel_on_call: false,
            })
        }

        fn set_active(&self, stdout: &str) {
            *self.active_stdout.lock().unwrap_or_else(|p| p.into_inner()) = stdout.to_string();
        }

        fn calls(&self) -> Vec<NaabuRequest> {
            self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }
    }

    #[async_trait]
    impl NaabuExecutor for FakeNaabu {
        async fn run(&self, request: NaabuRequest) -> Result<NaabuOutput, NaabuError> {
            self.calls
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(request.clone());
            if request
                .cancel_flag
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
            {
                return Err(NaabuError::Cancelled);
            }
            if self.cancel_on_call {
                return Err(NaabuError::Cancelled);
            }
            let stdout = match request.kind {
                NaabuScanKind::Passive => self
                    .passive_stdout
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone(),
                NaabuScanKind::Active => self
                    .active_stdout
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone(),
            };
            Ok(NaabuOutput { stdout, stderr: String::new() })
        }
    }

    fn scope_with_cidrs(cidrs: &[&str]) -> Option<ScopePolicy> {
        Some(ScopePolicy {
            cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
            ..ScopePolicy::default()
        })
    }

    fn seed_port(
        store: &AssetStore,
        ip: &str,
        port: u16,
        status: &str,
        verified: bool,
        project: &str,
        session: &str,
    ) -> AssetNode {
        let mut attrs = Map::new();
        attrs.insert("ip".to_string(), json!(ip));
        attrs.insert("port".to_string(), json!(port));
        attrs.insert("status".to_string(), json!(status));
        attrs.insert("verified".to_string(), json!(verified));
        let draft = AssetDraft::new(
            AssetKind::PortService,
            port_service_value(ip, port),
            AssetSourceRecord::new(AssetSource::PortScan, Some("shodan"), "seed"),
        )
        .with_attributes(attrs)
        .with_owner(Some(project.to_string()), Some(session.to_string()))
        .with_seen_at(1_000);
        store.upsert(draft).unwrap()
    }

    fn list_port_nodes(store: &AssetStore, project: &str, session: &str) -> Vec<AssetNode> {
        store
            .list(&AssetFilter {
                kind: Some(AssetKind::PortService),
                project_id: Some(project.to_string()),
                session_id: Some(session.to_string()),
                limit: 100,
                ..Default::default()
            })
            .0
    }

    #[test]
    fn target_and_port_validation_rejects_injection() {
        assert_eq!(validate_target("Example.COM.").unwrap(), ScanTarget::Domain("example.com".into()));
        assert_eq!(validate_target("1.2.3.4").unwrap(), ScanTarget::Ip("1.2.3.4".parse().unwrap()));
        assert!(matches!(validate_target("10.0.0.0/24").unwrap(), ScanTarget::Cidr { prefix: 24, .. }));
        for bad in [
            "",
            "1.2.3.4;rm -rf /",
            "example.com | cat",
            "example.com\" || x",
            "a b.com",
            "1.2.3.4,5.6.7.8",
            "10.0.0.0/33",
            "2001:db8::/129",
            "-bad.com",
            "bad-.com",
            "no-dot",
            "$(id)",
        ] {
            assert!(validate_target(bad).is_err(), "should reject target {bad:?}");
        }
        assert_eq!(validate_ports(" 80, 443 ,100-200 ").unwrap(), "80,443,100-200");
        for bad in [
            "",
            "80;id",
            "80,",
            ",80",
            "0",
            "65536",
            "100-50",
            "1-2-3",
            "80 443",
            "abc",
            "80,,443",
        ] {
            assert!(validate_ports(bad).is_err(), "should reject ports {bad:?}");
        }
        assert_eq!(expand_ports("80,82-83").unwrap(), vec![80, 82, 83]);
    }

    #[test]
    fn build_naabu_args_uses_validated_hosts_and_ports() {
        let passive = NaabuRequest {
            kind: NaabuScanKind::Passive,
            hosts: vec!["1.2.3.4".into(), "5.6.7.8".into()],
            ports: None,
            rate_per_sec: 20,
            cancel_flag: None,
        };
        let args = build_naabu_args(&passive).unwrap();
        assert_eq!(
            args,
            vec!["-passive", "-json", "-silent", "-duc", "-no-stdin", "-host", "1.2.3.4,5.6.7.8"]
        );
        assert!(!args.iter().any(|a| a == "-p"));

        let active = NaabuRequest {
            kind: NaabuScanKind::Active,
            hosts: vec!["10.0.0.5".into()],
            ports: Some("80,443".into()),
            rate_per_sec: 20,
            cancel_flag: None,
        };
        let args = build_naabu_args(&active).unwrap();
        assert!(args.contains(&"-host".to_string()));
        assert!(args.windows(2).any(|w| w[0] == "-p" && w[1] == "80,443"));
        assert!(args.windows(2).any(|w| w[0] == "-rate" && w[1] == "20"));
        assert!(args.windows(2).any(|w| w[0] == "-scan-type" && w[1] == "c"));
        assert!(!args.iter().any(|a| a == "-passive"));

        // Default ports are used when none are provided.
        let defaults = NaabuRequest {
            kind: NaabuScanKind::Active,
            hosts: vec!["10.0.0.5".into()],
            ports: None,
            rate_per_sec: 20,
            cancel_flag: None,
        };
        let args = build_naabu_args(&defaults).unwrap();
        assert!(args.windows(2).any(|w| w[0] == "-p" && w[1] == DEFAULT_PORT_SCAN_PORTS));

        // Hosts/ports are re-validated before concatenation, even when callers build requests directly.
        for (hosts, ports) in [
            (vec!["1.2.3.4;id".to_string()], Some("80".to_string())),
            (vec!["10.0.0.0/24".to_string()], Some("80".to_string())),
            (vec!["1.2.3.4".to_string()], Some("80;id".to_string())),
            (vec![], Some("80".to_string())),
        ] {
            let request = NaabuRequest {
                kind: NaabuScanKind::Active,
                hosts,
                ports,
                rate_per_sec: 20,
                cancel_flag: None,
            };
            assert!(build_naabu_args(&request).is_err());
        }
    }

    #[test]
    fn parses_naabu_json_lines_and_rejects_malformed_output() {
        let stdout = concat!(
            "{\"ip\":\"1.2.3.4\",\"port\":80}\n",
            "\n",
            "{\"ip\":\"1.2.3.4\",\"port\":\"443\",\"protocol\":\"TCP\"}\n",
            "{\"host\":\"Example.COM\",\"ip\":\"1.2.3.5\",\"port\":8080,\"extra\":true}\n",
            "{\"ip\":\"1.2.3.4\",\"port\":80}\n"
        );
        let parsed = parse_naabu_output(stdout).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(parsed[0].port, 80);
        assert_eq!(parsed[0].protocol, "tcp");
        assert_eq!(parsed[1].port, 443);
        assert_eq!(parsed[1].protocol, "tcp");
        assert_eq!(parsed[2].ip.as_deref(), Some("1.2.3.5"));
        assert_eq!(parsed[2].host.as_deref(), Some("example.com"));
        assert_eq!(parsed[2].port, 8080);

        assert!(parse_naabu_output("not json").unwrap_err().contains("第 1 行"));
        assert!(parse_naabu_output("{\"ip\":\"1.2.3.4\"}").unwrap_err().contains("port"));
        assert!(parse_naabu_output("{\"port\":80}").unwrap_err().contains("ip"));
        assert!(parse_naabu_output("{\"ip\":\"1.2.3.4\",\"port\":0}").unwrap_err().contains("port"));
        assert!(parse_naabu_output("[1,2]").is_err());
    }

    #[tokio::test]
    async fn import_writes_unverified_port_assets_with_shodan_source() {
        let store = AssetStore::new(AssetStoreConfig::default());
        let fake = FakeNaabu::new(
            "{\"ip\":\"10.0.0.5\",\"port\":443}\n{\"ip\":\"203.0.113.9\",\"port\":8080}\n",
            "",
        );
        let progress_messages = Arc::new(Mutex::new(Vec::<String>::new()));
        let messages = Arc::clone(&progress_messages);
        let options = PortScanOptions {
            targets: vec!["10.0.0.5".into(), "203.0.113.9".into()],
            mode: PortScanMode::Import,
            max_hosts: 10,
            project_id: Some("p1".into()),
            session_id: Some("s1".into()),
            scope: scope_with_cidrs(&["10.0.0.0/24"]),
            progress: Some(Arc::new(move |p| {
                messages.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).push(p.message);
            })),
            ..Default::default()
        };
        let summary = run_port_scan(&store, fake.as_ref(), &options).await.unwrap();
        assert_eq!(summary.mode, "import");
        assert_eq!(summary.imported, 2);
        assert_eq!(summary.verified, 0);
        assert_eq!(summary.open, 0);
        assert_eq!(summary.closed, 0);
        assert_eq!(summary.unverified, 1);
        assert_eq!(summary.unverified_addresses, vec!["203.0.113.9".to_string()]);

        let calls = fake.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].kind, NaabuScanKind::Passive);
        assert_eq!(calls[0].hosts, vec!["10.0.0.5".to_string(), "203.0.113.9".to_string()]);
        assert!(!progress_messages.lock().unwrap().is_empty());

        let nodes = list_port_nodes(&store, "p1", "s1");
        assert_eq!(nodes.len(), 2);
        let in_scope = nodes.iter().find(|n| n.value == "10.0.0.5:443").expect("in-scope imported node");
        assert_eq!(in_scope.attributes["status"], "unverified");
        assert_eq!(in_scope.attributes["verified"], false);
        assert_eq!(in_scope.attributes["in_scope"], true);
        assert_eq!(in_scope.attributes["import_source"], "shodan");
        assert!(in_scope.attributes["imported_at"].as_u64().unwrap_or(0) > 0);
        assert_eq!(in_scope.project_id.as_deref(), Some("p1"));
        assert_eq!(in_scope.session_id.as_deref(), Some("s1"));
        let source = &in_scope.sources[0];
        assert_eq!(source.source, AssetSource::PortScan);
        assert_eq!(source.detail.as_deref(), Some("shodan"));
        assert!(source.queried_at > 0);

        let out_scope = nodes.iter().find(|n| n.value == "203.0.113.9:8080").expect("out-of-scope node");
        assert_eq!(out_scope.attributes["status"], "unverified");
        assert_eq!(out_scope.attributes["verified"], false);
        assert_eq!(out_scope.attributes["in_scope"], false);
    }

    #[tokio::test]
    async fn verify_marks_open_and_closed_ports_without_deleting_closed_assets() {
        let store = AssetStore::new(AssetStoreConfig::default());
        seed_port(&store, "10.0.0.5", 443, "unverified", false, "p1", "s1");
        seed_port(&store, "10.0.0.5", 80, "unverified", false, "p1", "s1");
        seed_port(&store, "10.0.0.5", 8080, "open", true, "p1", "s1");
        let fake = FakeNaabu::new("", "{\"ip\":\"10.0.0.5\",\"port\":443}\n");
        let options = PortScanOptions {
            targets: vec!["10.0.0.5".into()],
            ports: Some("80,443,8080".into()),
            mode: PortScanMode::Verify,
            max_hosts: 10,
            project_id: Some("p1".into()),
            session_id: Some("s1".into()),
            scope: scope_with_cidrs(&["10.0.0.0/24"]),
            policy: BrowserPolicyConfig { block_private: false, ..Default::default() },
            ..Default::default()
        };
        let summary = run_port_scan(&store, fake.as_ref(), &options).await.unwrap();
        assert_eq!(summary.verified, 3);
        assert_eq!(summary.open, 1);
        assert_eq!(summary.closed, 2);
        assert_eq!(summary.unverified, 0);
        let calls = fake.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].kind, NaabuScanKind::Active);
        assert_eq!(calls[0].hosts, vec!["10.0.0.5".to_string()]);
        assert_eq!(calls[0].ports.as_deref(), Some("80,443,8080"));

        let nodes = list_port_nodes(&store, "p1", "s1");
        assert_eq!(nodes.len(), 3, "closed ports must be kept, not deleted");
        let open = nodes.iter().find(|n| n.value == "10.0.0.5:443").unwrap();
        assert_eq!(open.attributes["status"], "open");
        assert_eq!(open.attributes["verified"], true);
        assert_eq!(open.attributes["open"], true);
        assert!(open.attributes["last_verified_at"].as_u64().unwrap_or(0) > 0);
        assert!(open.sources.iter().any(|s| s.detail.as_deref() == Some("naabu")));
        assert!(open.sources.iter().any(|s| s.detail.as_deref() == Some("shodan")));
        for port in [80u16, 8080] {
            let node = nodes
                .iter()
                .find(|n| n.value == port_service_value("10.0.0.5", port))
                .unwrap();
            assert_eq!(node.attributes["status"], "closed", "port {port}");
            assert_eq!(node.attributes["verified"], true);
            assert_eq!(node.attributes["open"], false);
            assert!(node.attributes["closed_at"].as_u64().unwrap_or(0) > 0);
            assert!(node.attributes["last_verified_at"].as_u64().unwrap_or(0) > 0);
            assert!(node.sources.iter().any(|s| s.detail.as_deref() == Some("naabu")));
        }

        // Re-running verify with no open result keeps the assets and marks them closed again.
        fake.set_active("");
        let summary = run_port_scan(&store, fake.as_ref(), &options).await.unwrap();
        assert_eq!(summary.open, 0);
        assert_eq!(summary.closed, 3);
        assert_eq!(summary.verified, 3);
        let nodes = list_port_nodes(&store, "p1", "s1");
        assert_eq!(nodes.len(), 3);
        assert!(nodes.iter().all(|n| n.attributes["status"] == "closed"));
    }

    #[tokio::test]
    async fn out_of_scope_addresses_are_listed_not_scanned_until_confirmed() {
        let store = AssetStore::new(AssetStoreConfig::default());
        seed_port(&store, "203.0.113.20", 80, "unverified", false, "p1", "s1");
        let fake = FakeNaabu::new("", "{\"ip\":\"203.0.113.20\",\"port\":80}\n");
        let options = PortScanOptions {
            mode: PortScanMode::Verify,
            max_hosts: 10,
            project_id: Some("p1".into()),
            session_id: Some("s1".into()),
            scope: scope_with_cidrs(&["10.0.0.0/24"]),
            verify_out_of_scope: false,
            ..Default::default()
        };
        let summary = run_port_scan(&store, fake.as_ref(), &options).await.unwrap();
        assert_eq!(summary.verified, 0);
        assert_eq!(summary.open, 0);
        assert_eq!(summary.unverified, 1);
        assert_eq!(summary.unverified_addresses, vec!["203.0.113.20".to_string()]);
        assert!(fake.calls().is_empty(), "out-of-scope addresses must not be actively scanned");
        let node = &list_port_nodes(&store, "p1", "s1")[0];
        assert_eq!(node.attributes["status"], "unverified");
        assert_eq!(node.attributes["verified"], false);

        // After the user confirms (verify_out_of_scope=true), the same address is scanned.
        let confirmed = PortScanOptions { verify_out_of_scope: true, ..options };
        let summary = run_port_scan(&store, fake.as_ref(), &confirmed).await.unwrap();
        assert_eq!(summary.verified, 1);
        assert_eq!(summary.open, 1);
        assert_eq!(summary.unverified, 0);
        let calls = fake.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].hosts, vec!["203.0.113.20".to_string()]);
        let node = &list_port_nodes(&store, "p1", "s1")[0];
        assert_eq!(node.attributes["status"], "open");
        assert_eq!(node.attributes["verified"], true);
        assert_eq!(node.attributes["in_scope"], false);
        assert_eq!(node.attributes["verified_out_of_scope"], true);
    }

    #[tokio::test]
    async fn both_mode_imports_then_verifies_only_in_scope_imported_addresses() {
        let store = AssetStore::new(AssetStoreConfig::default());
        let fake = FakeNaabu::new(
            "{\"ip\":\"10.0.0.5\",\"port\":443}\n{\"ip\":\"203.0.113.9\",\"port\":443}\n",
            "{\"ip\":\"10.0.0.5\",\"port\":443}\n",
        );
        let options = PortScanOptions {
            targets: vec!["10.0.0.5".into(), "203.0.113.9".into()],
            mode: PortScanMode::Both,
            max_hosts: 10,
            project_id: Some("p1".into()),
            session_id: Some("s1".into()),
            scope: scope_with_cidrs(&["10.0.0.0/24"]),
            policy: BrowserPolicyConfig { block_private: false, ..Default::default() },
            ..Default::default()
        };
        let summary = run_port_scan(&store, fake.as_ref(), &options).await.unwrap();
        assert_eq!(summary.imported, 2);
        assert_eq!(summary.verified, 1);
        assert_eq!(summary.open, 1);
        assert_eq!(summary.closed, 0);
        assert_eq!(summary.unverified, 1);
        assert_eq!(summary.unverified_addresses, vec!["203.0.113.9".to_string()]);

        let calls = fake.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].kind, NaabuScanKind::Passive);
        assert_eq!(calls[1].kind, NaabuScanKind::Active);
        assert_eq!(calls[1].hosts, vec!["10.0.0.5".to_string()]);
        assert_eq!(calls[1].ports.as_deref(), Some("443"), "derives ports from imported assets");

        let nodes = list_port_nodes(&store, "p1", "s1");
        let open = nodes.iter().find(|n| n.value == "10.0.0.5:443").unwrap();
        assert_eq!(open.attributes["status"], "open");
        assert_eq!(open.attributes["verified"], true);
        let out = nodes.iter().find(|n| n.value == "203.0.113.9:443").unwrap();
        assert_eq!(out.attributes["status"], "unverified");
        assert_eq!(out.attributes["verified"], false);
    }

    #[tokio::test]
    async fn max_hosts_limits_and_invalid_inputs_are_reported() {
        let store = AssetStore::new(AssetStoreConfig::default());
        let fake = FakeNaabu::new("", "");
        let too_many = PortScanOptions {
            targets: vec!["10.0.0.0/24".into()],
            mode: PortScanMode::Import,
            max_hosts: 10,
            ..Default::default()
        };
        let err = run_port_scan(&store, fake.as_ref(), &too_many).await.unwrap_err();
        assert!(err.to_string().contains("max_hosts"), "{err}");
        assert!(fake.calls().is_empty());

        let bad_target = PortScanOptions {
            targets: vec!["10.0.0.5;id".into()],
            mode: PortScanMode::Verify,
            ..Default::default()
        };
        assert!(matches!(run_port_scan(&store, fake.as_ref(), &bad_target).await, Err(PortScanError::InvalidInput(_))));

        let bad_ports = PortScanOptions {
            targets: vec!["10.0.0.5".into()],
            ports: Some("80;id".into()),
            mode: PortScanMode::Verify,
            ..Default::default()
        };
        assert!(matches!(run_port_scan(&store, fake.as_ref(), &bad_ports).await, Err(PortScanError::InvalidInput(_))));

        let no_targets = PortScanOptions { mode: PortScanMode::Import, ..Default::default() };
        assert!(matches!(run_port_scan(&store, fake.as_ref(), &no_targets).await, Err(PortScanError::InvalidInput(_))));
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn missing_naabu_reports_install_hint_and_path_lookup() {
        let dir = TempDir::new("naabu-missing");
        let missing = dir.path().join("no-such-naabu");
        let runner = SystemNaabu::with_binary(&missing);
        let request = NaabuRequest {
            kind: NaabuScanKind::Passive,
            hosts: vec!["1.2.3.4".into()],
            ports: None,
            rate_per_sec: 20,
            cancel_flag: None,
        };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let err = rt.block_on(runner.run(request)).unwrap_err();
        assert!(matches!(err, NaabuError::NotInstalled { .. }), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("naabu"), "{msg}");
        assert!(msg.contains("安装"), "{msg}");
        assert!(msg.contains("go install"), "{msg}");
        assert!(msg.contains("PATH"), "{msg}");
        assert!(msg.contains("不会自动下载安装"), "{msg}");

        // PATH lookup honors executable files only.
        assert!(find_naabu_in_path(None).is_none());
        let empty_dir = TempDir::new("naabu-empty-path");
        assert!(find_naabu_in_path(Some(empty_dir.path().as_os_str())).is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tool = empty_dir.path().join("naabu");
            std::fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(find_naabu_in_path(Some(empty_dir.path().as_os_str())).is_none());
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(find_naabu_in_path(Some(empty_dir.path().as_os_str())), Some(tool));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancel_kills_the_whole_naabu_process_group() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("naabu-cancel-pgid");
        let pid_file = dir.path().join("child.pid");
        let script = dir.path().join("fake-naabu");
        let body = format!(
            "#!/bin/sh\nsleep 60 &\nchild=$!\nprintf '%s' \"$child\" > '{}'\nwait \"$child\"\n",
            pid_file.to_string_lossy()
        );
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let runner = Arc::new(SystemNaabu::with_binary(&script));
        let request = NaabuRequest {
            kind: NaabuScanKind::Active,
            hosts: vec!["127.0.0.1".into()],
            ports: Some("80".into()),
            rate_per_sec: 20,
            cancel_flag: Some(Arc::clone(&cancel_flag)),
        };
        let handle = tokio::spawn(async move { runner.run(request).await });

        let mut child_pid: Option<i32> = None;
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(&pid_file)
                && let Ok(pid) = text.trim().parse::<i32>()
            {
                child_pid = Some(pid);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let child_pid = child_pid.expect("fake naabu did not start its child process");
        cancel_flag.store(true, Ordering::SeqCst);
        let result = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("run did not stop after cancel")
            .unwrap();
        assert!(matches!(result, Err(NaabuError::Cancelled)), "{result:?}");

        use nix::sys::signal::kill;
        use nix::unistd::Pid;
        let mut dead = false;
        for _ in 0..100 {
            match kill(Pid::from_raw(child_pid), None) {
                Err(nix::errno::Errno::ESRCH) => {
                    dead = true;
                    break;
                }
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        assert!(dead, "child process {child_pid} in naabu process group should be killed");

        // Cancel flag set before spawn short-circuits without starting the process.
        let pre = Arc::new(AtomicBool::new(true));
        let request = NaabuRequest {
            kind: NaabuScanKind::Active,
            hosts: vec!["127.0.0.1".into()],
            ports: Some("80".into()),
            rate_per_sec: 20,
            cancel_flag: Some(pre),
        };
        let runner = SystemNaabu::with_binary(dir.path().join("nonexistent"));
        assert!(matches!(runner.run(request).await, Err(NaabuError::Cancelled)));
    }

    #[tokio::test]
    async fn internal_addresses_are_marked_and_skipped_when_private_blocked() {
        let store = AssetStore::new(AssetStoreConfig::default());
        let fake = FakeNaabu::new(
            "{\"ip\":\"10.0.0.5\",\"port\":443}\n",
            "{\"ip\":\"10.0.0.5\",\"port\":443}\n",
        );
        let options = PortScanOptions {
            targets: vec!["10.0.0.5".into()],
            ports: Some("443".into()),
            mode: PortScanMode::Both,
            max_hosts: 10,
            project_id: Some("p1".into()),
            session_id: Some("s1".into()),
            scope: scope_with_cidrs(&["10.0.0.0/24"]),
            policy: BrowserPolicyConfig { block_private: true, ..Default::default() },
            ..Default::default()
        };
        let summary = run_port_scan(&store, fake.as_ref(), &options).await.unwrap();
        assert_eq!(summary.imported, 1);
        assert_eq!(summary.verified, 0, "internal target must not be actively scanned when private is blocked");
        assert_eq!(summary.open, 0);
        assert_eq!(summary.unverified, 1);
        assert_eq!(summary.unverified_addresses, vec!["10.0.0.5".to_string()]);
        let calls = fake.calls();
        assert_eq!(calls.len(), 1, "only passive import may run");
        assert_eq!(calls[0].kind, NaabuScanKind::Passive);
        let nodes = list_port_nodes(&store, "p1", "s1");
        let node = nodes.iter().find(|n| n.value == "10.0.0.5:443").expect("imported internal node kept");
        assert_eq!(node.attributes.get("internal").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(node.attributes.get("address_type").and_then(|v| v.as_str()), Some("内网地址"));
        assert_eq!(node.attributes.get("status").and_then(|v| v.as_str()), Some("unverified"));
    }
}
