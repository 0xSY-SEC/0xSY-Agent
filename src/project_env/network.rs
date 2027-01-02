//! Per-project Docker network firewall rules implemented with iptables and ip6tables.
//!
//! Each project gets its own Docker bridge network. Packets leaving the project subnet are
//! matched in `DOCKER-USER` (forwarded traffic) and in `INPUT` (traffic to host-local
//! services, including the platform's own listeners). When the project has an enforced
//! `ScopePolicy`, only the resolved authorized destinations and the platform ports are
//! accepted and everything else is dropped. Without a scope the unsafe IPv4 baseline below
//! (`169.254.0.0/16` link-local/metadata, `100.64.0.0/10` CGNAT/cloud metadata, `0.0.0.0/8`
//! and `127.0.0.0/8`) is blocked in both the forward and input chains.
//!
//! The same policy is installed in the IPv6 firewall with `ip6tables`. IPv6 jumps match the
//! project bridge interface (`-i br-...`) rather than a single source subnet so they cover
//! the configured IPv6 subnet, container link-local addresses and any IPv6 address the
//! container might acquire later. Project networks are also explicitly created with
//! `--ipv6=false`; the IPv6 rules are defense in depth and must be available before a
//! project environment is allowed to start.

use super::docker::{NetworkInfo, STATUS_TIMEOUT};
use crate::scope::ScopePolicy;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

/// Cloud metadata IPv6 destinations (plus the IPv4-mapped form of 169.254.169.254) that are
/// always denied regardless of scope.
const IPV6_METADATA_DESTS: &[&str] = &[
    "fd00:ec2::254/128",
    "fe80::a9fe:a9fe/128",
    "::ffff:169.254.169.254/128",
];

/// Loopback and link-local destinations are always denied in the IPv6 chains.
const IPV6_LOCAL_LINK_DESTS: &[&str] = &["::1/128", "fe80::/10"];

/// Unsafe IPv4 destinations always denied in the project firewall (both the no-scope baseline
/// and every scoped policy): link-local / cloud metadata (`169.254.0.0/16`, covers
/// `169.254.169.254`), CGNAT / Alibaba Cloud metadata (`100.64.0.0/10`, covers
/// `100.100.100.200`), "this network" (`0.0.0.0/8`) and loopback (`127.0.0.0/8`).
const IPV4_BASELINE_BLOCK_DESTS: &[&str] = &[
    "169.254.0.0/16",
    "100.64.0.0/10",
    "0.0.0.0/8",
    "127.0.0.0/8",
];

#[derive(Debug, Clone)]
pub struct RulesApplied {
    #[allow(dead_code)]
    pub forward_chain: String,
    pub input_chain: String,
}

fn fnv1a64(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Deterministic chain names (iptables chain names are limited to 28 characters).
pub fn chain_names(project_id: &str) -> (String, String) {
    let hash = format!("{:016x}", fnv1a64(project_id));
    let short = &hash[..12];
    (format!("OXSY-PF-{short}"), format!("OXSY-PI-{short}"))
}

async fn run_iptables(program: &str, args: &[String], timeout: Duration) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let label = std::path::Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(program)
        .to_string();
    let output = tokio::time::timeout(timeout, cmd.output()).await;
    match output {
        Err(_) => Err(format!(
            "{label} {} timed out after {}s",
            args.first().map(String::as_str).unwrap_or(""),
            timeout.as_secs()
        )),
        Ok(Err(err)) => Err(format!("failed to run {label}: {err}")),
        Ok(Ok(output)) => {
            if output.status.success() {
                Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let text = if !stderr.is_empty() { stderr } else { stdout };
                Err(if text.is_empty() {
                    format!("{label} exited with {:?}", output.status.code())
                } else {
                    text
                })
            }
        }
    }
}

fn s(value: impl Into<String>) -> String {
    value.into()
}

/// Fail closed unless the IPv6 firewall is usable (binary present, permission granted and
/// both hook chains visible). Called before creating/starting any Docker resources.
pub async fn check_ipv6_firewall(ip6tables: &str) -> Result<(), String> {
    for chain in ["INPUT", "DOCKER-USER"] {
        run_iptables(ip6tables, &[s("-S"), s(chain)], STATUS_TIMEOUT)
            .await
            .map_err(|err| format!("ip6tables 不可用：{err}"))?;
    }
    Ok(())
}

async fn chain_exists(program: &str, chain: &str) -> bool {
    run_iptables(program, &[s("-L"), s(chain), s("-n")], STATUS_TIMEOUT)
        .await
        .is_ok()
}

async fn ensure_chain(program: &str, chain: &str) -> Result<(), String> {
    if !chain_exists(program, chain).await {
        run_iptables(program, &[s("-N"), s(chain)], STATUS_TIMEOUT).await?;
    }
    run_iptables(program, &[s("-F"), s(chain)], STATUS_TIMEOUT).await?;
    Ok(())
}

async fn add_rule(program: &str, chain: &str, rule: &[String]) -> Result<(), String> {
    let mut args = Vec::with_capacity(rule.len() + 2);
    args.push(s("-A"));
    args.push(s(chain));
    args.extend(rule.iter().cloned());
    run_iptables(program, &args, STATUS_TIMEOUT).await.map(|_| ())
}

async fn ensure_jump(
    program: &str,
    parent: &str,
    matcher: &[String],
    target_chain: &str,
) -> Result<(), String> {
    let mut check = vec![s("-C"), s(parent)];
    check.extend(matcher.iter().cloned());
    check.push(s("-j"));
    check.push(s(target_chain));
    if run_iptables(program, &check, STATUS_TIMEOUT).await.is_ok() {
        return Ok(());
    }
    let mut insert = vec![s("-I"), s(parent), s("1")];
    insert.extend(matcher.iter().cloned());
    insert.push(s("-j"));
    insert.push(s(target_chain));
    run_iptables(program, &insert, STATUS_TIMEOUT).await.map(|_| ())
}

async fn delete_jump(program: &str, parent: &str, matcher: &[String], target_chain: &str) {
    let mut args = vec![s("-D"), s(parent)];
    args.extend(matcher.iter().cloned());
    args.push(s("-j"));
    args.push(s(target_chain));
    let _ = run_iptables(program, &args, STATUS_TIMEOUT).await;
}

/// Delete every jump to `target` from `parent`, independent of the matcher (covers stale
/// jumps if the network bridge/subnet was lost before cleanup).
async fn delete_jumps_to_chain(program: &str, parent: &str, target: &str) {
    let Ok(listing) = run_iptables(program, &[s("-S"), s(parent)], STATUS_TIMEOUT).await else {
        return;
    };
    for line in listing.lines() {
        let Some(rest) = line.strip_prefix("-A ") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let has_target = tokens.windows(2).any(|pair| pair[0] == "-j" && pair[1] == target);
        if !has_target {
            continue;
        }
        let mut args = vec![s("-D")];
        args.extend(tokens.into_iter().map(str::to_string));
        let _ = run_iptables(program, &args, STATUS_TIMEOUT).await;
    }
}

async fn delete_chain_if_present(program: &str, chain: &str) {
    let _ = run_iptables(program, &[s("-F"), s(chain)], STATUS_TIMEOUT).await;
    let _ = run_iptables(program, &[s("-X"), s(chain)], STATUS_TIMEOUT).await;
}

#[derive(Debug, Clone)]
struct ScopeEntry {
    host: String,
    port: Option<u16>,
    wildcard: bool,
}

fn parse_scope_entry(raw: &str) -> Option<ScopeEntry> {
    let raw = raw.trim();
    if raw.is_empty() || raw == "*" {
        return None;
    }
    let (authority, scheme_default_port) = if let Some(idx) = raw.find("://") {
        let scheme = raw[..idx].trim().to_ascii_lowercase();
        let rest = &raw[idx + 3..];
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let default_port = match scheme.as_str() {
            "http" => Some(80),
            "https" => Some(443),
            _ => None,
        };
        (authority, default_port)
    } else {
        let authority = raw.split(['/', '?', '#']).next().unwrap_or(raw);
        (authority, None)
    };
    let authority = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority)
        .trim();
    if authority.is_empty() {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.trim().parse::<u16>().ok())
            .or(scheme_default_port);
        (host.to_string(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':')
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
        && !host.contains(':')
    {
        (
            host.to_string(),
            port.parse::<u16>().ok().or(scheme_default_port),
        )
    } else if authority.matches(':').count() > 1 {
        // Bare IPv6 literal (no brackets/port).
        (authority.to_string(), scheme_default_port)
    } else {
        (authority.to_string(), scheme_default_port)
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let wildcard = host.starts_with("*.");
    Some(ScopeEntry { host, port, wildcard })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

#[derive(Debug, Clone)]
struct CidrRule {
    cidr: String,
    port: Option<u16>,
}

#[derive(Debug, Clone)]
struct ResolvedScope {
    excludes_v4: Vec<CidrRule>,
    allows_v4: Vec<CidrRule>,
    excludes_v6: Vec<CidrRule>,
    allows_v6: Vec<CidrRule>,
    global_ports: Vec<u16>,
}

fn ip_cidr(ip: IpAddr) -> (IpFamily, String) {
    match ip {
        IpAddr::V4(v4) => (IpFamily::V4, format!("{v4}/32")),
        IpAddr::V6(v6) => (IpFamily::V6, format!("{v6}/128")),
    }
}

fn normalize_v4_cidr(addr: Ipv4Addr, prefix: u8) -> String {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    format!("{}/{}", Ipv4Addr::from(u32::from(addr) & mask), prefix)
}

fn normalize_v6_cidr(addr: Ipv6Addr, prefix: u8) -> String {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    };
    format!("{}/{}", Ipv6Addr::from(u128::from(addr) & mask), prefix)
}

fn raw_cidr_or_ip(raw: &str) -> Option<(IpFamily, String)> {
    let raw = raw.trim();
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip_cidr(ip));
    }
    if let Some((network, prefix)) = raw.split_once('/') {
        let prefix: u8 = prefix.trim().parse().ok()?;
        if let Ok(v4) = network.trim().parse::<Ipv4Addr>() {
            if prefix <= 32 {
                return Some((IpFamily::V4, normalize_v4_cidr(v4, prefix)));
            }
        } else if let Ok(v6) = network.trim().parse::<Ipv6Addr>() {
            if prefix <= 128 {
                return Some((IpFamily::V6, normalize_v6_cidr(v6, prefix)));
            }
        }
    }
    None
}

async fn resolve_entry_ips(entry: &ScopeEntry) -> (Vec<String>, Vec<String>) {
    if let Ok(ip) = entry.host.parse::<IpAddr>() {
        let (family, cidr) = ip_cidr(ip);
        return match family {
            IpFamily::V4 => (vec![cidr], Vec::new()),
            IpFamily::V6 => (Vec::new(), vec![cidr]),
        };
    }
    if entry.wildcard {
        // Wildcard subdomains cannot be enumerated ahead of time; resolve the apex only so
        // the base domain remains reachable, and log the limitation.
        let apex = entry.host.trim_start_matches("*.");
        tracing::warn!(host = %entry.host, apex = %apex, "project env firewall: wildcard domain resolved at apex only");
        return lookup_ips(apex).await;
    }
    lookup_ips(&entry.host).await
}

async fn lookup_ips(host: &str) -> (Vec<String>, Vec<String>) {
    match tokio::net::lookup_host((host, 80)).await {
        Ok(addrs) => {
            let mut v4: Vec<String> = Vec::new();
            let mut v6: Vec<String> = Vec::new();
            for addr in addrs {
                let (family, cidr) = ip_cidr(addr.ip());
                match family {
                    IpFamily::V4 => {
                        if !v4.contains(&cidr) {
                            v4.push(cidr);
                        }
                    }
                    IpFamily::V6 => {
                        if !v6.contains(&cidr) {
                            v6.push(cidr);
                        }
                    }
                }
            }
            (v4, v6)
        }
        Err(err) => {
            tracing::warn!(host = %host, %err, "project env firewall: failed to resolve scope domain");
            (Vec::new(), Vec::new())
        }
    }
}

fn push_rule(
    v4: &mut Vec<CidrRule>,
    v6: &mut Vec<CidrRule>,
    family: IpFamily,
    cidr: String,
    port: Option<u16>,
) {
    let list = match family {
        IpFamily::V4 => v4,
        IpFamily::V6 => v6,
    };
    if !list.iter().any(|rule| rule.cidr == cidr && rule.port == port) {
        list.push(CidrRule { cidr, port });
    }
}

async fn resolve_scope(scope: &ScopePolicy) -> ResolvedScope {
    let mut excludes_v4 = Vec::new();
    let mut excludes_v6 = Vec::new();
    for raw in &scope.exclude_domains {
        if let Some((family, cidr)) = raw_cidr_or_ip(raw) {
            push_rule(&mut excludes_v4, &mut excludes_v6, family, cidr, None);
            continue;
        }
        if let Some(entry) = parse_scope_entry(raw) {
            let (v4, v6) = resolve_entry_ips(&entry).await;
            for cidr in v4 {
                push_rule(&mut excludes_v4, &mut excludes_v6, IpFamily::V4, cidr, entry.port);
            }
            for cidr in v6 {
                push_rule(&mut excludes_v4, &mut excludes_v6, IpFamily::V6, cidr, entry.port);
            }
        }
    }
    let mut allows_v4: Vec<CidrRule> = Vec::new();
    let mut allows_v6: Vec<CidrRule> = Vec::new();
    let mut has_hostname_rule = false;
    for raw in &scope.domains {
        if let Some((family, cidr)) = raw_cidr_or_ip(raw) {
            push_rule(&mut allows_v4, &mut allows_v6, family, cidr, None);
            continue;
        }
        if let Some(entry) = parse_scope_entry(raw) {
            if entry.host.parse::<IpAddr>().is_err() {
                has_hostname_rule = true;
            }
            let (v4, v6) = resolve_entry_ips(&entry).await;
            for cidr in v4 {
                push_rule(&mut allows_v4, &mut allows_v6, IpFamily::V4, cidr, entry.port);
            }
            for cidr in v6 {
                push_rule(&mut allows_v4, &mut allows_v6, IpFamily::V6, cidr, entry.port);
            }
        }
    }
    for raw in &scope.cidrs {
        if let Some((family, cidr)) = raw_cidr_or_ip(raw) {
            push_rule(&mut allows_v4, &mut allows_v6, family, cidr, None);
        }
    }
    for raw in &scope.ips {
        if let Ok(ip) = raw.trim().parse::<IpAddr>() {
            let (family, cidr) = ip_cidr(ip);
            push_rule(&mut allows_v4, &mut allows_v6, family, cidr, None);
        }
    }
    if scope.allow_ip_direct && !has_hostname_rule {
        push_rule(
            &mut allows_v4,
            &mut allows_v6,
            IpFamily::V4,
            "0.0.0.0/0".to_string(),
            None,
        );
        push_rule(
            &mut allows_v4,
            &mut allows_v6,
            IpFamily::V6,
            "::/0".to_string(),
            None,
        );
    }
    ResolvedScope {
        excludes_v4,
        allows_v4,
        excludes_v6,
        allows_v6,
        global_ports: scope.ports.clone(),
    }
}

fn expanded_ports(rule_port: Option<u16>, global_ports: &[u16]) -> Vec<Option<u16>> {
    if !global_ports.is_empty() {
        return match rule_port {
            Some(port) if global_ports.contains(&port) => vec![Some(port)],
            Some(_) => Vec::new(),
            None => global_ports.iter().copied().map(Some).collect(),
        };
    }
    vec![rule_port]
}

fn port_match_rules(
    base: &[String],
    port: Option<u16>,
    verdict: &str,
) -> Vec<Vec<String>> {
    match port {
        None => {
            let mut rule = base.to_vec();
            rule.push(s("-j"));
            rule.push(s(verdict));
            vec![rule]
        }
        Some(port) => ["tcp", "udp"]
            .into_iter()
            .map(|proto| {
                let mut rule = base.to_vec();
                rule.push(s("-p"));
                rule.push(s(proto));
                rule.push(s("--dport"));
                rule.push(port.to_string());
                rule.push(s("-j"));
                rule.push(s(verdict));
                rule
            })
            .collect(),
    }
}

fn destination_match_rules(
    source: Option<&str>,
    cidr: &str,
    port: Option<u16>,
    verdict: &str,
) -> Vec<Vec<String>> {
    let mut base = Vec::new();
    if let Some(source) = source {
        base.push(s("-s"));
        base.push(s(source));
    }
    base.push(s("-d"));
    base.push(s(cidr));
    port_match_rules(&base, port, verdict)
}

fn exclude_rules(source: Option<&str>, excludes: &[CidrRule]) -> Vec<Vec<String>> {
    let mut rules = Vec::new();
    for exclude in excludes {
        rules.extend(destination_match_rules(source, &exclude.cidr, exclude.port, "DROP"));
    }
    rules
}

fn allow_rules(
    source: Option<&str>,
    rule: &CidrRule,
    global_ports: &[u16],
) -> Vec<Vec<String>> {
    let mut rules = Vec::new();
    for port in expanded_ports(rule.port, global_ports) {
        rules.extend(destination_match_rules(source, &rule.cidr, port, "ACCEPT"));
    }
    rules
}

/// IPv6 addresses that belong to the host itself (bridge gateways, loopback, global local
/// addresses). Used as a no-scope baseline block list for management interfaces.
fn host_local_ipv6_cidrs(ipv6_gateway: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |ip: Ipv6Addr| {
        if !ip.is_unspecified() {
            let cidr = format!("{ip}/128");
            if !out.contains(&cidr) {
                out.push(cidr);
            }
        }
    };
    if let Some(gateway) = ipv6_gateway
        && let Ok(ip) = gateway.trim().parse::<Ipv6Addr>()
    {
        push(ip);
    }
    if let Ok(text) = std::fs::read_to_string("/proc/net/if_inet6") {
        for line in text.lines() {
            let Some(hex) = line.split_whitespace().next() else {
                continue;
            };
            if hex.len() == 32
                && let Ok(bits) = u128::from_str_radix(hex, 16)
            {
                push(Ipv6Addr::from(bits));
            }
        }
    }
    out
}

async fn apply_ipv6_rules(
    ip6tables: &str,
    forward_chain: &str,
    input_chain: &str,
    network: &NetworkInfo,
    bridge: &str,
    resolved: Option<&ResolvedScope>,
    scope_enforced: bool,
    platform_ports: &[u16],
) -> Result<(), String> {
    ensure_chain(ip6tables, forward_chain)
        .await
        .map_err(|err| format!("创建 IPv6 PF 链失败：{err}"))?;
    ensure_chain(ip6tables, input_chain)
        .await
        .map_err(|err| format!("创建 IPv6 PI 链失败：{err}"))?;

    let mut forward_rules: Vec<Vec<String>> = Vec::new();
    let mut input_rules: Vec<Vec<String>> = Vec::new();
    for dest in IPV6_METADATA_DESTS.iter().chain(IPV6_LOCAL_LINK_DESTS.iter()) {
        let rule = vec![s("-d"), s(*dest), s("-j"), s("DROP")];
        forward_rules.push(rule.clone());
        input_rules.push(rule);
    }
    // Neighbor Discovery is required for the container to resolve the bridge gateway and
    // host-local IPv6 peers; all other IPv6 traffic remains subject to the policy below.
    for icmp_type in [133u8, 134, 135, 136] {
        input_rules.push(vec![
            s("-p"),
            s("ipv6-icmp"),
            s("--icmpv6-type"),
            icmp_type.to_string(),
            s("-d"),
            s("ff02::/16"),
            s("-j"),
            s("ACCEPT"),
        ]);
    }

    if let Some(resolved) = resolved {
        forward_rules.extend(exclude_rules(None, &resolved.excludes_v6));
        for allow in &resolved.allows_v6 {
            forward_rules.extend(allow_rules(None, allow, &resolved.global_ports));
        }
        input_rules.extend(exclude_rules(None, &resolved.excludes_v6));
        for allow in &resolved.allows_v6 {
            input_rules.extend(allow_rules(None, allow, &resolved.global_ports));
        }
    }
    for port in platform_ports {
        input_rules.push(vec![
            s("-p"),
            s("tcp"),
            s("--dport"),
            port.to_string(),
            s("-j"),
            s("ACCEPT"),
        ]);
    }
    if scope_enforced {
        forward_rules.push(vec![s("-j"), s("DROP")]);
        input_rules.push(vec![s("-j"), s("DROP")]);
    } else {
        // No scope: deny host-local management addresses by default (platform ports above
        // remain reachable); metadata and link-local destinations are denied above.
        for dest in host_local_ipv6_cidrs(network.ipv6_gateway.as_deref()) {
            let rule = vec![s("-d"), s(dest), s("-j"), s("DROP")];
            forward_rules.push(rule.clone());
            input_rules.push(rule);
        }
    }

    for rule in &forward_rules {
        add_rule(ip6tables, forward_chain, rule)
            .await
            .map_err(|err| format!("写入 IPv6 PF 链失败：{err}"))?;
    }
    for rule in &input_rules {
        add_rule(ip6tables, input_chain, rule)
            .await
            .map_err(|err| format!("写入 IPv6 PI 链失败：{err}"))?;
    }
    ensure_jump(
        ip6tables,
        "DOCKER-USER",
        &[s("-i"), s(bridge)],
        forward_chain,
    )
    .await
    .map_err(|err| format!("注入 IPv6 DOCKER-USER 跳转失败：{err}"))?;
    ensure_jump(ip6tables, "INPUT", &[s("-i"), s(bridge)], input_chain)
        .await
        .map_err(|err| format!("注入 IPv6 INPUT 跳转失败：{err}"))?;
    Ok(())
}

/// Apply (or refresh) the IPv4 and IPv6 firewall rules for a project network.
pub async fn apply_rules(
    iptables: &str,
    ip6tables: &str,
    project_id: &str,
    network: &NetworkInfo,
    scope: Option<&ScopePolicy>,
    platform_ports: &[u16],
) -> Result<RulesApplied, String> {
    check_ipv6_firewall(ip6tables).await?;
    let (forward_chain, input_chain) = chain_names(project_id);
    let subnet = network.subnet.as_str();
    let bridge = network.bridge.as_str();
    let scope_enforced = scope.is_some_and(ScopePolicy::is_enforced);
    let resolved = match scope.filter(|policy| policy.is_enforced()) {
        Some(policy) => Some(resolve_scope(policy).await),
        None => None,
    };

    ensure_chain(iptables, &forward_chain).await?;
    ensure_chain(iptables, &input_chain).await?;

    let mut forward_rules: Vec<Vec<String>> = Vec::new();
    let mut input_rules: Vec<Vec<String>> = Vec::new();
    // Baseline unsafe-destination blocks apply with or without a scope, in both chains, and
    // are emitted before scope allows / platform port accepts.
    for dest in IPV4_BASELINE_BLOCK_DESTS {
        let rule = vec![
            s("-s"),
            s(subnet),
            s("-d"),
            s(*dest),
            s("-j"),
            s("DROP"),
        ];
        forward_rules.push(rule.clone());
        input_rules.push(rule);
    }

    if let Some(resolved) = &resolved {
        forward_rules.extend(exclude_rules(Some(subnet), &resolved.excludes_v4));
        for allow in &resolved.allows_v4 {
            forward_rules.extend(allow_rules(Some(subnet), allow, &resolved.global_ports));
        }
        input_rules.extend(exclude_rules(Some(subnet), &resolved.excludes_v4));
        for allow in &resolved.allows_v4 {
            input_rules.extend(allow_rules(Some(subnet), allow, &resolved.global_ports));
        }
    }
    // Platform services must remain reachable from the container even under a scope.
    for port in platform_ports {
        input_rules.push(vec![
            s("-s"),
            s(subnet),
            s("-p"),
            s("tcp"),
            s("--dport"),
            port.to_string(),
            s("-j"),
            s("ACCEPT"),
        ]);
    }
    if scope_enforced {
        forward_rules.push(vec![s("-s"), s(subnet), s("-j"), s("DROP")]);
        input_rules.push(vec![s("-s"), s(subnet), s("-j"), s("DROP")]);
    }

    for rule in &forward_rules {
        add_rule(iptables, &forward_chain, rule).await?;
    }
    for rule in &input_rules {
        add_rule(iptables, &input_chain, rule).await?;
    }
    ensure_jump(
        iptables,
        "DOCKER-USER",
        &[s("-s"), s(subnet)],
        &forward_chain,
    )
    .await?;
    ensure_jump(
        iptables,
        "INPUT",
        &[s("-i"), s(bridge), s("-s"), s(subnet)],
        &input_chain,
    )
    .await?;

    if let Err(err) = apply_ipv6_rules(
        ip6tables,
        &forward_chain,
        &input_chain,
        network,
        bridge,
        resolved.as_ref(),
        scope_enforced,
        platform_ports,
    )
    .await
    {
        // Never leave partial IPv4-only protection behind if IPv6 setup fails.
        cleanup_rules(
            iptables,
            ip6tables,
            project_id,
            Some(subnet),
            Some(bridge),
        )
        .await;
        return Err(format!("IPv6 防火墙规则应用失败：{err}"));
    }
    Ok(RulesApplied { forward_chain, input_chain })
}

/// Remove all IPv4 and IPv6 rules and jumps previously installed for a project.
pub async fn cleanup_rules(
    iptables: &str,
    ip6tables: &str,
    project_id: &str,
    subnet: Option<&str>,
    bridge: Option<&str>,
) {
    let (forward_chain, input_chain) = chain_names(project_id);
    if let Some(subnet) = subnet {
        delete_jump(iptables, "DOCKER-USER", &[s("-s"), s(subnet)], &forward_chain).await;
        if let Some(bridge) = bridge {
            delete_jump(
                iptables,
                "INPUT",
                &[s("-i"), s(bridge), s("-s"), s(subnet)],
                &input_chain,
            )
            .await;
        }
    }
    delete_jumps_to_chain(iptables, "DOCKER-USER", &forward_chain).await;
    delete_jumps_to_chain(iptables, "INPUT", &input_chain).await;
    delete_chain_if_present(iptables, &forward_chain).await;
    delete_chain_if_present(iptables, &input_chain).await;

    if let Some(bridge) = bridge {
        delete_jump(ip6tables, "DOCKER-USER", &[s("-i"), s(bridge)], &forward_chain).await;
        delete_jump(ip6tables, "INPUT", &[s("-i"), s(bridge)], &input_chain).await;
    }
    delete_jumps_to_chain(ip6tables, "DOCKER-USER", &forward_chain).await;
    delete_jumps_to_chain(ip6tables, "INPUT", &input_chain).await;
    delete_chain_if_present(ip6tables, &forward_chain).await;
    delete_chain_if_present(ip6tables, &input_chain).await;
}

/// Allow one transient host-local TCP port (used by the per-command proxy relay).
pub async fn add_transient_port(
    iptables: &str,
    input_chain: &str,
    port: u16,
) -> Result<(), String> {
    let args = vec![
        s("-I"),
        s(input_chain),
        s("1"),
        s("-p"),
        s("tcp"),
        s("--dport"),
        port.to_string(),
        s("-j"),
        s("ACCEPT"),
    ];
    run_iptables(iptables, &args, STATUS_TIMEOUT).await.map(|_| ())
}

pub async fn remove_transient_port(iptables: &str, input_chain: &str, port: u16) {
    let args = vec![
        s("-D"),
        s(input_chain),
        s("-p"),
        s("tcp"),
        s("--dport"),
        port.to_string(),
        s("-j"),
        s("ACCEPT"),
    ];
    let _ = run_iptables(iptables, &args, STATUS_TIMEOUT).await;
}
