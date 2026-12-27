//! Config-object extraction (balanced-brace scan + redaction), multi-environment URL,
//! domain/subdomain and IP extraction with scope marking.

use crate::jsintel::{ConfigBlock, DomainIntel, IpIntel};
use crate::sitemap::extract::{redact_text, skip_escape};
use regex::Regex;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;

const MAX_CONFIG_BLOCKS: usize = 20;
const MAX_CONFIG_CHARS: usize = 4096;

fn obj_start_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:window\.)?(config|__INITIAL_STATE__|ApiUrl|baseURL|System)\s*=\s*\{"#)
            .expect("config object regex")
    })
}

fn prop_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"["']?(baseURL|ApiUrl|apiUrl)["']?\s*:\s*["'][^"']+["']"#)
            .expect("config prop regex")
    })
}

fn env_url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:dev|test|staging|prod|prodApi|baseApi|apiUrl|baseURL)[A-Za-z]*\s*[:=]\s*["'](https?://[^"']+)["']"#,
        )
        .expect("env url regex")
    })
}

fn url_host_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:https?|wss?)://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)"#,
        )
        .expect("url host regex")
    })
}

fn ipv4_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
            .expect("ipv4 regex")
    })
}

fn skip_string(src: &str, start: usize) -> usize {
    let b = src.as_bytes();
    let len = b.len();
    let quote = b[start];
    let mut i = start + 1;
    while i < len {
        if b[i] == b'\\' {
            i = skip_escape(src, i);
            continue;
        }
        if b[i] == quote {
            return i + 1;
        }
        let ch = src[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }
    len
}

/// Scan a balanced `{ ... }` block starting at `open_pos` (byte index of `{`).
/// Returns the byte index just after the matching `}`.
fn balanced_brace_end(src: &str, open_pos: usize, max_scan_bytes: usize) -> Option<usize> {
    let b = src.as_bytes();
    let len = b.len();
    let limit = open_pos.saturating_add(max_scan_bytes).min(len);
    let mut depth = 0usize;
    let mut i = open_pos;
    while i < limit {
        match b[i] {
            b'/' if i + 1 < len && b[i + 1] == b'/' => {
                while i < len && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < len && b[i + 1] == b'*' => {
                i += 2;
                while i + 1 < len && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(len);
            }
            b'\'' | b'"' | b'`' => {
                i = skip_string(src, i);
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
        }
    }
    None
}

fn take_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// Extract redacted config blocks (`window.config = {...}`, `__INITIAL_STATE__ = {...}`,
/// `baseURL: "..."` properties...). Content is capped to 4096 chars and passes `redact_text`.
pub fn extract_configs(source: &str, script_url: &str) -> Vec<ConfigBlock> {
    let mut out: Vec<ConfigBlock> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut covered_ranges: Vec<(usize, usize)> = Vec::new();

    for caps in obj_start_regex().captures_iter(source) {
        if out.len() >= MAX_CONFIG_BLOCKS {
            break;
        }
        let Some(full) = caps.get(0) else { continue };
        let key = caps.get(1).map(|m| m.as_str()).unwrap_or("config").to_string();
        let open_pos = full.end().saturating_sub(1);
        let Some(end) = balanced_brace_end(source, open_pos, MAX_CONFIG_CHARS.max(1) * 8) else {
            continue;
        };
        covered_ranges.push((full.start(), end));
        let raw_content = &source[open_pos..end];
        let content = redact_text(&take_chars(raw_content, MAX_CONFIG_CHARS));
        if seen.insert((key.clone(), content.clone())) {
            out.push(ConfigBlock {
                key,
                content,
                script_url: script_url.to_string(),
            });
        }
    }

    for m in prop_regex().find_iter(source) {
        if out.len() >= MAX_CONFIG_BLOCKS {
            break;
        }
        if covered_ranges
            .iter()
            .any(|(s, e)| m.start() >= *s && m.end() <= *e)
        {
            continue;
        }
        let Some(caps) = prop_regex().captures(m.as_str()) else { continue };
        let key = caps.get(1).map(|x| x.as_str()).unwrap_or("baseURL").to_string();
        let content = redact_text(&take_chars(m.as_str(), MAX_CONFIG_CHARS));
        if seen.insert((key.clone(), content.clone())) {
            out.push(ConfigBlock {
                key,
                content,
                script_url: script_url.to_string(),
            });
        }
    }
    out
}

fn is_noise_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() || h.parse::<IpAddr>().is_ok() {
        return true;
    }
    matches!(
        h.as_str(),
        "www.w3.org"
            | "w3.org"
            | "schemas.openxmlformats.org"
            | "schemas.microsoft.com"
            | "schemas.xmlsoap.org"
            | "www.omg.org"
            | "ns.adobe.com"
            | "purl.org"
            | "xmlns.com"
            | "json-schema.org"
            | "www.isi.edu"
    )
}

/// Extract full multi-environment URLs (dev/test/staging/prod/baseURL config keys).
pub fn extract_env_urls(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for caps in env_url_regex().captures_iter(source) {
        if let Some(m) = caps.get(1) {
            let url = m.as_str().trim().to_string();
            if !url.is_empty() && !out.contains(&url) {
                out.push(url);
            }
        }
    }
    out
}

fn extract_domains_unscoped(source: &str, script_url: &str) -> Vec<DomainIntel> {
    let mut out: Vec<DomainIntel> = Vec::new();
    let push_domain = |host: &str, url: Option<String>, src_kind: &str, out: &mut Vec<DomainIntel>| {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if is_noise_host(&h) {
            return;
        }
        if let Some(existing) = out.iter_mut().find(|d| d.host == h) {
            if existing.url.is_none() && url.is_some() {
                existing.url = url;
                existing.source = src_kind.to_string();
            }
            return;
        }
        out.push(DomainIntel {
            host: h,
            url,
            script_url: script_url.to_string(),
            in_scope: false,
            source: src_kind.to_string(),
        });
    };

    for raw_url in extract_env_urls(source) {
        if let Ok(u) = url::Url::parse(&raw_url)
            && let Some(host) = u.host_str()
        {
            push_domain(host, Some(raw_url), "multi_env", &mut out);
        }
    }
    for caps in url_host_regex().captures_iter(source) {
        if let Some(m) = caps.get(1) {
            push_domain(m.as_str(), None, "js_url", &mut out);
        }
    }
    out
}

/// Extract domains referenced in JS (multi-env URLs first, then general URL hosts).
/// `in_scope` defaults to `false`; use [`extract_domains_with_scope`] to mark it.
pub fn extract_domains(source: &str, script_url: &str) -> Vec<DomainIntel> {
    extract_domains_unscoped(source, script_url)
}

/// Same as [`extract_domains`] but marks `in_scope` using the supplied host predicate.
pub fn extract_domains_with_scope<F: Fn(&str) -> bool>(
    source: &str,
    script_url: &str,
    in_scope: F,
) -> Vec<DomainIntel> {
    let mut domains = extract_domains_unscoped(source, script_url);
    mark_domains_in_scope(&mut domains, in_scope);
    domains
}

/// Mark `domains[].in_scope` via a host predicate (e.g. `ScopePolicy::host_in_scope`).
pub fn mark_domains_in_scope<F: Fn(&str) -> bool>(domains: &mut [DomainIntel], in_scope: F) {
    for d in domains.iter_mut() {
        d.in_scope = in_scope(&d.host);
    }
}

fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (oct[0] == 100 && (64..=127).contains(&oct[1]))
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

fn extract_ips_unscoped(source: &str, script_url: &str) -> Vec<IpIntel> {
    let mut out: Vec<IpIntel> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for m in ipv4_regex().find_iter(source) {
        let Ok(ip) = m.as_str().parse::<IpAddr>() else {
            continue;
        };
        if !seen.insert(ip.to_string()) {
            continue;
        }
        out.push(IpIntel {
            ip: ip.to_string(),
            script_url: script_url.to_string(),
            private: is_private_ip(&ip),
            in_scope: false,
        });
    }
    out
}

/// Extract IPv4 literals from JS source. `in_scope` defaults to `false`.
pub fn extract_ips(source: &str, script_url: &str) -> Vec<IpIntel> {
    extract_ips_unscoped(source, script_url)
}

/// Same as [`extract_ips`] but marks `in_scope` using the supplied predicate.
pub fn extract_ips_with_scope<F: Fn(&str) -> bool>(
    source: &str,
    script_url: &str,
    in_scope: F,
) -> Vec<IpIntel> {
    let mut ips = extract_ips_unscoped(source, script_url);
    for ip in &mut ips {
        ip.in_scope = in_scope(&ip.ip);
    }
    ips
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_objects_are_balanced_and_redacted() {
        let src = r#"
window.config = {
  baseURL: "https://api.target.com/prod-api",
  password: "hunter2secret",
  nested: { a: "x}y", b: 2 },
  note: "keep me"
};
const other = 1;
"#;
        let blocks = extract_configs(src, "https://t.com/app.js");
        let cfg = blocks.iter().find(|b| b.key == "config").expect("config block");
        assert!(cfg.content.starts_with('{'));
        assert!(cfg.content.contains("keep me"), "{}", cfg.content);
        assert!(!cfg.content.contains("hunter2secret"), "{}", cfg.content);
        assert!(cfg.content.contains("nested"));
        assert!(!cfg.content.ends_with("};"), "{}", cfg.content);
    }

    #[test]
    fn initial_state_and_property_configs_extracted() {
        let src = r#"
window.__INITIAL_STATE__ = { user: { name: "a" }, flag: true };
const base = { baseURL: "/prod-api" };
const apiUrl = "https://api.target.com";
"#;
        let blocks = extract_configs(src, "https://t.com/app.js");
        assert!(blocks.iter().any(|b| b.key == "__INITIAL_STATE__"), "{blocks:#?}");
        assert!(
            blocks.iter().any(|b| b.key == "baseURL" && b.content.contains("/prod-api")),
            "{blocks:#?}"
        );
    }

    #[test]
    fn multi_env_urls_domains_and_ips_with_scope() {
        let src = r#"
const env = { devUrl: "https://dev.target.com/api", prodUrl: "https://prod.target.com/api" };
fetch("https://cdn.target.com/static/app.js");
const host = "https://sub.target.com/x";
const ip = "192.168.111.10";
"#;
        let envs = extract_env_urls(src);
        assert!(envs.contains(&"https://dev.target.com/api".to_string()), "{envs:?}");
        assert!(envs.contains(&"https://prod.target.com/api".to_string()));

        let domains = extract_domains_with_scope(src, "https://t.com/app.js", |h| {
            h.ends_with("target.com")
        });
        let dev = domains.iter().find(|d| d.host == "dev.target.com").expect("dev domain");
        assert_eq!(dev.url.as_deref(), Some("https://dev.target.com/api"));
        assert!(dev.in_scope);
        assert_eq!(dev.source, "multi_env");
        assert!(domains.iter().any(|d| d.host == "sub.target.com"));
        // IPs must not be reported as domains.
        assert!(!domains.iter().any(|d| d.host == "192.168.111.10"));

        let ips = extract_ips_with_scope(src, "https://t.com/app.js", |ip| ip == "192.168.111.10");
        let hit = ips.iter().find(|i| i.ip == "192.168.111.10").expect("ip hit");
        assert!(hit.private);
        assert!(hit.in_scope);
    }
}
