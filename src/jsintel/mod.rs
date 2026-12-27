//! Lightweight JS attack-surface intelligence engine.
//!
//! Pure-Rust lexical evaluation (no full JS AST parser):
//! - [`eval`]: constant table + `+` concatenation + template literal evaluation,
//!   `baseURL` inference, webpack/Vite chunk URL extraction and semantic endpoint tags.
//! - [`fingerprint`]: frontend/build-tool/component and backend/WAF fingerprint rules.
//! - [`secrets`]: hardcoded credential candidates (masked, never stores full secrets).
//! - [`config`]: config-object extraction, multi-environment URLs, domains and IPs.

pub mod config;
pub mod eval;
pub mod fingerprint;
pub mod secrets;

use serde::{Deserialize, Serialize};

/// Aggregated intelligence extracted from one or more JS scripts + traffic samples.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JsIntelReport {
    #[serde(default)]
    pub scripts_analyzed: usize,
    #[serde(default)]
    pub scripts_skipped: usize,
    #[serde(default)]
    pub tech_stack: TechStackReport,
    #[serde(default)]
    pub endpoints: Vec<IntelEndpoint>,
    #[serde(default)]
    pub secrets: Vec<SecretCandidate>,
    #[serde(default)]
    pub configs: Vec<ConfigBlock>,
    #[serde(default)]
    pub domains: Vec<DomainIntel>,
    #[serde(default)]
    pub ips: Vec<IpIntel>,
    #[serde(default)]
    pub missing_chunk_urls: Vec<String>,
}

/// One normalized API endpoint candidate extracted from JS.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IntelEndpoint {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub resolved_url: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub category_tag: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub base_inferred: bool,
    #[serde(default)]
    pub asset: bool,
    #[serde(default)]
    pub script_url: String,
    #[serde(default)]
    pub line: usize,
    #[serde(default)]
    pub param_hints: Vec<String>,
    #[serde(default)]
    pub snippet: String,
}

/// One fingerprint hit (framework, component, server or WAF).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FingerprintHit {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub version_source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TechStackReport {
    #[serde(default)]
    pub frontend: Vec<FingerprintHit>,
    #[serde(default)]
    pub backend: Vec<FingerprintHit>,
    #[serde(default)]
    pub waf: Vec<FingerprintHit>,
    #[serde(default)]
    pub components: Vec<FingerprintHit>,
}

/// Hardcoded credential candidate (always masked; never contains the raw value).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretCandidate {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub key_name: Option<String>,
    #[serde(default)]
    pub masked_value: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub script_url: String,
    #[serde(default)]
    pub line: usize,
    #[serde(default)]
    pub snippet: String,
}

/// Redacted config-object block extracted from JS.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigBlock {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub script_url: String,
}

/// Domain / subdomain intelligence extracted from JS with scope marking.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DomainIntel {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub script_url: String,
    #[serde(default)]
    pub in_scope: bool,
    /// `multi_env` for config environment URLs, `js_url` for general URL references.
    #[serde(default)]
    pub source: String,
}

/// IPv4 literal extracted from JS with scope marking.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpIntel {
    pub ip: String,
    #[serde(default)]
    pub script_url: String,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub in_scope: bool,
}

/// Analyze a single JS source into a complete report.
///
/// `origin` is the owning page origin used to resolve relative paths; `in_scope` is a host
/// predicate (e.g. from `ScopePolicy::host_in_scope`) used to mark domains/IPs.
pub fn analyze_source(
    script_url: &str,
    source: &str,
    origin: &str,
    in_scope: &dyn Fn(&str) -> bool,
) -> JsIntelReport {
    let endpoints = eval::evaluate_endpoints(source, origin, script_url);
    let tech_stack = fingerprint::scan_js(source, script_url);
    let secrets = secrets::scan_secrets(source, script_url);
    let configs = config::extract_configs(source, script_url);
    let domains = config::extract_domains_with_scope(source, script_url, in_scope);
    let ips = config::extract_ips_with_scope(source, script_url, in_scope);
    let missing_chunk_urls = eval::extract_chunk_urls(source, origin);
    JsIntelReport {
        scripts_analyzed: 1,
        scripts_skipped: 0,
        tech_stack,
        endpoints,
        secrets,
        configs,
        domains,
        ips,
        missing_chunk_urls,
    }
}

/// Merge `incoming` into `target` with deduplication on endpoints/secrets/domains/IPs/chunks.
pub fn merge_reports(target: &mut JsIntelReport, incoming: JsIntelReport) {
    target.scripts_analyzed += incoming.scripts_analyzed;
    target.scripts_skipped += incoming.scripts_skipped;
    fingerprint::merge_tech_stack(&mut target.tech_stack, incoming.tech_stack);

    for ep in incoming.endpoints {
        let key = (
            ep.resolved_url.clone(),
            ep.method.as_deref().unwrap_or("").to_ascii_uppercase(),
        );
        let existing = target.endpoints.iter_mut().find(|e| {
            (
                e.resolved_url.clone(),
                e.method.as_deref().unwrap_or("").to_ascii_uppercase(),
            ) == key
        });
        match existing {
            Some(e) => {
                let new_rank = eval::confidence_rank(&ep.confidence);
                let old_rank = eval::confidence_rank(&e.confidence);
                let prefer_new = (!ep.base_inferred && e.base_inferred)
                    || (ep.base_inferred == e.base_inferred && new_rank > old_rank);
                if prefer_new {
                    *e = ep;
                }
            }
            None => target.endpoints.push(ep),
        }
    }

    for sec in incoming.secrets {
        let dup = target.secrets.iter().any(|s| {
            s.kind == sec.kind
                && s.masked_value == sec.masked_value
                && s.script_url == sec.script_url
        });
        if !dup {
            target.secrets.push(sec);
        }
    }

    for cfg in incoming.configs {
        let dup = target
            .configs
            .iter()
            .any(|c| c.key == cfg.key && c.content == cfg.content && c.script_url == cfg.script_url);
        if !dup {
            target.configs.push(cfg);
        }
    }

    for d in incoming.domains {
        let dup = target.domains.iter().any(|x| x.host == d.host);
        if !dup {
            target.domains.push(d);
        } else if let Some(x) = target.domains.iter_mut().find(|x| x.host == d.host) {
            if x.url.is_none() && d.url.is_some() {
                x.url = d.url;
            }
            x.in_scope |= d.in_scope;
        }
    }

    for ip in incoming.ips {
        let dup = target.ips.iter().any(|x| x.ip == ip.ip);
        if !dup {
            target.ips.push(ip);
        } else if let Some(x) = target.ips.iter_mut().find(|x| x.ip == ip.ip) {
            x.in_scope |= ip.in_scope;
        }
    }

    for url in incoming.missing_chunk_urls {
        if !target.missing_chunk_urls.contains(&url) {
            target.missing_chunk_urls.push(url);
        }
    }
}
