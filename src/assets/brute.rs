//! Domain brute-force engine (asset collection batch 2, spec §6):
//! * candidate generation (roots from existing subdomains + JS endpoints, suffix combos,
//!   permutation of known subdomain labels, company name/product prefixes incl. pinyin,
//!   built-in common prefixes, user-supplied words) — no single fixed dictionary;
//! * validation pipeline reusing [`super::domain`]: DNS resolution -> wildcard baseline
//!   comparison -> HTTP probing only for in-scope domains (rate-limited, policy-checked);
//! * discovered subdomains are written to the asset data layer with [`AssetSource::DomainBrute`].
//!
//! Also provides the `domain_brute` built-in tool.

use super::domain::{
    DomainCollectOptions, DomainSourceContext, DomainStatus,
    HttpProber, RateLimiter, compute_wildcard_baseline_cancellable, host_matches_domain,
    normalize_target_domain, probe_domain_status, resolve_ips_via_cancellable,
    resolver_for_options_checked, valid_hostname,
};
use super::tool::resolve_owner;
use super::{
    AssetDraft, AssetFilter, AssetKind, AssetSource, AssetSourceRecord, AssetStore,
    DEFAULT_RATE_LIMIT_PER_SEC, address_policy, cancel, now_unix_ms,
};
use crate::browser::policy::BrowserPolicyConfig;
use crate::browser::BrowserPool;
use crate::scope::ScopePolicy;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use url::Url;

pub const DOMAIN_BRUTE_TOOL_NAME: &str = "domain_brute";
pub const DEFAULT_MAX_CANDIDATES: usize = 300;
pub const MAX_CANDIDATES_HARD: usize = 5_000;
pub const DEFAULT_BRUTE_TIMEOUT_MS: u64 = 8_000;
const MAX_TOOL_DISCOVERED: usize = 100;
const MAX_USER_WORDS: usize = 200;
const MAX_ROOT_TOKENS: usize = 40;
const MAX_PERMUTE_PARTS: usize = 20;
const MAX_KNOWN_SUBDOMAINS: usize = 2_000;
const MAX_ENDPOINT_ASSETS: usize = 2_000;
const MAX_COMPANY_ASSETS: usize = 500;

/// Built-in common prefixes (supplementary; kept compact — the main candidates come from the
/// target's own data). Order is deterministic; `api` is first so small `max_candidates` values
/// still include it.
pub const BUILTIN_PREFIXES: &[&str] = &[
    "api", "dev", "test", "staging", "uat", "prod", "beta", "old", "new", "v2",
    "www", "m", "wap", "app", "admin", "portal", "oa", "crm", "erp", "hr",
    "mail", "smtp", "webmail", "vpn", "sso", "auth", "login", "account", "user", "service",
    "gateway", "gw", "static", "cdn", "img", "assets", "files", "download", "upload", "oss",
    "docs", "wiki", "help", "support", "status", "monitor", "log", "logs", "git", "gitlab",
    "jenkins", "ci", "k8s", "kibana", "grafana", "prometheus", "apm", "trace", "search", "es",
    "redis", "db", "mysql", "mq", "kafka", "ws", "socket", "push", "notify", "sms",
    "pay", "payment", "order", "shop", "mall", "cloud", "data", "bi", "report", "open",
];

const BRUTE_SUFFIXES: &[&str] = &[
    "api", "dev", "test", "old", "new", "v2", "prod", "staging", "uat", "beta", "admin", "app",
];

const STOP_ROOTS: &[&str] = &[
    "www", "ns", "ns1", "ns2", "ns3", "ns4", "dns", "localhost", "wildcard", "local", "default",
    "root", "mailer", "mx",
];

const STOP_JS_TOKENS: &[&str] = &[
    "index", "main", "app", "chunk", "vendor", "runtime", "polyfill", "static", "assets",
    "public", "src", "dist", "node_modules", "js", "css", "html", "json", "map", "api", "v1",
    "v2", "v3", "get", "post", "put", "delete", "patch", "list", "add", "edit", "update",
    "create", "remove", "detail", "info", "data", "result", "results", "error", "success",
    "true", "false", "null", "undefined", "function", "const", "let", "var", "return", "import",
    "export", "default", "module", "window", "document", "fetch", "axios", "http", "https",
    "request", "response", "params", "query", "string", "number", "boolean", "object", "array",
    "common", "utils", "util", "helper", "helpers", "config", "settings", "types", "type",
];

// ---------------------------------------------------------------------------
// Candidate generation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct BruteGeneration {
    /// Deduplicated candidate FQDNs (capped at `max_candidates`), deterministic order.
    pub candidates: Vec<String>,
    /// Candidate generation strategies that were enabled (normalized names, plus `words` when
    /// user words were supplied).
    pub strategies: Vec<String>,
    /// Candidate FQDN -> strategies that produced it.
    pub by_candidate: BTreeMap<String, Vec<String>>,
    /// Extracted roots used for suffix combinations / root candidates.
    pub roots: Vec<String>,
    /// Per-strategy unique candidate count before the final cap.
    pub counts: BTreeMap<String, usize>,
    pub warnings: Vec<String>,
}

/// Normalize/validate the `sources` parameter (candidate generation strategies). Empty means
/// all built-in strategies. `words` is accepted as an explicit marker for user words.
pub fn normalize_brute_sources(raw: &[String]) -> Result<Vec<String>, String> {
    const ORDER: [&str; 5] = ["roots", "suffixes", "permute", "company", "builtin"];
    if raw.is_empty() {
        return Ok(ORDER.iter().map(|s| s.to_string()).collect());
    }
    let mut out: Vec<String> = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = match trimmed.to_ascii_lowercase().as_str() {
            "roots" | "root" => "roots",
            "suffixes" | "suffix" | "affix" => "suffixes",
            "permute" | "permutation" | "permutations" | "perm" => "permute",
            "company" | "enterprise" | "company_info" => "company",
            "builtin" | "common" | "prefixes" | "dictionary" => "builtin",
            "words" | "word" | "user" => "words",
            other => {
                return Err(format!(
                    "invalid brute source `{other}` (expected one of roots, suffixes, permute, company, builtin, words)"
                ));
            }
        };
        if !out.iter().any(|s| s == normalized) {
            out.push(normalized.to_string());
        }
    }
    if out.is_empty() {
        return Ok(ORDER.iter().map(|s| s.to_string()).collect());
    }
    Ok(out)
}

fn label_valid(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn looks_like_hash(label: &str) -> bool {
    label.len() >= 16
        && label
            .chars()
            .all(|c| c.is_ascii_hexdigit())
        && label.chars().any(|c| c.is_ascii_digit())
}

fn finalize_candidate(raw: &str, domain: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("*.")
        .trim_matches('.')
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let suffix = format!(".{domain}");
    let candidate = if trimmed == domain {
        return None;
    } else if trimmed.ends_with(&suffix) {
        if !valid_hostname(&trimmed) {
            return None;
        }
        trimmed
    } else if trimmed.contains('.') {
        if !trimmed.split('.').all(label_valid) {
            return None;
        }
        let full = format!("{trimmed}{suffix}");
        if !valid_hostname(&full) {
            return None;
        }
        full
    } else {
        if !label_valid(&trimmed) {
            return None;
        }
        let full = format!("{trimmed}{suffix}");
        if !valid_hostname(&full) {
            return None;
        }
        full
    };
    if candidate == domain || !host_matches_domain(&candidate, domain) {
        return None;
    }
    Some(candidate)
}

fn sanitize_root_token(raw: &str) -> Option<String> {
    let token = raw.trim().to_ascii_lowercase();
    if token.len() < 2 || token.len() > 24 {
        return None;
    }
    if STOP_ROOTS.iter().any(|s| *s == token) {
        return None;
    }
    if token.chars().all(|c| c.is_ascii_digit()) || looks_like_hash(&token) {
        return None;
    }
    if token.starts_with('v')
        && token.len() > 1
        && token[1..].chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    if !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return None;
    }
    Some(token)
}

fn split_identifier_tokens(raw: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = raw.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_alphanumeric() {
            // camelCase boundary: insert separator before an uppercase letter following a
            // lowercase/digit, or before a lowercase after an uppercase run.
            if ch.is_ascii_uppercase()
                && !current.is_empty()
                && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit())
            {
                tokens.push(std::mem::take(&mut current));
            } else if ch.is_ascii_lowercase()
                && current.len() > 1
                && current.chars().rev().take(2).all(|c| c.is_ascii_uppercase())
            {
                let last = current.pop().unwrap();
                tokens.push(std::mem::take(&mut current));
                current.push(last);
            }
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
        .into_iter()
        .filter_map(|t| sanitize_root_token(&t))
        .filter(|t| !STOP_JS_TOKENS.iter().any(|s| *s == t))
        .collect()
}

/// Common Chinese company/industry terms -> English abbreviation tokens used to derive
/// candidate prefixes from Chinese company names (e.g. 示例科技 -> shilitech / sltech).
const CN_EN_ABBREVIATIONS: &[(&str, &[&str])] = &[
    ("人工智能", &["ai"]),
    ("信息科技", &["it"]),
    ("信息技术", &["it"]),
    ("电子商务", &["ecom"]),
    ("供应链", &["scm"]),
    ("新能源", &["ne"]),
    ("云计算", &["cloud"]),
    ("云服务", &["cloud"]),
    ("大数据", &["data"]),
    ("物联网", &["iot"]),
    ("互联网", &["net"]),
    ("房地产", &["realestate"]),
    ("自动化", &["auto"]),
    ("科技", &["tech"]),
    ("技术", &["tech"]),
    ("网络", &["net"]),
    ("信息", &["info"]),
    ("数据", &["data"]),
    ("智能", &["ai"]),
    ("电子", &["elec"]),
    ("通信", &["comm"]),
    ("系统", &["sys"]),
    ("安全", &["sec"]),
    ("金融", &["fin"]),
    ("投资", &["invest"]),
    ("资本", &["capital"]),
    ("管理", &["mgmt"]),
    ("咨询", &["consult"]),
    ("服务", &["service"]),
    ("国际", &["intl"]),
    ("中国", &["cn"]),
    ("集团", &["group"]),
    ("控股", &["holding"]),
    ("实业", &["ind"]),
    ("发展", &["dev"]),
    ("工程", &["eng"]),
    ("贸易", &["trade"]),
    ("商贸", &["trade"]),
    ("文化", &["culture"]),
    ("传媒", &["media"]),
    ("物流", &["logi"]),
    ("医药", &["pharma"]),
    ("生物", &["bio"]),
    ("能源", &["energy"]),
    ("汽车", &["auto"]),
    ("制造", &["mfg"]),
    ("机械", &["mech"]),
    ("电气", &["elec"]),
    ("环保", &["env"]),
    ("证券", &["sec"]),
    ("银行", &["bank"]),
    ("保险", &["ins"]),
    ("基金", &["fund"]),
    ("资产", &["asset"]),
    ("地产", &["realestate"]),
    ("教育", &["edu"]),
    ("医疗", &["med"]),
    ("健康", &["health"]),
    ("农业", &["agri"]),
    ("食品", &["food"]),
    ("旅游", &["travel"]),
    ("酒店", &["hotel"]),
    ("航空", &["air"]),
    ("港口", &["port"]),
    ("建设", &["build"]),
    ("建筑", &["build"]),
    ("设计", &["design"]),
    ("营销", &["mkt"]),
    ("广告", &["ad"]),
    ("游戏", &["game"]),
    ("娱乐", &["ent"]),
    ("影视", &["film"]),
    ("音乐", &["music"]),
    ("体育", &["sport"]),
    ("零售", &["retail"]),
    ("电商", &["ecom"]),
    ("软件", &["soft"]),
    ("云", &["cloud"]),
];

/// Common Chinese region/administrative prefixes -> English abbreviation tokens (for forms such
/// as 北京示例科技 -> bjshili / bjshilitech).
const REGION_EN_ABBREVIATIONS: &[(&str, &str)] = &[
    ("内蒙古", "nmg"),
    ("黑龙江", "hlj"),
    ("石家庄", "sjz"),
    ("北京", "bj"),
    ("上海", "sh"),
    ("天津", "tj"),
    ("重庆", "cq"),
    ("广东", "gd"),
    ("广州", "gz"),
    ("深圳", "sz"),
    ("浙江", "zj"),
    ("杭州", "hz"),
    ("江苏", "js"),
    ("南京", "nj"),
    ("苏州", "su"),
    ("福建", "fj"),
    ("厦门", "xm"),
    ("福州", "fz"),
    ("山东", "sd"),
    ("济南", "jn"),
    ("青岛", "qd"),
    ("四川", "sc"),
    ("成都", "cd"),
    ("湖北", "hb"),
    ("武汉", "wh"),
    ("湖南", "hn"),
    ("长沙", "cs"),
    ("河南", "ha"),
    ("郑州", "zz"),
    ("河北", "he"),
    ("陕西", "sn"),
    ("西安", "xa"),
    ("山西", "sx"),
    ("太原", "ty"),
    ("安徽", "ah"),
    ("合肥", "hf"),
    ("辽宁", "ln"),
    ("大连", "dl"),
    ("沈阳", "sy"),
    ("吉林", "jl"),
    ("长春", "cc"),
    ("云南", "yn"),
    ("昆明", "km"),
    ("贵州", "gz"),
    ("贵阳", "gy"),
    ("广西", "gx"),
    ("南宁", "nn"),
    ("海南", "hi"),
    ("海口", "hk"),
    ("甘肃", "gs"),
    ("兰州", "lz"),
    ("新疆", "xj"),
    ("宁夏", "nx"),
    ("青海", "qh"),
    ("西藏", "xz"),
    ("中国", "cn"),
    ("香港", "hk"),
    ("台湾", "tw"),
];

fn valid_brute_prefix(prefix: &str) -> bool {
    let p = prefix.trim();
    p.len() >= 2
        && p.len() <= 60
        && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !p.chars().all(|c| c.is_ascii_digit())
}

fn find_cn_en_term(rest: &str) -> Option<(&'static str, &'static [&'static str])> {
    CN_EN_ABBREVIATIONS
        .iter()
        .filter(|(term, _)| rest.starts_with(*term))
        .max_by_key(|(term, _)| term.chars().count())
        .map(|(term, tokens)| (*term, *tokens))
}

/// Split a Chinese company-name form into the non-industry core text and the English
/// abbreviation tokens for recognised industry/legal terms.
fn split_company_en_terms(form: &str) -> (String, Vec<&'static str>) {
    let mut core = String::new();
    let mut tokens: Vec<&'static str> = Vec::new();
    let mut rest = form;
    while !rest.is_empty() {
        if let Some((term, matched)) = find_cn_en_term(rest) {
            for token in matched {
                if !tokens.contains(token) {
                    tokens.push(token);
                }
            }
            rest = &rest[term.len()..];
            continue;
        }
        let ch = rest.chars().next().unwrap();
        core.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    (core, tokens)
}

/// English-abbreviation candidate prefixes derived from a Chinese company-name form:
/// core pinyin + industry abbreviation (`shilitech`, `shili-tech`), core pinyin initials +
/// abbreviation (`sltech`, `sl-tech`), region-abbreviation forms (`bjshili`, `bjshilitech`), and
/// the abbreviation itself when the whole form is an industry term.
fn english_abbreviation_prefixes(form: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let push = |candidate: String, out: &mut Vec<String>| {
        let c = candidate.trim().to_ascii_lowercase();
        if valid_brute_prefix(&c) && !out.iter().any(|x| x == &c) {
            out.push(c);
        }
    };
    let region = REGION_EN_ABBREVIATIONS
        .iter()
        .filter(|(name, _)| {
            form.starts_with(*name) && form.chars().count() > name.chars().count() + 1
        })
        .max_by_key(|(name, _)| name.chars().count());
    let (region_abbr, rest) = match region {
        Some((name, abbr)) => (Some(*abbr), &form[name.len()..]),
        None => (None, form),
    };
    let (core, tokens) = split_company_en_terms(rest);
    if tokens.is_empty() && region_abbr.is_none() {
        return out;
    }
    let en_join = tokens.join("");
    let en_hyphen = tokens.join("-");
    let core_pinyin = transliterate_chinese(&core, false).unwrap_or_default();
    let core_initials = transliterate_chinese(&core, true).unwrap_or_default();
    if !tokens.is_empty() {
        if core_pinyin.chars().count() >= 2 {
            push(format!("{core_pinyin}{en_join}"), &mut out);
            push(format!("{core_pinyin}-{en_join}"), &mut out);
        }
        if core_initials.len() >= 2 {
            push(format!("{core_initials}{en_join}"), &mut out);
            push(format!("{core_initials}-{en_join}"), &mut out);
        }
        if let Some(abbr) = region_abbr {
            if core_pinyin.chars().count() >= 2 {
                push(format!("{abbr}{core_pinyin}{en_join}"), &mut out);
                push(format!("{abbr}{core_pinyin}"), &mut out);
            }
        }
        if core_pinyin.chars().count() < 2 {
            push(en_join.clone(), &mut out);
            if tokens.len() > 1 {
                push(en_hyphen, &mut out);
            }
        }
    } else if let Some(abbr) = region_abbr {
        if core_pinyin.chars().count() >= 2 {
            push(format!("{abbr}{core_pinyin}"), &mut out);
        }
    }
    out
}

/// Strip known Chinese company legal suffixes / region prefixes / industry suffixes and return
/// candidate prefix forms (pinyin, pinyin initials, English abbreviations and ASCII forms).
fn company_prefixes_from_name(raw: &str) -> Vec<String> {
    const LEGAL_SUFFIXES: &[&str] = &[
        "集团有限责任公司",
        "股份有限公司",
        "有限责任公司",
        "集团有限公司",
        "有限公司",
        "股份公司",
        "公司",
        "集团",
        "合伙企业",
        "企业",
        "工作室",
        "研究院",
        "研究所",
        "中心",
        "厂",
    ];
    const REGION_PREFIXES: &[&str] = &[
        "北京", "上海", "天津", "重庆", "广东", "广州", "深圳", "浙江", "杭州", "江苏", "南京",
        "苏州", "福建", "厦门", "福州", "山东", "济南", "青岛", "四川", "成都", "湖北", "武汉",
        "湖南", "长沙", "河南", "郑州", "河北", "石家庄", "陕西", "西安", "山西", "太原",
        "安徽", "合肥", "辽宁", "大连", "沈阳", "吉林", "长春", "黑龙江", "哈尔滨", "云南",
        "昆明", "贵州", "贵阳", "广西", "南宁", "海南", "海口", "甘肃", "兰州", "新疆",
        "乌鲁木齐", "内蒙古", "呼和浩特", "宁夏", "银川", "青海", "西宁", "西藏", "拉萨",
        "中国", "中华",
    ];
    const INDUSTRY_SUFFIXES: &[&str] = &[
        "信息科技", "网络科技", "电子科技", "智能科技", "数字科技", "信息技术", "网络技术",
        "电子技术", "云计算", "大数据", "人工智能", "物联网", "科技", "技术", "信息", "网络",
        "软件", "电子", "数据", "智能", "安全", "系统", "实业", "贸易", "商贸", "文化",
        "传媒", "投资", "管理", "咨询", "发展", "服务", "工程", "控股", "金融", "医药",
        "生物", "环保", "能源", "新能源", "汽车", "制造", "机械", "电气", "自动化", "通信",
        "物流", "供应链", "电商", "数字",
    ];

    let mut cleaned = String::new();
    let mut depth = 0usize;
    for ch in raw.trim().chars() {
        match ch {
            '（' | '(' => depth += 1,
            '）' | ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && !ch.is_whitespace() => cleaned.push(ch),
            _ => {}
        }
    }
    if cleaned.is_empty() {
        return Vec::new();
    }
    let mut forms: Vec<String> = Vec::new();
    let push_form = |s: String, forms: &mut Vec<String>| {
        let s = s.trim().to_string();
        if s.chars().count() >= 2 && !forms.iter().any(|f| f == &s) {
            forms.push(s);
        }
    };
    push_form(cleaned.clone(), &mut forms);
    let mut base = cleaned.clone();
    loop {
        let mut stripped = false;
        for suffix in LEGAL_SUFFIXES {
            if base.ends_with(suffix) && base.chars().count() > suffix.chars().count() + 1 {
                base = base[..base.len() - suffix.len()].to_string();
                stripped = true;
                push_form(base.clone(), &mut forms);
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    let mut candidates_bases: Vec<String> = forms.clone();
    for form in forms.clone() {
        if let Some(region) = REGION_PREFIXES.iter().find(|r| form.starts_with(*r))
            && form.chars().count() > region.chars().count() + 1
        {
            let stripped = form[region.len()..].to_string();
            if !candidates_bases.contains(&stripped) {
                candidates_bases.push(stripped.clone());
            }
            if let Some(industry) = INDUSTRY_SUFFIXES.iter().find(|s| stripped.ends_with(*s))
                && stripped.chars().count() > industry.chars().count() + 1
            {
                let core = stripped[..stripped.len() - industry.len()].to_string();
                if !candidates_bases.contains(&core) {
                    candidates_bases.push(core);
                }
            }
        }
        if let Some(industry) = INDUSTRY_SUFFIXES.iter().find(|s| form.ends_with(*s))
            && form.chars().count() > industry.chars().count() + 1
        {
            let core = form[..form.len() - industry.len()].to_string();
            if !candidates_bases.contains(&core) {
                candidates_bases.push(core);
            }
        }
    }

    let mut out: Vec<String> = Vec::new();
    let push_prefix = |prefix: String, out: &mut Vec<String>| {
        if out.len() >= 64 {
            return;
        }
        let p = prefix.trim().to_ascii_lowercase();
        if valid_brute_prefix(&p) && !out.iter().any(|o| o == &p) {
            out.push(p);
        }
    };
    for form in candidates_bases {
        let has_cjk = form.chars().any(|c| !c.is_ascii());
        if has_cjk {
            if let Some(pinyin) = transliterate_chinese(&form, false) {
                push_prefix(pinyin, &mut out);
            }
            if let Some(initials) = transliterate_chinese(&form, true)
                && initials.len() >= 2
            {
                push_prefix(initials, &mut out);
            }
            for prefix in english_abbreviation_prefixes(&form) {
                push_prefix(prefix, &mut out);
            }
            // ASCII parts mixed with Chinese (e.g. "华为Cloud") are also useful on their own.
            let ascii: String = form
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase();
            if ascii.len() >= 2 {
                push_prefix(ascii, &mut out);
            }
        } else {
            let tokens: Vec<String> = split_identifier_tokens(&form);
            if !tokens.is_empty() {
                let joined = tokens.join("");
                push_prefix(joined, &mut out);
                if tokens.len() > 1 {
                    push_prefix(tokens.join("-"), &mut out);
                    push_prefix(tokens[0].clone(), &mut out);
                    let initials: String = tokens
                        .iter()
                        .filter_map(|t| t.chars().next())
                        .collect();
                    if initials.len() >= 2 {
                        push_prefix(initials, &mut out);
                    }
                    for token in &tokens {
                        if token.len() >= 3
                            && ![
                                "the", "and", "for", "ltd", "inc", "llc", "co", "corp",
                                "company", "limited", "group",
                            ]
                            .contains(&token.as_str())
                        {
                            push_prefix(token.clone(), &mut out);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Extract company/product prefixes from Company asset node attributes.
fn company_prefixes_from_node(node: &super::AssetNode) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let add_name = |raw: &str, out: &mut Vec<String>| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        // Skip opaque ids (entid / credit codes with no meaningful name).
        if !trimmed.chars().any(|c| c.is_alphabetic() || !c.is_ascii()) {
            return;
        }
        for prefix in company_prefixes_from_name(trimmed) {
            if !out.contains(&prefix) {
                out.push(prefix);
            }
        }
        let ascii: String = trimmed
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        if ascii.len() >= 2 && !ascii.chars().all(|c| c.is_ascii_digit()) && !out.contains(&ascii) {
            out.push(ascii);
        }
    };
    if let Some(label) = node.label.as_deref() {
        add_name(label, &mut out);
    }
    if !node.value.chars().all(|c| c.is_ascii_digit()) {
        add_name(&node.value, &mut out);
    }
    let keys = [
        "short_name", "shortName", "brand", "brands", "products", "product", "product_names",
        "简称", "品牌", "产品", "产品名", "english_name", "englishName", "en_name", "name_en",
    ];
    fn collect_strings(value: &Value, out: &mut Vec<String>, depth: usize) {
        if depth > 3 || out.len() >= 30 {
            return;
        }
        match value {
            Value::String(s) => out.push(s.clone()),
            Value::Array(items) => {
                for item in items {
                    collect_strings(item, out, depth + 1);
                }
            }
            Value::Object(map) => {
                for (_, item) in map {
                    collect_strings(item, out, depth + 1);
                }
            }
            _ => {}
        }
    }
    let mut extra: Vec<String> = Vec::new();
    for key in keys {
        if let Some(value) = node.attributes.get(key) {
            collect_strings(value, &mut extra, 0);
        }
    }
    if let Some(Value::Object(props)) = node.attributes.get("properties") {
        for key in keys {
            if let Some(value) = props.get(key) {
                collect_strings(value, &mut extra, 0);
            }
        }
    }
    for raw in extra {
        add_name(&raw, &mut out);
    }
    out.truncate(64);
    out
}

/// Pinyin table covering the 3,755 GB2312 level-1 common Chinese characters plus common
/// company/brand name characters (GB2312 level-2 extras and overrides tailored for company names;
/// polyphonic characters use the reading most common in Chinese company names, with phrase-level
/// overrides in [`PINYIN_PHRASE_OVERRIDES`]). Generated from standard Hanyu Pinyin readings.
const PINYIN_TABLE: &str = "\
一:yi 丁:ding 七:qi 万:wan 丈:zhang 三:san 上:shang 下:xia 不:bu 与:yu 丑:chou 专:zhuan 且:qie 世:shi 丘:qiu 丙:bing
业:ye 丛:cong 东:dong 丝:si 丢:diu 两:liang 严:yan 丧:sang 个:ge 丫:ya 中:zhong 丰:feng 串:chuan 临:lin 丸:wan 丹:dan
为:wei 主:zhu 丽:li 举:ju 乃:nai 久:jiu 么:me 义:yi 之:zhi 乌:wu 乍:zha 乎:hu 乏:fa 乐:le 乒:ping 乓:pang
乔:qiao 乖:guai 乘:cheng 乙:yi 九:jiu 乞:qi 也:ye 习:xi 乡:xiang 书:shu 买:mai 乱:luan 乳:ru 乾:qian 了:le 予:yu
争:zheng 事:shi 二:er 于:yu 亏:kui 云:yun 互:hu 五:wu 井:jing 亚:ya 些:xie 亡:wang 亢:kang 交:jiao 亥:hai 亦:yi
产:chan 亨:heng 亩:mu 享:xiang 京:jing 亭:ting 亮:liang 亲:qin 人:ren 亿:yi 什:shen 仁:ren 仅:jin 仆:pu 仇:chou 今:jin
介:jie 仍:reng 从:cong 仑:lun 仓:cang 仔:zai 仕:shi 他:ta 仗:zhang 付:fu 仙:xian 仟:qian 代:dai 令:ling 以:yi 仪:yi
们:men 仰:yang 仲:zhong 件:jian 价:jia 任:ren 份:fen 仿:fang 企:qi 伊:yi 伍:wu 伎:ji 伏:fu 伐:fa 休:xiu 众:zhong
优:you 伙:huo 会:hui 伞:san 伟:wei 传:chuan 伤:shang 伦:lun 伪:wei 伯:bo 估:gu 伴:ban 伶:ling 伸:shen 伺:ci 似:shi
佃:dian 但:dan 位:wei 低:di 住:zhu 佐:zuo 佑:you 体:ti 何:he 余:yu 佛:fo 作:zuo 你:ni 佣:yong 佩:pei 佬:lao
佯:yang 佰:bai 佳:jia 使:shi 侄:zhi 侈:chi 例:li 侍:shi 侗:dong 供:gong 依:yi 侠:xia 侣:lv 侥:jiao 侦:zhen 侧:ce
侨:qiao 侩:kuai 侮:wu 侯:hou 侵:qin 便:bian 促:cu 俄:e 俊:jun 俏:qiao 俐:li 俗:su 俘:fu 保:bao 俞:yu 信:xin
俩:lia 俭:jian 修:xiu 俯:fu 俱:ju 俺:an 倍:bei 倒:dao 倔:jue 倘:tang 候:hou 倚:yi 借:jie 倡:chang 倦:juan 倪:ni
债:zhai 值:zhi 倾:qing 假:jia 偏:pian 做:zuo 停:ting 健:jian 偶:ou 偷:tou 偿:chang 傀:gui 傅:fu 傈:li 傍:bang 傣:dai
储:chu 催:cui 傲:ao 傻:sha 像:xiang 僚:liao 僧:seng 僳:su 僵:jiang 僻:pi 儒:ru 儡:lei 儿:er 允:yun 元:yuan 兄:xiong
充:chong 兆:zhao 先:xian 光:guang 克:ke 免:mian 兑:dui 兔:tu 党:dang 兜:dou 兢:jing 入:ru 全:quan 八:ba 公:gong 六:liu
兰:lan 共:gong 关:guan 兴:xing 兵:bing 其:qi 具:ju 典:dian 兹:zi 养:yang 兼:jian 兽:shou 冀:ji 内:nei 冈:gang 冉:ran
册:ce 再:zai 冒:mao 冕:mian 冗:rong 写:xie 军:jun 农:nong 冠:guan 冤:yuan 冬:dong 冯:feng 冰:bing 冲:chong 决:jue 况:kuang
冶:ye 冷:leng 冻:dong 净:jing 凄:qi 准:zhun 凉:liang 凋:diao 凌:ling 减:jian 凑:cou 凛:lin 凝:ning 几:ji 凡:fan 凤:feng
凭:ping 凯:kai 凰:huang 凳:deng 凶:xiong 凸:tu 凹:ao 出:chu 击:ji 函:han 凿:zao 刀:dao 刁:diao 刃:ren 分:fen 切:qie
刊:kan 刑:xing 划:hua 列:lie 刘:liu 则:ze 刚:gang 创:chuang 初:chu 删:shan 判:pan 刨:pao 利:li 别:bie 刮:gua 到:dao
制:zhi 刷:shua 券:quan 刹:sha 刺:ci 刻:ke 刽:gui 剁:duo 剂:ji 剃:ti 削:xue 前:qian 剐:gua 剑:jian 剔:ti 剖:pou
剥:bo 剧:ju 剩:sheng 剪:jian 副:fu 割:ge 剿:jiao 劈:pi 力:li 劝:quan 办:ban 功:gong 加:jia 务:wu 劣:lie 动:dong
助:zhu 努:nu 劫:jie 励:li 劲:jin 劳:lao 势:shi 勃:bo 勇:yong 勉:mian 勋:xun 勒:lei 勘:kan 募:mu 勤:qin 勺:shao
勾:gou 勿:wu 匀:yun 包:bao 匆:cong 匈:xiong 化:hua 北:bei 匙:shi 匝:za 匠:jiang 匡:kuang 匣:xia 匪:fei 匹:pi 区:qu
医:yi 匿:ni 十:shi 千:qian 升:sheng 午:wu 卉:hui 半:ban 华:hua 协:xie 卑:bei 卒:zu 卓:zhuo 单:dan 卖:mai 南:nan
博:bo 卜:bo 卞:bian 占:zhan 卡:ka 卢:lu 卤:lu 卧:wo 卫:wei 卯:mao 印:yin 危:wei 即:ji 却:que 卵:luan 卷:juan
卸:xie 卿:qing 厂:chang 厄:e 厅:ting 历:li 厉:li 压:ya 厌:yan 厕:ce 厘:li 厚:hou 原:yuan 厢:xiang 厦:xia 厨:chu
厩:jiu 去:qu 县:xian 叁:san 参:can 又:you 叉:cha 及:ji 友:you 双:shuang 反:fan 发:fa 叔:shu 取:qu 受:shou 变:bian
叙:xu 叛:pan 叠:die 口:kou 古:gu 句:ju 另:ling 只:zhi 叫:jiao 召:zhao 叭:ba 叮:ding 可:ke 台:tai 史:shi 右:you
叶:ye 号:hao 司:si 叹:tan 叼:diao 吁:xu 吃:chi 各:ge 合:he 吉:ji 吊:diao 同:tong 名:ming 后:hou 吏:li 吐:tu
向:xiang 吓:xia 吕:lv 吗:ma 君:jun 吝:lin 吞:tun 吟:yin 吠:fei 否:fou 吧:ba 吨:dun 吩:fen 含:han 听:ting 吭:keng
吮:shun 启:qi 吱:zhi 吴:wu 吵:chao 吸:xi 吹:chui 吻:wen 吼:hou 吾:wu 呀:ya 呆:dai 呈:cheng 告:gao 呐:na 呕:ou
员:yuan 呛:qiang 呜:wu 呢:ne 周:zhou 味:wei 呵:he 呸:pei 呻:shen 呼:hu 命:ming 咀:ju 咆:pao 咋:za 和:he 咎:jiu
咏:yong 咐:fu 咒:zhou 咕:gu 咖:ka 咙:long 咨:zi 咬:yao 咯:ge 咱:zan 咳:ke 咸:xian 咽:yan 哀:ai 品:pin 哄:hong
哆:duo 哇:wa 哈:ha 哉:zai 响:xiang 哎:ai 哑:ya 哗:hua 哟:yo 哥:ge 哦:o 哨:shao 哩:li 哪:na 哭:ku 哮:xiao
哲:zhe 哺:bu 哼:heng 唁:yan 唆:suo 唇:chun 唉:ai 唐:tang 唤:huan 唬:hu 售:shou 唯:wei 唱:chang 唾:tuo 啃:ken 啄:zhuo
商:shang 啊:a 啡:fei 啤:pi 啥:sha 啦:la 啪:pa 啮:nie 啸:xiao 啼:ti 喀:ka 喂:wei 善:shan 喇:la 喉:hou 喊:han
喘:chuan 喜:xi 喝:he 喧:xuan 喳:zha 喷:pen 喻:yu 嗅:xiu 嗓:sang 嗜:shi 嗡:weng 嗣:si 嗽:sou 嘉:jia 嘎:ga 嘘:xu
嘛:ma 嘱:zhu 嘲:chao 嘴:zui 嘶:si 嘻:xi 嘿:hei 噎:ye 器:qi 噪:zao 噬:shi 噶:ga 嚎:hao 嚏:ti 嚣:xiao 嚷:rang
嚼:jue 囊:nang 囚:qiu 四:si 回:hui 因:yin 团:tuan 囤:dun 园:yuan 困:kun 囱:cong 围:wei 固:gu 国:guo 图:tu 圃:pu
圆:yuan 圈:quan 土:tu 圣:sheng 在:zai 圭:gui 地:di 圳:zhen 场:chang 圾:ji 址:zhi 均:jun 坊:fang 坍:tan 坎:kan 坏:huai
坐:zuo 坑:keng 块:kuai 坚:jian 坛:tan 坝:ba 坞:wu 坟:fen 坠:zhui 坡:po 坤:kun 坦:tan 坪:ping 坯:pi 坷:ke 垂:chui
垃:la 垄:long 型:xing 垒:lei 垚:yao 垛:duo 垢:gou 垣:yuan 垦:ken 垫:dian 垮:kua 埂:geng 埃:ai 埋:mai 城:cheng 埔:pu
域:yu 埠:bu 培:pei 基:ji 堂:tang 堆:dui 堑:qian 堕:duo 堡:bao 堤:di 堪:kan 堰:yan 堵:du 塌:ta 塑:su 塔:ta
塘:tang 塞:sai 填:tian 境:jing 墅:shu 墒:shang 墓:mu 墙:qiang 增:zeng 墟:xu 墨:mo 墩:dun 壁:bi 壕:hao 壤:rang 士:shi
壬:ren 壮:zhuang 声:sheng 壳:ke 壶:hu 壹:yi 处:chu 备:bei 复:fu 夏:xia 夕:xi 外:wai 多:duo 夜:ye 够:gou 大:da
天:tian 太:tai 夫:fu 央:yang 夯:hang 失:shi 头:tou 夷:yi 夸:kua 夹:jia 夺:duo 奄:yan 奇:qi 奈:nai 奉:feng 奋:fen
奎:kui 奏:zou 契:qi 奔:ben 奖:jiang 套:tao 奠:dian 奢:she 奥:ao 女:nv 奴:nu 奶:nai 奸:jian 她:ta 好:hao 如:ru
妄:wang 妆:zhuang 妇:fu 妈:ma 妊:ren 妒:du 妓:ji 妖:yao 妙:miao 妥:tuo 妨:fang 妮:ni 妹:mei 妻:qi 姆:mu 始:shi
姐:jie 姑:gu 姓:xing 委:wei 姚:yao 姜:jiang 姥:lao 姨:yi 姬:ji 姻:yin 姿:zi 威:wei 娃:wa 娄:lou 娇:jiao 娘:niang
娜:na 娟:juan 娠:shen 娥:e 娩:mian 娱:yu 娶:qu 婆:po 婉:wan 婚:hun 婪:lan 婴:ying 婶:shen 婿:xu 媒:mei 媚:mei
媳:xi 嫁:jia 嫂:sao 嫉:ji 嫌:xian 嫡:di 嫩:nen 子:zi 孔:kong 孕:yun 字:zi 存:cun 孙:sun 孜:zi 孝:xiao 孟:meng
季:ji 孤:gu 学:xue 孩:hai 孪:luan 孰:shu 孵:fu 孺:ru 孽:nie 宁:ning 它:ta 宅:zhai 宇:yu 守:shou 安:an 宋:song
完:wan 宏:hong 宗:zong 官:guan 宙:zhou 定:ding 宛:wan 宜:yi 宝:bao 实:shi 宠:chong 审:shen 客:ke 宣:xuan 室:shi 宦:huan
宪:xian 宫:gong 宰:zai 害:hai 宴:yan 宵:xiao 家:jia 容:rong 宽:kuan 宾:bin 宿:su 寂:ji 寄:ji 寅:yin 密:mi 寇:kou
富:fu 寐:mei 寒:han 寓:yu 寝:qin 寞:mo 察:cha 寡:gua 寥:liao 寨:zhai 寸:cun 对:dui 寺:si 寻:xun 导:dao 寿:shou
封:feng 射:she 将:jiang 尉:wei 尊:zun 小:xiao 少:shao 尔:er 尖:jian 尘:chen 尚:shang 尝:chang 尤:you 尧:yao 就:jiu 尸:shi
尹:yin 尺:chi 尼:ni 尽:jin 尾:wei 尿:niao 局:ju 屁:pi 层:ceng 居:ju 屈:qu 屉:ti 届:jie 屋:wu 屎:shi 屏:ping
屑:xie 展:zhan 属:shu 屠:tu 屡:lv 履:lv 屯:tun 山:shan 屹:yi 屿:yu 岁:sui 岂:qi 岔:cha 岗:gang 岛:dao 岩:yan
岭:ling 岳:yue 岸:an 岿:kui 峙:zhi 峡:xia 峦:luan 峨:e 峪:yu 峭:qiao 峰:feng 峻:jun 崇:chong 崎:qi 崔:cui 崖:ya
崩:beng 崭:zhan 嵌:qian 巍:wei 川:chuan 州:zhou 巡:xun 巢:chao 工:gong 左:zuo 巧:qiao 巨:ju 巩:gong 巫:wu 差:cha 己:ji
已:yi 巳:si 巴:ba 巷:xiang 巾:jin 币:bi 市:shi 布:bu 帅:shuai 帆:fan 师:shi 希:xi 帐:zhang 帕:pa 帖:tie 帘:lian
帚:zhou 帛:bo 帜:zhi 帝:di 带:dai 帧:zhen 席:xi 帮:bang 常:chang 帽:mao 幂:mi 幅:fu 幌:huang 幕:mu 幢:chuang 干:gan
平:ping 年:nian 并:bing 幸:xing 幻:huan 幼:you 幽:you 广:guang 庄:zhuang 庆:qing 庇:bi 床:chuang 序:xu 庐:lu 库:ku 应:ying
底:di 店:dian 庙:miao 庚:geng 府:fu 庞:pang 废:fei 度:du 座:zuo 庭:ting 庶:shu 康:kang 庸:yong 廉:lian 廊:lang 廓:kuo
廖:liao 延:yan 廷:ting 建:jian 开:kai 异:yi 弃:qi 弄:nong 弊:bi 式:shi 弓:gong 引:yin 弗:fu 弘:hong 弛:chi 弟:di
张:zhang 弥:mi 弦:xian 弧:hu 弯:wan 弱:ruo 弹:dan 强:qiang 归:gui 当:dang 录:lu 彝:yi 形:xing 彤:tong 彦:yan 彩:cai
彪:biao 彬:bin 彭:peng 彰:zhang 影:ying 役:yi 彻:che 彼:bi 往:wang 征:zheng 径:jing 待:dai 很:hen 徊:huai 律:lv 徐:xu
徒:tu 得:de 徘:pai 御:yu 循:xun 微:wei 德:de 徽:hui 心:xin 必:bi 忆:yi 忌:ji 忍:ren 志:zhi 忘:wang 忙:mang
忠:zhong 忧:you 快:kuai 忱:chen 念:nian 忻:xin 忽:hu 忿:fen 怀:huai 态:tai 怂:song 怎:zen 怒:nu 怔:zheng 怕:pa 怖:bu
怜:lian 思:si 怠:dai 急:ji 性:xing 怨:yuan 怪:guai 怯:qie 总:zong 恃:shi 恋:lian 恍:huang 恐:kong 恒:heng 恕:shu 恢:hui
恤:xu 恨:hen 恩:en 恫:dong 恬:tian 恭:gong 息:xi 恰:qia 恳:ken 恶:e 恼:nao 恿:yong 悄:qiao 悉:xi 悍:han 悔:hui
悟:wu 悠:you 患:huan 悦:yue 您:nin 悬:xuan 悯:min 悲:bei 悸:ji 悼:dao 情:qing 惊:jing 惋:wan 惑:huo 惕:ti 惜:xi
惟:wei 惠:hui 惦:dian 惧:ju 惨:can 惩:cheng 惫:bei 惭:can 惮:dan 惯:guan 惰:duo 想:xiang 惶:huang 惹:re 惺:xing 愁:chou
愈:yu 愉:yu 意:yi 愚:yu 感:gan 愤:fen 愧:kui 愿:yuan 慈:ci 慌:huang 慎:shen 慑:she 慕:mu 慢:man 慧:hui 慨:kai
慰:wei 慷:kang 憋:bie 憎:zeng 憨:han 憾:han 懂:dong 懈:xie 懊:ao 懒:lan 懦:nuo 戈:ge 戊:wu 戌:xu 戍:shu 戎:rong
戏:xi 成:cheng 我:wo 戒:jie 或:huo 战:zhan 戚:qi 截:jie 戮:lu 戳:chuo 戴:dai 户:hu 房:fang 所:suo 扁:bian 扇:shan
手:shou 才:cai 扎:zha 扑:pu 扒:ba 打:da 扔:reng 托:tuo 扛:kang 扣:kou 扦:qian 执:zhi 扩:kuo 扫:sao 扬:yang 扭:niu
扮:ban 扯:che 扰:rao 扳:ban 扶:fu 批:pi 扼:e 找:zhao 承:cheng 技:ji 抄:chao 抉:jue 把:ba 抑:yi 抒:shu 抓:zhua
投:tou 抖:dou 抗:kang 折:zhe 抚:fu 抛:pao 抠:kou 抡:lun 抢:qiang 护:hu 报:bao 抨:peng 披:pi 抬:tai 抱:bao 抵:di
抹:mo 押:ya 抽:chou 抿:min 拂:fu 拄:zhu 担:dan 拆:chai 拇:mu 拈:nian 拉:la 拌:ban 拍:pai 拎:lin 拐:guai 拒:ju
拓:tuo 拔:ba 拖:tuo 拘:ju 拙:zhuo 招:zhao 拜:bai 拟:ni 拢:long 拣:jian 拥:yong 拦:lan 拧:ning 拨:bo 择:ze 括:kuo
拭:shi 拯:zheng 拱:gong 拳:quan 拴:shuan 拷:kao 拼:pin 拽:zhuai 拾:shi 拿:na 持:chi 挂:gua 指:zhi 按:an 挎:kua 挑:tiao
挖:wa 挚:zhi 挛:luan 挝:wo 挞:ta 挟:xie 挠:nao 挡:dang 挣:zheng 挤:ji 挥:hui 挨:ai 挪:nuo 挫:cuo 振:zhen 挺:ting
挽:wan 捂:wu 捅:tong 捆:kun 捉:zhuo 捌:ba 捍:han 捎:shao 捏:nie 捐:juan 捕:bu 捞:lao 损:sun 捡:jian 换:huan 捣:dao
捧:peng 据:ju 捶:chui 捷:jie 捻:nian 掀:xian 掂:dian 掇:duo 授:shou 掉:diao 掌:zhang 掏:tao 掐:qia 排:pai 掖:ye 掘:jue
掠:lve 探:tan 掣:che 接:jie 控:kong 推:tui 掩:yan 措:cuo 掳:lu 掷:zhi 掸:dan 掺:can 揉:rou 揍:zou 描:miao 提:ti
插:cha 揖:yi 握:wo 揣:chuai 揩:kai 揪:jiu 揭:jie 援:yuan 揽:lan 搀:chan 搁:ge 搂:lou 搅:jiao 搏:bo 搐:chu 搓:cuo
搔:sao 搜:sou 搞:gao 搪:tang 搬:ban 搭:da 携:xie 搽:cha 摄:she 摆:bai 摇:yao 摈:bin 摊:tan 摔:shuai 摘:zhai 摧:cui
摩:mo 摸:mo 摹:mo 撂:liao 撅:jue 撇:pie 撑:cheng 撒:sa 撕:si 撞:zhuang 撤:che 撩:liao 撬:qiao 播:bo 撮:cuo 撰:zhuan
撵:nian 撼:han 擂:lei 擅:shan 操:cao 擎:qing 擒:qin 擞:sou 擦:ca 攀:pan 攒:zan 攘:rang 攫:jue 支:zhi 收:shou 改:gai
攻:gong 放:fang 政:zheng 故:gu 效:xiao 敌:di 敏:min 救:jiu 敖:ao 教:jiao 敛:lian 敝:bi 敞:chang 敢:gan 散:san 敦:dun
敬:jing 数:shu 敲:qiao 整:zheng 敷:fu 文:wen 斋:zhai 斌:bin 斑:ban 斗:dou 料:liao 斜:xie 斟:zhen 斡:wo 斤:jin 斥:chi
斧:fu 斩:zhan 断:duan 斯:si 新:xin 方:fang 施:shi 旁:pang 旅:lv 旋:xuan 族:zu 旗:qi 无:wu 既:ji 日:ri 旦:dan
旧:jiu 旨:zhi 早:zao 旬:xun 旭:xu 旱:han 时:shi 旷:kuang 旺:wang 昂:ang 昆:kun 昌:chang 明:ming 昏:hun 易:yi 昔:xi
星:xing 映:ying 春:chun 昧:mei 昨:zuo 昭:zhao 是:shi 昼:zhou 显:xian 晃:huang 晋:jin 晌:shang 晒:shai 晓:xiao 晕:yun 晚:wan
晤:wu 晦:hui 晨:chen 普:pu 景:jing 晰:xi 晴:qing 晶:jing 智:zhi 晾:liang 暂:zan 暇:xia 暑:shu 暖:nuan 暗:an 暮:mu
暴:bao 曙:shu 曝:pu 曰:yue 曲:qu 曳:ye 更:geng 曹:cao 曼:man 曾:zeng 替:ti 最:zui 月:yue 有:you 朋:peng 服:fu
朔:shuo 朗:lang 望:wang 朝:chao 期:qi 木:mu 未:wei 末:mo 本:ben 札:zha 术:shu 朱:zhu 朴:pu 朵:duo 机:ji 朽:xiu
杀:sha 杂:za 权:quan 杆:gan 杉:shan 李:li 杏:xing 材:cai 村:cun 杖:zhang 杜:du 束:shu 杠:gang 条:tiao 来:lai 杨:yang
杭:hang 杯:bei 杰:jie 松:song 板:ban 极:ji 构:gou 枉:wang 析:xi 枕:zhen 林:lin 枚:mei 果:guo 枝:zhi 枢:shu 枣:zao
枪:qiang 枫:feng 枯:ku 架:jia 枷:jia 柄:bing 柏:bai 某:mou 柑:gan 柒:qi 染:ran 柔:rou 柜:gui 柞:zha 柠:ning 查:cha
柬:jian 柯:ke 柱:zhu 柳:liu 柴:chai 柿:shi 栅:zha 标:biao 栈:zhan 栋:dong 栏:lan 树:shu 栓:shuan 栖:qi 栗:li 校:xiao
株:zhu 样:yang 核:he 根:gen 格:ge 栽:zai 桂:gui 桃:tao 桅:wei 框:kuang 案:an 桌:zhuo 桐:tong 桑:sang 桓:huan 桔:ju
档:dang 桥:qiao 桨:jiang 桩:zhuang 桶:tong 梁:liang 梅:mei 梆:bang 梗:geng 梢:shao 梦:meng 梧:wu 梨:li 梭:suo 梯:ti 械:xie
梳:shu 检:jian 棉:mian 棋:qi 棍:gun 棒:bang 棕:zong 棘:ji 棚:peng 棠:tang 森:sen 棱:leng 棵:ke 棺:guan 椅:yi 植:zhi
椎:chui 椒:jiao 椭:tuo 椰:ye 椽:chuan 椿:chun 楔:xie 楚:chu 楞:leng 楷:kai 楼:lou 概:gai 榆:yu 榔:lang 榜:bang 榨:zha
榴:liu 榷:que 槐:huai 槛:kan 槽:cao 樊:fan 樟:zhang 模:mo 横:heng 樱:ying 橇:qiao 橙:cheng 橡:xiang 橱:chu 檀:tan 檄:xi
檬:meng 欠:qian 次:ci 欢:huan 欣:xin 欧:ou 欲:yu 欺:qi 款:kuan 歇:xie 歉:qian 歌:ge 止:zhi 正:zheng 此:ci 步:bu
武:wu 歧:qi 歪:wai 歹:dai 死:si 歼:jian 殃:yang 殆:dai 殉:xun 殊:shu 残:can 殖:zhi 殴:ou 段:duan 殷:yin 殿:dian
毁:hui 毅:yi 毋:wu 母:mu 每:mei 毒:du 比:bi 毕:bi 毖:bi 毗:pi 毙:bi 毛:mao 毡:zhan 毫:hao 毯:tan 氏:shi
民:min 氓:mang 气:qi 氖:nai 氛:fen 氟:fu 氢:qing 氦:hai 氧:yang 氨:an 氮:dan 氯:lv 氰:qing 水:shui 永:yong 汀:ting
汁:zhi 求:qiu 汇:hui 汉:han 汐:xi 汕:shan 汗:han 汛:xun 汝:ru 汞:gong 江:jiang 池:chi 污:wu 汤:tang 汪:wang 汰:tai
汲:ji 汹:xiong 汽:qi 汾:fen 沁:qin 沂:yi 沃:wo 沈:shen 沉:chen 沏:qi 沙:sha 沛:pei 沟:gou 没:mei 沤:ou 沥:li
沦:lun 沧:cang 沪:hu 沫:mo 沮:ju 河:he 沸:fei 油:you 治:zhi 沼:zhao 沽:gu 沾:zhan 沿:yan 泄:xie 泅:qiu 泉:quan
泊:po 泌:mi 法:fa 泛:fan 泞:ning 泡:pao 波:bo 泣:qi 泥:ni 注:zhu 泪:lei 泰:tai 泳:yong 泵:beng 泻:xie 泼:po
泽:ze 洁:jie 洋:yang 洒:sa 洗:xi 洛:luo 洞:dong 津:jin 洪:hong 洱:er 洲:zhou 活:huo 洼:wa 洽:qia 派:pai 流:liu
浅:qian 浆:jiang 浇:jiao 浊:zhuo 测:ce 济:ji 浑:hun 浓:nong 浙:zhe 浚:jun 浦:pu 浩:hao 浪:lang 浮:fu 浴:yu 海:hai
浸:jin 涂:tu 涅:nie 消:xiao 涉:she 涌:yong 涎:xian 涕:ti 涛:tao 涝:lao 涟:lian 涡:wo 涣:huan 涤:di 润:run 涧:jian
涨:zhang 涩:se 涪:fu 涯:ya 液:ye 涵:han 涸:he 淀:dian 淄:zi 淆:xiao 淋:lin 淌:tang 淑:shu 淖:nao 淘:tao 淡:dan
淤:yu 淫:yin 淬:cui 淮:huai 深:shen 淳:chun 混:hun 淹:yan 添:tian 淼:miao 清:qing 渊:yuan 渍:zi 渐:jian 渔:yu 渗:shen
渝:yu 渠:qu 渡:du 渣:zha 渤:bo 温:wen 渭:wei 港:gang 渴:ke 游:you 渺:miao 湃:pai 湍:tuan 湖:hu 湘:xiang 湛:zhan
湾:wan 湿:shi 溃:kui 溅:jian 溉:gai 源:yuan 溜:liu 溢:yi 溪:xi 溯:su 溶:rong 溺:ni 滁:chu 滇:dian 滋:zi 滑:hua
滓:zi 滔:tao 滚:gun 滞:zhi 满:man 滤:lv 滥:lan 滦:luan 滨:bin 滩:tan 滴:di 漂:piao 漆:qi 漏:lou 漓:li 演:yan
漠:mo 漫:man 漱:shu 漳:zhang 漾:yang 潍:wei 潘:pan 潜:qian 潞:lu 潦:lao 潭:tan 潮:chao 澄:cheng 澈:che 澎:peng 澜:lan
澡:zao 澳:ao 激:ji 濒:bin 瀑:pu 灌:guan 火:huo 灭:mie 灯:deng 灰:hui 灵:ling 灶:zao 灸:jiu 灼:zhuo 灾:zai 灿:can
炉:lu 炊:chui 炎:yan 炒:chao 炔:que 炕:kang 炙:zhi 炬:ju 炭:tan 炮:pao 炯:jiong 炳:bing 炸:zha 点:dian 炼:lian 炽:chi
烁:shuo 烂:lan 烃:ting 烈:lie 烘:hong 烙:lao 烛:zhu 烟:yan 烤:kao 烦:fan 烧:shao 烩:hui 烫:tang 烬:jin 热:re 烯:xi
烷:wan 烹:peng 烽:feng 焉:yan 焊:han 焕:huan 焙:bei 焚:fen 焦:jiao 焰:yan 焱:yan 然:ran 煌:huang 煎:jian 煞:sha 煤:mei
照:zhao 煮:zhu 煽:shan 熄:xi 熊:xiong 熏:xun 熔:rong 熙:xi 熟:shu 熬:ao 燃:ran 燎:liao 燕:yan 燥:zao 爆:bao 爪:zhao
爬:pa 爱:ai 爵:jue 父:fu 爷:ye 爸:ba 爹:die 爽:shuang 片:pian 版:ban 牌:pai 牙:ya 牛:niu 牟:mou 牡:mu 牢:lao
牧:mu 物:wu 牲:sheng 牵:qian 特:te 牺:xi 犀:xi 犁:li 犇:ben 犊:du 犬:quan 犯:fan 状:zhuang 犹:you 狂:kuang 狄:di
狈:bei 狐:hu 狗:gou 狙:ju 狞:ning 狠:hen 狡:jiao 独:du 狭:xia 狮:shi 狰:zheng 狱:yu 狸:li 狼:lang 猎:lie 猖:chang
猛:meng 猜:cai 猩:xing 猪:zhu 猫:mao 献:xian 猴:hou 猾:hua 猿:yuan 獭:ta 玄:xuan 率:lv 玉:yu 王:wang 玖:jiu 玛:ma
玩:wan 玫:mei 环:huan 现:xian 玲:ling 玻:bo 珊:shan 珍:zhen 珐:fa 珠:zhu 班:ban 球:qiu 琅:lang 理:li 琉:liu 琐:suo
琢:zuo 琳:lin 琴:qin 琵:pi 琶:pa 琼:qiong 瑚:hu 瑞:rui 瑟:se 瑰:gui 瑶:yao 璃:li 瓜:gua 瓢:piao 瓣:ban 瓤:rang
瓦:wa 瓮:weng 瓶:ping 瓷:ci 甄:zhen 甘:gan 甚:shen 甜:tian 生:sheng 甥:sheng 用:yong 甩:shuai 甫:fu 甭:beng 田:tian 由:you
甲:jia 申:shen 电:dian 男:nan 甸:dian 画:hua 畅:chang 界:jie 畏:wei 畔:pan 留:liu 畜:chu 略:lve 畦:qi 番:fan 畴:chou
畸:ji 疆:jiang 疏:shu 疑:yi 疗:liao 疙:ge 疚:jiu 疟:nve 疡:yang 疤:ba 疥:jie 疫:yi 疮:chuang 疯:feng 疲:pi 疵:ci
疹:zhen 疼:teng 疽:ju 疾:ji 病:bing 症:zheng 痈:yong 痉:jing 痊:quan 痒:yang 痔:zhi 痕:hen 痘:dou 痛:tong 痞:pi 痢:li
痪:huan 痰:tan 痴:chi 痹:bi 瘁:cui 瘟:wen 瘤:liu 瘦:shou 瘩:da 瘪:bie 瘫:tan 瘴:zhang 瘸:que 癌:ai 癣:xuan 癸:gui
登:deng 白:bai 百:bai 皂:zao 的:de 皆:jie 皇:huang 皋:gao 皑:ai 皖:wan 皮:pi 皱:zhou 皿:min 盂:yu 盅:zhong 盆:pen
盈:ying 益:yi 盎:ang 盏:zhan 盐:yan 监:jian 盒:he 盔:kui 盖:gai 盗:dao 盘:pan 盛:sheng 盟:meng 目:mu 盯:ding 盲:mang
直:zhi 相:xiang 盼:pan 盾:dun 省:sheng 眉:mei 看:kan 真:zhen 眠:mian 眨:zha 眩:xuan 眯:mi 眶:kuang 眷:juan 眺:tiao 眼:yan
着:zhe 睁:zheng 睛:jing 睡:shui 督:du 睦:mu 睫:jie 睬:cai 睹:du 瞄:miao 瞅:chou 瞎:xia 瞒:man 瞥:pie 瞧:qiao 瞩:zhu
瞪:deng 瞬:shun 瞳:tong 瞻:zhan 矗:chu 矛:mao 矢:shi 矣:yi 知:zhi 矩:ju 矫:jiao 短:duan 矮:ai 石:shi 矽:xi 矾:fan
矿:kuang 码:ma 砂:sha 砌:qi 砍:kan 砒:pi 研:yan 砖:zhuan 砚:yan 砧:zhen 砰:peng 破:po 砷:shen 砸:za 砾:li 础:chu
硅:gui 硒:xi 硕:shuo 硝:xiao 硫:liu 硬:ying 确:que 硷:jian 硼:peng 碉:diao 碌:lu 碍:ai 碎:sui 碑:bei 碗:wan 碘:dian
碟:die 碧:bi 碰:peng 碱:jian 碳:tan 碴:cha 碾:nian 磁:ci 磅:bang 磊:lei 磋:cuo 磐:pan 磕:ke 磨:mo 磷:lin 磺:huang
礁:jiao 示:shi 礼:li 社:she 祁:qi 祈:qi 祖:zu 祝:zhu 神:shen 祟:sui 祥:xiang 票:piao 祭:ji 祷:dao 祸:huo 禁:jin
禄:lu 福:fu 禹:yu 离:li 禽:qin 禾:he 秀:xiu 私:si 秃:tu 秆:gan 秉:bing 秋:qiu 种:zhong 科:ke 秒:miao 秘:mi
租:zu 秤:cheng 秦:qin 秧:yang 秩:zhi 积:ji 称:cheng 秸:jie 移:yi 秽:hui 稀:xi 程:cheng 稍:shao 税:shui 稗:bai 稚:zhi
稠:chou 稳:wen 稻:dao 稼:jia 稽:ji 稿:gao 穆:mu 穗:sui 穴:xue 究:jiu 穷:qiong 空:kong 穿:chuan 突:tu 窃:qie 窄:zhai
窍:qiao 窑:yao 窒:zhi 窖:jiao 窗:chuang 窘:jiong 窜:cuan 窝:wo 窟:ku 窥:kui 窿:long 立:li 竖:shu 站:zhan 竞:jing 竟:jing
章:zhang 竣:jun 童:tong 竭:jie 端:duan 竹:zhu 竿:gan 笆:ba 笋:sun 笑:xiao 笔:bi 笛:di 符:fu 笨:ben 第:di 笺:jian
笼:long 等:deng 筋:jin 筏:fa 筐:kuang 筑:zhu 筒:tong 答:da 策:ce 筛:shai 筷:kuai 筹:chou 签:qian 简:jian 箍:gu 箔:bo
箕:ji 算:suan 管:guan 箩:luo 箭:jian 箱:xiang 篆:zhuan 篇:pian 篓:lou 篙:gao 篡:cuan 篮:lan 篱:li 篷:peng 簇:cu 簧:huang
簿:bu 籍:ji 米:mi 类:lei 籽:zi 粉:fen 粒:li 粕:po 粗:cu 粘:zhan 粟:su 粤:yue 粥:zhou 粪:fen 粮:liang 粱:liang
粳:jing 粹:cui 精:jing 糊:hu 糕:gao 糖:tang 糙:cao 糜:mi 糟:zao 糠:kang 糯:nuo 系:xi 紊:wen 素:su 索:suo 紧:jin
紫:zi 累:lei 絮:xu 繁:fan 纂:zuan 纠:jiu 红:hong 纤:xian 约:yue 级:ji 纪:ji 纫:ren 纬:wei 纯:chun 纱:sha 纲:gang
纳:na 纵:zong 纶:lun 纷:fen 纸:zhi 纹:wen 纺:fang 纽:niu 线:xian 练:lian 组:zu 绅:shen 细:xi 织:zhi 终:zhong 绊:ban
绍:shao 绎:yi 经:jing 绑:bang 绒:rong 结:jie 绕:rao 绘:hui 给:gei 绚:xuan 络:luo 绝:jue 绞:jiao 统:tong 绢:juan 绣:xiu
绥:sui 绦:tao 继:ji 绩:ji 绪:xu 续:xu 绰:chuo 绳:sheng 维:wei 绵:mian 绷:beng 绸:chou 综:zong 绽:zhan 绿:lv 缀:zhui
缄:jian 缅:mian 缆:lan 缉:ji 缎:duan 缓:huan 缔:di 缕:lv 编:bian 缘:yuan 缚:fu 缝:feng 缠:chan 缨:ying 缩:suo 缪:miao
缮:shan 缴:jiao 缸:gang 缺:que 罐:guan 网:wang 罕:han 罗:luo 罚:fa 罢:ba 罩:zhao 罪:zui 置:zhi 署:shu 羊:yang 羌:qiang
美:mei 羔:gao 羚:ling 羞:xiu 羡:xian 群:qun 羴:shan 羹:geng 羽:yu 翁:weng 翅:chi 翌:yi 翔:xiang 翘:qiao 翟:zhai 翠:cui
翰:han 翱:ao 翻:fan 翼:yi 耀:yao 老:lao 考:kao 者:zhe 而:er 耍:shua 耐:nai 耕:geng 耗:hao 耘:yun 耙:ba 耪:pang
耳:er 耶:ye 耸:song 耻:chi 耽:dan 耿:geng 聂:nie 聊:liao 聋:long 职:zhi 联:lian 聘:pin 聚:ju 聪:cong 肃:su 肄:yi
肆:si 肇:zhao 肉:rou 肋:le 肌:ji 肖:xiao 肘:zhou 肚:du 肛:gang 肝:gan 肠:chang 股:gu 肢:zhi 肤:fu 肥:fei 肩:jian
肪:fang 肮:ang 肯:ken 育:yu 肺:fei 肾:shen 肿:zhong 胀:zhang 胁:xie 胃:wei 胆:dan 背:bei 胎:tai 胖:pang 胚:pei 胜:sheng
胞:bao 胡:hu 胯:kua 胰:yi 胳:ge 胶:jiao 胸:xiong 胺:an 能:neng 脂:zhi 脆:cui 脉:mai 脊:ji 脏:zang 脐:qi 脑:nao
脓:nong 脖:bo 脚:jiao 脯:pu 脱:tuo 脸:lian 脾:pi 腆:tian 腊:la 腋:ye 腐:fu 腑:fu 腔:qiang 腕:wan 腥:xing 腮:sai
腰:yao 腹:fu 腺:xian 腻:ni 腾:teng 腿:tui 膀:bang 膊:bo 膏:gao 膘:biao 膛:tang 膜:mo 膝:xi 膨:peng 膳:shan 臀:tun
臂:bi 臃:yong 臆:yi 臣:chen 自:zi 臭:chou 至:zhi 致:zhi 臻:zhen 臼:jiu 舀:yao 舅:jiu 舆:yu 舌:she 舍:she 舒:shu
舔:tian 舜:shun 舞:wu 舟:zhou 航:hang 般:ban 舰:jian 舱:cang 舵:duo 舶:bo 舷:xian 船:chuan 艇:ting 艘:sou 良:liang 艰:jian
色:se 艳:yan 艺:yi 艾:ai 节:jie 芋:yu 芍:shao 芒:mang 芜:wu 芝:zhi 芥:jie 芦:lu 芬:fen 芭:ba 芯:xin 花:hua
芳:fang 芹:qin 芽:ya 苇:wei 苍:cang 苏:su 苑:yuan 苔:tai 苗:miao 苛:ke 苞:bao 苟:gou 若:ruo 苦:ku 苫:shan 苯:ben
英:ying 苹:ping 茁:zhuo 茂:mao 范:fan 茄:jia 茅:mao 茎:jing 茧:jian 茨:ci 茫:mang 茬:cha 茵:yin 茶:cha 茸:rong 茹:ru
荆:jing 草:cao 荐:jian 荒:huang 荔:li 荚:jia 荡:dang 荣:rong 荤:hun 荧:ying 荫:yin 药:yao 荷:he 莆:pu 莉:li 莎:sha
莫:mo 莱:lai 莲:lian 获:huo 莹:ying 莽:mang 菇:gu 菊:ju 菌:jun 菏:he 菜:cai 菠:bo 菩:pu 菱:ling 菲:fei 萄:tao
萌:meng 萍:ping 萎:wei 萝:luo 萤:ying 营:ying 萧:xiao 萨:sa 落:luo 著:zhu 葛:ge 葡:pu 董:dong 葫:hu 葬:zang 葱:cong
葵:kui 蒂:di 蒋:jiang 蒙:meng 蒜:suan 蒲:pu 蒸:zheng 蓄:xu 蓉:rong 蓑:suo 蓖:bi 蓝:lan 蓟:ji 蓬:peng 蔑:mie 蔓:man
蔗:zhe 蔚:wei 蔡:cai 蔫:nian 蔬:shu 蔷:qiang 蔼:ai 蔽:bi 蕉:jiao 蕊:rui 蕴:yun 蕾:lei 薄:bao 薛:xue 薪:xin 薯:shu
藉:ji 藏:zang 藐:miao 藕:ou 藤:teng 藩:fan 藻:zao 蘑:mo 蘸:zhan 虎:hu 虏:lu 虐:nve 虑:lv 虚:xu 虞:yu 虫:chong
虱:shi 虹:hong 虽:sui 虾:xia 蚀:shi 蚁:yi 蚂:ma 蚊:wen 蚌:bang 蚕:can 蚜:ya 蚤:zao 蛀:zhu 蛆:qu 蛇:she 蛊:gu
蛋:dan 蛔:hui 蛙:wa 蛛:zhu 蛤:ha 蛮:man 蛰:zhe 蛹:yong 蛾:e 蜀:shu 蜂:feng 蜒:yan 蜕:tui 蜗:wo 蜘:zhi 蜜:mi
蜡:la 蝇:ying 蝉:chan 蝎:xie 蝗:huang 蝴:hu 蝶:die 融:rong 螟:ming 螺:luo 蟹:xie 蠕:ru 蠢:chun 血:xue 衅:xin 行:hang
衍:yan 衔:xian 街:jie 衙:ya 衡:heng 衣:yi 补:bu 表:biao 衫:shan 衬:chen 衰:shuai 衷:zhong 袁:yuan 袄:ao 袋:dai 袍:pao
袒:tan 袖:xiu 袜:wa 被:bei 袭:xi 袱:fu 裁:cai 裂:lie 装:zhuang 裔:yi 裕:yu 裙:qun 裤:ku 裳:shang 裴:pei 裸:luo
裹:guo 褂:gua 褐:he 褒:bao 褥:ru 褪:tui 襄:xiang 襟:jin 西:xi 要:yao 覃:qin 覆:fu 见:jian 观:guan 规:gui 觅:mi
视:shi 览:lan 觉:jue 角:jiao 解:jie 触:chu 言:yan 詹:zhan 誉:yu 誊:teng 誓:shi 警:jing 譬:pi 计:ji 订:ding 讣:fu
认:ren 讥:ji 讨:tao 让:rang 讫:qi 训:xun 议:yi 讯:xun 记:ji 讲:jiang 讳:hui 讶:ya 许:xu 讹:e 论:lun 讼:song
讽:feng 设:she 访:fang 诀:jue 证:zheng 评:ping 诅:zu 识:shi 诈:zha 诉:su 诊:zhen 诌:zhou 词:ci 译:yi 试:shi 诗:shi
诚:cheng 诛:zhu 话:hua 诞:dan 诡:gui 询:xun 诣:yi 该:gai 详:xiang 诧:cha 诫:jie 诬:wu 语:yu 误:wu 诱:you 诲:hui
说:shuo 诵:song 请:qing 诸:zhu 诺:nuo 读:du 诽:fei 课:ke 谁:shui 调:diao 谅:liang 谆:zhun 谈:tan 谊:yi 谋:mou 谍:die
谎:huang 谐:xie 谓:wei 谗:chan 谚:yan 谜:mi 谢:xie 谣:yao 谤:bang 谦:qian 谨:jin 谩:man 谬:miu 谭:tan 谰:lan 谱:pu
谴:qian 谷:gu 豁:huo 豆:dou 豌:wan 象:xiang 豢:huan 豪:hao 豫:yu 豹:bao 豺:chai 貉:hao 貌:mao 贝:bei 贞:zhen 负:fu
贡:gong 财:cai 责:ze 贤:xian 败:bai 账:zhang 货:huo 质:zhi 贩:fan 贪:tan 贫:pin 贬:bian 购:gou 贮:zhu 贯:guan 贰:er
贱:jian 贴:tie 贵:gui 贷:dai 贸:mao 费:fei 贺:he 贼:zei 贾:jia 贿:hui 赁:lin 赂:lu 赃:zang 资:zi 赊:she 赋:fu
赌:du 赎:shu 赏:shang 赐:ci 赔:pei 赖:lai 赘:zhui 赚:zhuan 赛:sai 赞:zan 赠:zeng 赡:shan 赢:ying 赣:gan 赤:chi 赦:she
赫:he 走:zou 赴:fu 赵:zhao 赶:gan 起:qi 趁:chen 超:chao 越:yue 趋:qu 趟:tang 趣:qu 足:zu 趴:pa 趾:zhi 跃:yue
跋:ba 跌:die 跑:pao 距:ju 跟:gen 跨:kua 跪:gui 路:lu 跳:tiao 践:jian 跺:duo 踊:yong 踌:chou 踏:ta 踞:ju 踢:ti
踩:cai 踪:zong 蹄:ti 蹈:dao 蹋:ta 蹦:beng 蹬:deng 蹭:ceng 蹲:dun 蹿:cuan 躁:zao 躇:chu 身:shen 躬:gong 躯:qu 躲:duo
躺:tang 车:che 轧:ya 轨:gui 轩:xuan 转:zhuan 轮:lun 软:ruan 轰:hong 轴:zhou 轻:qing 载:zai 轿:jiao 较:jiao 辅:fu 辆:liang
辈:bei 辉:hui 辊:gun 辐:fu 辑:ji 输:shu 辕:yuan 辖:xia 辗:nian 辙:zhe 辛:xin 辜:gu 辞:ci 辟:pi 辣:la 辨:bian
辩:bian 辫:bian 辰:chen 辱:ru 边:bian 辽:liao 达:da 迁:qian 迂:yu 迄:qi 迅:xun 过:guo 迈:mai 迎:ying 运:yun 近:jin
返:fan 还:hai 这:zhe 进:jin 远:yuan 违:wei 连:lian 迟:chi 迢:tiao 迪:di 迫:po 迭:die 述:shu 迷:mi 迸:beng 迹:ji
追:zhui 退:tui 送:song 适:shi 逃:tao 逆:ni 选:xuan 逊:xun 透:tou 逐:zhu 递:di 途:tu 逗:dou 通:tong 逛:guang 逝:shi
逞:cheng 速:su 造:zao 逢:feng 逮:dai 逸:yi 逻:luo 逼:bi 逾:yu 遁:dun 遂:sui 遇:yu 遍:bian 遏:e 道:dao 遗:yi
遣:qian 遥:yao 遭:zao 遮:zhe 遵:zun 避:bi 邀:yao 邑:yi 邓:deng 邢:xing 那:na 邦:bang 邪:xie 邮:you 邯:han 邱:qiu
邵:shao 邹:zou 邻:lin 郁:yu 郊:jiao 郎:lang 郑:zheng 郝:hao 郡:jun 郧:yun 部:bu 郭:guo 郴:chen 郸:dan 都:du 鄂:e
鄙:bi 酉:you 酋:qiu 酌:zhuo 配:pei 酒:jiu 酗:xu 酚:fen 酝:yun 酞:tai 酣:han 酥:su 酪:lao 酬:chou 酮:tong 酱:jiang
酵:jiao 酶:mei 酷:ku 酸:suan 酿:niang 醇:chun 醉:zui 醋:cu 醒:xing 醚:mi 醛:quan 采:cai 釉:you 释:shi 里:li 重:chong
野:ye 量:liang 金:jin 釜:fu 鉴:jian 针:zhen 钉:ding 钎:qian 钒:fan 钓:diao 钙:gai 钝:dun 钞:chao 钟:zhong 钠:na 钡:bei
钢:gang 钥:yao 钦:qin 钧:jun 钨:wu 钩:gou 钮:niu 钱:qian 钳:qian 钵:bo 钻:zuan 钾:jia 铀:you 铁:tie 铂:bo 铃:ling
铅:qian 铆:mao 铜:tong 铝:lv 铡:zha 铣:xi 铬:ge 铭:ming 铰:jiao 铱:yi 铲:chan 银:yin 铸:zhu 铺:pu 链:lian 销:xiao
锁:suo 锄:chu 锅:guo 锈:xiu 锋:feng 锌:xin 锐:rui 锑:ti 锗:zhe 错:cuo 锚:mao 锡:xi 锣:luo 锤:chui 锥:zhui 锦:jin
锨:xian 锭:ding 键:jian 锯:ju 锰:meng 锹:qiao 锻:duan 镀:du 镁:mei 镇:zhen 镊:nie 镍:nie 镐:gao 镑:bang 镜:jing 镣:liao
镭:lei 镰:lian 镶:xiang 长:chang 门:men 闪:shan 闭:bi 问:wen 闯:chuang 闰:run 闲:xian 间:jian 闷:men 闸:zha 闹:nao 闺:gui
闻:wen 闽:min 阀:fa 阁:ge 阂:he 阅:yue 阉:yan 阎:yan 阐:chan 阑:lan 阔:kuo 阜:fu 队:dui 阮:ruan 防:fang 阳:yang
阴:yin 阵:zhen 阶:jie 阻:zu 阿:a 陀:tuo 附:fu 际:ji 陆:lu 陇:long 陈:chen 陋:lou 陌:mo 降:jiang 限:xian 陕:shan
陛:bi 陡:dou 院:yuan 除:chu 陨:yun 险:xian 陪:pei 陵:ling 陶:tao 陷:xian 隅:yu 隆:long 隋:sui 随:sui 隐:yin 隔:ge
隘:ai 隙:xi 障:zhang 隧:sui 隶:li 难:nan 雀:que 雁:yan 雄:xiong 雅:ya 集:ji 雇:gu 雌:ci 雍:yong 雏:chu 雕:diao
雨:yu 雪:xue 零:ling 雷:lei 雹:bao 雾:wu 需:xu 霄:xiao 震:zhen 霉:mei 霍:huo 霓:ni 霖:lin 霜:shuang 霞:xia 露:lu
霸:ba 霹:pi 青:qing 靖:jing 静:jing 靛:dian 非:fei 靠:kao 靡:mi 面:mian 革:ge 靳:jin 靴:xue 靶:ba 鞋:xie 鞍:an
鞘:qiao 鞠:ju 鞭:bian 韦:wei 韧:ren 韩:han 韭:jiu 音:yin 韵:yun 韶:shao 页:ye 顶:ding 顷:qing 项:xiang 顺:shun 须:xu
顽:wan 顾:gu 顿:dun 颁:ban 颂:song 预:yu 颅:lu 领:ling 颇:po 颈:jing 颊:jia 颐:yi 频:pin 颓:tui 颖:ying 颗:ke
题:ti 颜:yan 额:e 颠:dian 颤:chan 颧:quan 风:feng 飘:piao 飞:fei 食:shi 餐:can 饥:ji 饭:fan 饮:yin 饯:jian 饰:shi
饱:bao 饲:si 饵:er 饶:rao 饺:jiao 饼:bing 饿:e 馁:nei 馅:xian 馆:guan 馈:kui 馋:chan 馏:liu 馒:man 首:shou 香:xiang
马:ma 驭:yu 驮:tuo 驯:xun 驰:chi 驱:qu 驳:bo 驴:lv 驶:shi 驹:ju 驻:zhu 驼:tuo 驾:jia 骂:ma 骄:jiao 骆:luo
骇:hai 骉:biao 骋:cheng 验:yan 骏:jun 骑:qi 骗:pian 骚:sao 骡:luo 骤:zhou 骨:gu 骸:hai 髓:sui 高:gao 鬃:zong 鬼:gui
魁:kui 魂:hun 魄:po 魏:wei 魔:mo 鱼:yu 鲁:lu 鲍:bao 鲜:xian 鲤:li 鲸:jing 鳃:sai 鳖:bie 鳞:lin 鸟:niao 鸡:ji
鸣:ming 鸥:ou 鸦:ya 鸭:ya 鸯:yang 鸳:yuan 鸵:tuo 鸽:ge 鸿:hong 鹃:juan 鹅:e 鹊:que 鹏:peng 鹤:he 鹰:ying 鹿:lu
麒:qi 麓:lu 麟:lin 麦:mai 麻:ma 黄:huang 黍:shu 黎:li 黑:hei 黔:qian 默:mo 鼎:ding 鼓:gu 鼠:shu 鼻:bi 齐:qi
齿:chi 龄:ling 龋:qu 龙:long 龚:gong 龟:gui
咚:dong 哔:bi 呗:bei
";

/// Phrase-level readings for common polyphonic words in company names (context wins over the
/// per-character table).
const PINYIN_PHRASE_OVERRIDES: &[(&str, &str)] = &[
    ("重庆", "chongqing"),
    ("重工", "zhonggong"),
    ("重型", "zhongxing"),
    ("重卡", "zhongka"),
    ("重机", "zhongji"),
    ("银行", "yinhang"),
    ("商行", "shanghang"),
    ("行业", "hangye"),
    ("行政", "xingzheng"),
    ("执行", "zhixing"),
    ("发行", "faxing"),
    ("运行", "yunxing"),
    ("旅行", "lvxing"),
    ("进行", "jinxing"),
    ("行为", "xingwei"),
    ("音乐", "yinyue"),
    ("快乐", "kuaile"),
    ("乐器", "yueqi"),
    ("乐团", "yuetuan"),
    ("大厦", "dasha"),
    ("厦门", "xiamen"),
    ("收藏", "shoucang"),
    ("西藏", "xizang"),
    ("内蒙古", "neimenggu"),
];

fn pinyin_table() -> &'static std::collections::HashMap<char, &'static str> {
    static TABLE: OnceLock<std::collections::HashMap<char, &'static str>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut map = std::collections::HashMap::with_capacity(4096);
        for entry in PINYIN_TABLE.split_whitespace() {
            if let Some((ch, py)) = entry.split_once(':')
                && let Some(c) = ch.chars().next()
            {
                map.insert(c, py);
            }
        }
        map
    })
}

/// Number of Chinese characters covered by the built-in pinyin table.
pub fn pinyin_table_size() -> usize {
    pinyin_table().len()
}

/// Coverage of `text` by the built-in pinyin table: `(covered_cjk_chars, total_cjk_chars)`.
pub fn pinyin_coverage(text: &str) -> (usize, usize) {
    let table = pinyin_table();
    let mut covered = 0usize;
    let mut total = 0usize;
    for ch in text.chars() {
        if ch.is_ascii() {
            continue;
        }
        if is_cjk(ch) {
            total += 1;
            if table.contains_key(&ch) {
                covered += 1;
            }
        }
    }
    (covered, total)
}

fn is_cjk(c: char) -> bool {
    ('\u{3400}'..='\u{4dbf}').contains(&c)
        || ('\u{4e00}'..='\u{9fff}').contains(&c)
        || ('\u{f900}'..='\u{faff}').contains(&c)
}

fn char_pinyin(c: char) -> Option<&'static str> {
    pinyin_table().get(&c).copied()
}

/// Transliterate Chinese company-name text to lowercase pinyin (`initials=false`) or pinyin
/// initials (`initials=true`). Returns `None` when a CJK character is not covered by the table so
/// callers never emit misleading partial transliterations. ASCII alphanumerics are copied through;
/// other characters are ignored.
fn transliterate_chinese(text: &str, initials: bool) -> Option<String> {
    let mut out = String::new();
    let mut rest = text;
    while !rest.is_empty() {
        let ch = rest.chars().next()?;
        if ch.is_ascii() {
            if ch.is_ascii_alphanumeric() {
                out.push(ch.to_ascii_lowercase());
            }
            rest = &rest[ch.len_utf8()..];
            continue;
        }
        if is_cjk(ch) {
            if !initials && let Some((phrase, py)) = PINYIN_PHRASE_OVERRIDES.iter().find(|(p, _)| rest.starts_with(*p)) {
                out.push_str(py);
                rest = &rest[phrase.len()..];
                continue;
            }
            let py = char_pinyin(ch)?;
            if initials {
                out.push(py.chars().next()?);
            } else {
                out.push_str(py);
            }
        }
        rest = &rest[ch.len_utf8()..];
    }
    if out.is_empty() { None } else { Some(out) }
}

fn collect_roots_and_parts(
    domain: &str,
    project_id: Option<&str>,
    session_id: Option<&str>,
    store: Option<&AssetStore>,
    warnings: &mut Vec<String>,
) -> (Vec<String>, Vec<String>) {
    let mut root_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut parts: Vec<String> = Vec::new();
    let bump = |token: String, root_counts: &mut BTreeMap<String, usize>| {
        if sanitize_root_token(&token).is_some() {
            *root_counts.entry(token).or_insert(0) += 1;
        }
    };
    let Some(store) = store else {
        return (Vec::new(), Vec::new());
    };
    let (subdomains, _) = store.list(&AssetFilter {
        kind: Some(AssetKind::Subdomain),
        project_id: project_id.map(str::to_string),
        session_id: session_id.map(str::to_string),
        limit: MAX_KNOWN_SUBDOMAINS,
        ..Default::default()
    });
    let suffix = format!(".{domain}");
    for node in subdomains {
        let value = node.value.trim().trim_end_matches('.').to_ascii_lowercase();
        let prefix = if value.ends_with(&suffix) {
            value[..value.len() - suffix.len()].to_string()
        } else if value == domain {
            continue;
        } else {
            value.clone()
        };
        if prefix.is_empty() {
            continue;
        }
        for label in prefix.split('.') {
            let label = label.trim();
            if label.is_empty() || label.len() > 63 || looks_like_hash(label) {
                continue;
            }
            if label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !parts.iter().any(|p| p == label)
            {
                parts.push(label.to_string());
            }
            // Split hyphenated / camelCase labels into root tokens.
            for token in label.split(['-', '_']) {
                if let Some(root) = sanitize_root_token(token) {
                    bump(root, &mut root_counts);
                }
            }
        }
    }
    let (endpoints, _) = store.list(&AssetFilter {
        kind: Some(AssetKind::Endpoint),
        project_id: project_id.map(str::to_string),
        session_id: session_id.map(str::to_string),
        limit: MAX_ENDPOINT_ASSETS,
        ..Default::default()
    });
    let mut seen_paths: HashSet<String> = HashSet::new();
    for node in endpoints {
        let raw = node.value.trim();
        if raw.is_empty() {
            continue;
        }
        let path = if raw.starts_with("http://") || raw.starts_with("https://") {
            Url::parse(raw)
                .map(|u| u.path().to_string())
                .unwrap_or_else(|_| raw.to_string())
        } else {
            raw.to_string()
        };
        if !seen_paths.insert(path.clone()) {
            continue;
        }
        for segment in path.split('/') {
            let segment = segment.split(['?', '#']).next().unwrap_or(segment);
            let segment = segment.split('.').next().unwrap_or(segment);
            if segment.is_empty() {
                continue;
            }
            // Last path segment is often an action verb; tokens still filtered by stop list.
            for token in split_identifier_tokens(segment) {
                bump(token, &mut root_counts);
            }
        }
    }
    parts.sort();
    parts.truncate(MAX_PERMUTE_PARTS);
    let mut roots: Vec<String> = root_counts.keys().cloned().collect();
    roots.sort_by(|a, b| {
        root_counts
            .get(b)
            .cmp(&root_counts.get(a))
            .then_with(|| a.cmp(b))
    });
    if roots.len() > MAX_ROOT_TOKENS {
        warnings.push(format!(
            "词根数量较多，仅使用前 {MAX_ROOT_TOKENS} 个（共 {} 个）",
            roots.len()
        ));
        roots.truncate(MAX_ROOT_TOKENS);
    }
    (roots, parts)
}

/// Generate deduplicated brute-force candidate FQDNs for `domain`.
pub fn generate_domain_candidates(
    domain_raw: &str,
    project_id: Option<&str>,
    session_id: Option<&str>,
    store: Option<&AssetStore>,
    words: &[String],
    sources: &[String],
    max_candidates: usize,
) -> Result<BruteGeneration, String> {
    let domain = normalize_target_domain(domain_raw)?;
    let normalized_sources = normalize_brute_sources(sources)?;
    let max = max_candidates.clamp(1, MAX_CANDIDATES_HARD);
    let mut warnings: Vec<String> = Vec::new();
    let (roots, parts) = collect_roots_and_parts(&domain, project_id, session_id, store, &mut warnings);

    let wants = |name: &str| normalized_sources.iter().any(|s| s == name);
    let mut per_strategy: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let push_candidate = |strategy: &'static str, raw: &str, per_strategy: &mut BTreeMap<&'static str, Vec<String>>| {
        if let Some(candidate) = finalize_candidate(raw, &domain) {
            let list = per_strategy.entry(strategy).or_default();
            if !list.iter().any(|c| c == &candidate) {
                list.push(candidate);
            }
        }
    };

    // 1. User-supplied words (always included when present).
    if !words.is_empty() {
        for raw in words {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if finalize_candidate(trimmed, &domain).is_none() {
                let shown: String = trimmed.chars().take(60).collect();
                warnings.push(format!("忽略无效候选词 `{shown}`"));
            } else {
                push_candidate("words", trimmed, &mut per_strategy);
            }
        }
    }
    // 2. Roots extracted from existing subdomain assets / JS endpoints.
    if wants("roots") {
        for root in &roots {
            push_candidate("roots", root, &mut per_strategy);
        }
    }
    // 3. Company names / product names (with pinyin for Chinese names).
    if wants("company")
        && let Some(store) = store
    {
        let (companies, _) = store.list(&AssetFilter {
            kind: Some(AssetKind::Company),
            project_id: project_id.map(str::to_string),
            session_id: session_id.map(str::to_string),
            limit: MAX_COMPANY_ASSETS,
            ..Default::default()
        });
        for node in companies {
            for prefix in company_prefixes_from_node(&node) {
                push_candidate("company", &prefix, &mut per_strategy);
            }
        }
    }
    // 4. Permutations of known subdomain labels: p-q, q-p, p.q.
    if wants("permute") {
        for i in 0..parts.len() {
            for j in (i + 1)..parts.len() {
                let p = &parts[i];
                let q = &parts[j];
                push_candidate("permute", &format!("{p}-{q}"), &mut per_strategy);
                push_candidate("permute", &format!("{q}-{p}"), &mut per_strategy);
                push_candidate("permute", &format!("{p}.{q}"), &mut per_strategy);
            }
        }
    }
    // 5. Built-in common prefixes + persistent auto-dictionary (project dictionary words take
    // priority over global dictionary words).
    if wants("builtin") {
        for word in super::dictionary::candidate_dictionary_words(project_id) {
            push_candidate("builtin", &word, &mut per_strategy);
        }
        for prefix in BUILTIN_PREFIXES {
            push_candidate("builtin", prefix, &mut per_strategy);
        }
    }
    // 6. Suffix combinations of roots: hyphen / direct / numeric forms.
    if wants("suffixes") {
        for root in &roots {
            for suffix in BRUTE_SUFFIXES {
                push_candidate("suffixes", &format!("{root}-{suffix}"), &mut per_strategy);
                push_candidate("suffixes", &format!("{root}{suffix}"), &mut per_strategy);
            }
            for digit in [1u8, 2] {
                push_candidate("suffixes", &format!("{root}{digit}"), &mut per_strategy);
                push_candidate("suffixes", &format!("{root}-{digit}"), &mut per_strategy);
            }
        }
    }

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut strategies: Vec<String> = Vec::new();
    let mut candidates: Vec<String> = Vec::new();
    let mut by_candidate: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Prioritize explicit words, target-derived roots/company/permute, then builtin, then the
    // (potentially large) suffix combinations.
    const FINAL_ORDER: [&str; 6] = ["words", "roots", "company", "permute", "builtin", "suffixes"];
    for strategy in FINAL_ORDER {
        let Some(list) = per_strategy.get(strategy) else { continue };
        counts.insert(strategy.to_string(), list.len());
        strategies.push(strategy.to_string());
        for candidate in list {
            let entry = by_candidate.entry(candidate.clone()).or_default();
            if !entry.iter().any(|s| s == strategy) {
                entry.push(strategy.to_string());
            }
            if candidates.len() < max && !candidates.iter().any(|c| c == candidate) {
                candidates.push(candidate.clone());
            }
        }
    }
    if candidates.len() < max {
        // Preserve candidates produced by strategies not in FINAL_ORDER (none today).
        for (strategy, list) in &per_strategy {
            if FINAL_ORDER.contains(strategy) {
                continue;
            }
            counts.insert(strategy.to_string(), list.len());
            strategies.push(strategy.to_string());
            for candidate in list {
                let entry = by_candidate.entry(candidate.clone()).or_default();
                if !entry.iter().any(|s| s == strategy) {
                    entry.push(strategy.to_string());
                }
                if candidates.len() < max && !candidates.iter().any(|c| c == candidate) {
                    candidates.push(candidate.clone());
                }
            }
        }
    }
    if candidates.is_empty() {
        warnings.push("未生成任何候选域名（可检查 sources / words 或已有子域数据）".to_string());
    }
    Ok(BruteGeneration { candidates, strategies, by_candidate, roots, counts, warnings })
}

// ---------------------------------------------------------------------------
// Validation pipeline
// ---------------------------------------------------------------------------

/// Options for one brute-force run. `rate_per_sec <= 0` means "resolve from settings/env"
/// (default 20 req/s).
#[derive(Clone)]
pub struct DomainBruteOptions {
    pub words: Vec<String>,
    pub sources: Vec<String>,
    pub status_probe: bool,
    pub max_candidates: usize,
    pub timeout_ms: u64,
    pub rate_per_sec: f64,
    pub dns_resolver: Option<SocketAddr>,
    pub wildcard_random_label: Option<String>,
    pub probe: Option<Arc<dyn HttpProber>>,
    /// Whether discovered subdomains are added to the auto-dictionary (default true).
    pub auto_add_dictionary: bool,
}

impl std::fmt::Debug for DomainBruteOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainBruteOptions")
            .field("words", &self.words.len())
            .field("sources", &self.sources)
            .field("status_probe", &self.status_probe)
            .field("max_candidates", &self.max_candidates)
            .field("timeout_ms", &self.timeout_ms)
            .field("rate_per_sec", &self.rate_per_sec)
            .field("dns_resolver", &self.dns_resolver)
            .finish()
    }
}

impl Default for DomainBruteOptions {
    fn default() -> Self {
        Self {
            words: Vec::new(),
            sources: Vec::new(),
            status_probe: true,
            max_candidates: DEFAULT_MAX_CANDIDATES,
            timeout_ms: DEFAULT_BRUTE_TIMEOUT_MS,
            rate_per_sec: 0.0,
            dns_resolver: None,
            wildcard_random_label: None,
            probe: None,
            auto_add_dictionary: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BruteDiscovered {
    pub domain: String,
    #[serde(default)]
    pub resolved_ips: Vec<String>,
    pub status: DomainStatus,
    #[serde(default)]
    pub probed: bool,
    #[serde(default)]
    pub probe_skipped_reason: Option<String>,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub asset_id: Option<u64>,
    #[serde(default)]
    pub strategies: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainBruteResult {
    pub ok: bool,
    pub domain: String,
    pub candidates_generated: usize,
    /// Candidates that resolved to at least one IP address (before wildcard filtering).
    pub resolved_count: usize,
    /// Valid discovered subdomains (resolved, different from the wildcard baseline).
    pub discovered_count: usize,
    /// Domains for which an HTTP probe was actually issued.
    pub probed_count: usize,
    pub wildcard_filtered: usize,
    #[serde(default)]
    pub wildcard_baseline_ips: Vec<String>,
    #[serde(default)]
    pub discovered: Vec<BruteDiscovered>,
    #[serde(default)]
    pub sources_used: Vec<String>,
    #[serde(default)]
    pub assets_written: usize,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub queried_at: u64,
}

#[derive(Debug, Clone)]
pub struct BruteProgress {
    pub done: usize,
    pub total: usize,
    pub message: String,
}

pub type BruteProgressFn = Arc<dyn Fn(BruteProgress) + Send + Sync>;

fn probe_skip_reason_text(reason: &str) -> &'static str {
    match reason {
        "out_of_scope" => "域名不在授权范围内，仅保留 DNS 解析结果，未发起 HTTP 探测",
        "status_probe_disabled" => "已关闭 HTTP 探测，仅保留 DNS 解析结果",
        "unresolved" => "DNS 未解析出地址，未发起 HTTP 探测",
        "internal_address" => "解析到内网/管理地址，项目未放开内网访问，未发起 HTTP 探测",
        _ => "未发起 HTTP 探测",
    }
}

fn host_allowed_by_scope(scope: Option<&ScopePolicy>, host: &str) -> bool {
    match scope {
        Some(scope) if scope.is_enforced() => scope.host_in_scope(host),
        _ => true,
    }
}

/// Run brute-force validation for `domain` and write discovered subdomains to `assets`.
#[allow(clippy::too_many_arguments)]
pub async fn run_domain_brute(
    domain_raw: &str,
    project_id: Option<String>,
    session_id: Option<String>,
    assets: Arc<AssetStore>,
    policy: BrowserPolicyConfig,
    scope: Option<Arc<ScopePolicy>>,
    options: DomainBruteOptions,
    cancel_flag: Option<Arc<AtomicBool>>,
    progress: Option<BruteProgressFn>,
) -> Result<DomainBruteResult, String> {
    let domain = normalize_target_domain(domain_raw)?;
    let queried_at = now_unix_ms();
    let rate = if options.rate_per_sec.is_finite() && options.rate_per_sec > 0.0 {
        options.rate_per_sec
    } else {
        DEFAULT_RATE_LIMIT_PER_SEC
    };
    let rate_limiter = Arc::new(RateLimiter::new(rate));
    let report = |done: usize, total: usize, message: &str| {
        if let Some(cb) = progress.as_ref() {
            cb(BruteProgress { done, total, message: message.to_string() });
        }
    };
    let is_cancelled = || cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst));
    let max_candidates = options.max_candidates.clamp(1, MAX_CANDIDATES_HARD);

    report(0, 0, "正在生成候选域名");
    let generation = generate_domain_candidates(
        &domain,
        project_id.as_deref(),
        session_id.as_deref(),
        Some(&assets),
        &options.words,
        &options.sources,
        max_candidates,
    )?;
    let total_candidates = generation.candidates.len();
    let mut result = DomainBruteResult {
        ok: true,
        domain: domain.clone(),
        candidates_generated: total_candidates,
        resolved_count: 0,
        discovered_count: 0,
        probed_count: 0,
        wildcard_filtered: 0,
        wildcard_baseline_ips: Vec::new(),
        discovered: Vec::new(),
        sources_used: generation.strategies.clone(),
        assets_written: 0,
        warnings: generation.warnings.clone(),
        cancelled: false,
        queried_at,
    };
    if total_candidates == 0 {
        report(0, 0, "没有候选域名");
        return Ok(result);
    }
    if is_cancelled() {
        result.ok = false;
        result.cancelled = true;
        return Ok(result);
    }

    let resolver = resolver_for_options_checked(options.dns_resolver, &policy)?;
    let timeout = Duration::from_millis(options.timeout_ms.max(200));

    // Step 1: wildcard baseline (reuses domain.rs baseline logic).
    let mut baseline_ips: Vec<String> = Vec::new();
    report(0, total_candidates, "正在查询泛解析基线");
    if let Some(server) = resolver {
        match compute_wildcard_baseline_cancellable(
            server,
            &domain,
            options.wildcard_random_label.as_deref(),
            options.timeout_ms,
            Arc::clone(&rate_limiter),
            cancel_flag.as_ref(),
        )
        .await
        {
            Ok(ips) => baseline_ips = ips,
            Err(err) if is_cancelled() || cancel::is_cancel_error(&err) => {
                result.ok = false;
                result.cancelled = true;
                return Ok(result);
            }
            Err(err) => result.warnings.push(format!("泛解析基线查询失败：{err}")),
        }
    } else {
        result.warnings.push("未配置 DNS 解析器，无法执行域名解析与泛解析基线对比".to_string());
    }
    baseline_ips.sort();
    baseline_ips.dedup();
    result.wildcard_baseline_ips = baseline_ips.clone();

    // Step 2: DNS resolution.
    let report_every = (total_candidates / 10).max(1);
    let mut resolved_map: BTreeMap<String, (Vec<String>, Option<String>)> = BTreeMap::new();
    for (index, candidate) in generation.candidates.iter().enumerate() {
        if is_cancelled() {
            result.ok = false;
            result.cancelled = true;
            return Ok(result);
        }
        match resolver {
            Some(server) => {
                match resolve_ips_via_cancellable(
                    server,
                    candidate,
                    timeout,
                    Arc::clone(&rate_limiter),
                    cancel_flag.as_ref(),
                )
                .await
                {
                    Ok(ips) => {
                        if !ips.is_empty() {
                            result.resolved_count += 1;
                        }
                        resolved_map.insert(candidate.clone(), (ips, None));
                    }
                    Err(err) if is_cancelled() || cancel::is_cancel_error(&err) => {
                        result.ok = false;
                        result.cancelled = true;
                        return Ok(result);
                    }
                    Err(err) => {
                        resolved_map.insert(candidate.clone(), (Vec::new(), Some(err)));
                    }
                }
            }
            None => {
                resolved_map.insert(candidate.clone(), (Vec::new(), None));
            }
        }
        let done = index + 1;
        if done % report_every == 0 || done == total_candidates {
            report(done, total_candidates, "正在解析 DNS");
        }
    }
    if is_cancelled() {
        result.ok = false;
        result.cancelled = true;
        return Ok(result);
    }

    // Step 3: wildcard filter + HTTP probing (in-scope only, rate-limited).
    let scope_ref = scope.as_deref();
    let mut valid: Vec<(String, Vec<String>, Option<String>, Vec<String>)> = Vec::new();
    for candidate in &generation.candidates {
        if is_cancelled() {
            result.ok = false;
            result.cancelled = true;
            return Ok(result);
        }
        let (resolved, dns_error) = resolved_map
            .remove(candidate)
            .unwrap_or_else(|| (Vec::new(), None));
        if resolved.is_empty() {
            continue;
        }
        if resolver.is_some() && resolved == baseline_ips {
            result.wildcard_filtered += 1;
            continue;
        }
        let strategies = generation
            .by_candidate
            .get(candidate)
            .cloned()
            .unwrap_or_default();
        valid.push((candidate.clone(), resolved, dns_error, strategies));
    }

    let probe_targets = valid
        .iter()
        .filter(|(candidate, _, _, _)| {
            options.status_probe && host_allowed_by_scope(scope_ref, candidate)
        })
        .count();
    let total_steps = total_candidates + probe_targets;
    let probe_report_every = (probe_targets / 10).max(1);
    let probe_ctx = DomainSourceContext {
        target_domain: domain.clone(),
        project_id: project_id.clone(),
        session_id: session_id.clone(),
        scope: scope.clone(),
        policy: policy.clone(),
        traffic: None,
        assets: Arc::clone(&assets),
        options: DomainCollectOptions {
            status_probe: options.status_probe,
            timeout_ms: options.timeout_ms,
            rate_per_sec: rate,
            dns_resolver: options.dns_resolver,
            probe: options.probe.clone(),
            ..Default::default()
        },
        rate_limiter: Arc::clone(&rate_limiter),
        query_budget: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        cancel_flag: cancel_flag.clone(),
    };
    let mut probe_done = 0usize;
    let mut discovered: Vec<BruteDiscovered> = Vec::new();
    for (candidate, resolved_ips, dns_error, strategies) in valid {
        if is_cancelled() {
            result.ok = false;
            result.cancelled = true;
            return Ok(result);
        }
        let mut status = DomainStatus::DnsOnly;
        let mut probed = false;
        let mut http_status: Option<u16> = None;
        let mut error: Option<String> = dns_error;
        let mut probe_skipped_reason: Option<String> = None;
        if !options.status_probe {
            probe_skipped_reason = Some("status_probe_disabled".to_string());
        } else if !host_allowed_by_scope(scope_ref, &candidate) {
            probe_skipped_reason = Some("out_of_scope".to_string());
        } else if !address_policy::policy_allows_all_ips(&policy, &resolved_ips) {
            probe_skipped_reason = Some("internal_address".to_string());
        } else {
            probed = true;
            result.probed_count += 1;
            match probe_domain_status(&probe_ctx, &candidate).await {
                Ok(code) => {
                    status = DomainStatus::Accessible;
                    http_status = Some(code);
                }
                Err(err) if is_cancelled() || cancel::is_cancel_error(&err) => {
                    result.ok = false;
                    result.cancelled = true;
                    return Ok(result);
                }
                Err(err) => {
                    status = DomainStatus::ResolvedNoResponse;
                    error = Some(err);
                }
            }
            probe_done += 1;
            if probe_done % probe_report_every == 0 || probe_done == probe_targets {
                report(total_candidates + probe_done, total_steps, "正在探测 HTTP");
            }
        }
        discovered.push(BruteDiscovered {
            domain: candidate,
            resolved_ips,
            status,
            probed,
            probe_skipped_reason,
            http_status,
            error,
            asset_id: None,
            strategies,
        });
    }
    if is_cancelled() {
        result.ok = false;
        result.cancelled = true;
        return Ok(result);
    }
    result.discovered_count = discovered.len();

    // Step 4: write discovered subdomains to the asset data layer.
    report(total_candidates + probe_targets, total_steps, "正在写入资产");
    let mut written_ids: HashSet<u64> = HashSet::new();
    for entry in &mut discovered {
        if is_cancelled() {
            result.ok = false;
            result.cancelled = true;
            result.assets_written = written_ids.len();
            result.discovered = discovered.clone();
            return Ok(result);
        }
        let mut attributes = Map::new();
        attributes.insert("resolved_ips".to_string(), json!(entry.resolved_ips));
        attributes.insert("status".to_string(), json!(entry.status.as_str()));
        attributes.insert("probed".to_string(), json!(entry.probed));
        attributes.insert("resolved".to_string(), json!(!entry.resolved_ips.is_empty()));
        address_policy::mark_internal_attributes(&mut attributes, &entry.resolved_ips);
        if !entry.strategies.is_empty() {
            attributes.insert("generated_by".to_string(), json!(entry.strategies));
        }
        if let Some(code) = entry.http_status {
            attributes.insert("http_status".to_string(), json!(code));
        }
        if let Some(reason) = entry.probe_skipped_reason.as_deref() {
            attributes.insert("probe_skipped_reason".to_string(), json!(reason));
            attributes.insert(
                "probe_skipped_reason_text".to_string(),
                json!(probe_skip_reason_text(reason)),
            );
        }
        if let Some(err) = entry.error.as_deref() {
            attributes.insert("error".to_string(), json!(err));
        }
        let source = AssetSourceRecord {
            source: AssetSource::DomainBrute,
            detail: Some("domain_brute".to_string()),
            queried_at,
            summary: format!(
                "domain_brute: {} ({}, strategies={})",
                entry.domain,
                entry.status.as_str(),
                entry.strategies.join(",")
            ),
        };
        let draft = AssetDraft::new(AssetKind::Subdomain, entry.domain.clone(), source)
            .with_owner(project_id.clone(), session_id.clone())
            .with_attributes(attributes);
        if let Some(node) = assets.upsert(draft) {
            entry.asset_id = Some(node.id);
            written_ids.insert(node.id);
        }
    }
    result.assets_written = written_ids.len();
    result.discovered = discovered;
    if !result.discovered.is_empty() {
        let discovered_domains: Vec<String> = result
            .discovered
            .iter()
            .map(|entry| entry.domain.clone())
            .collect();
        let _ = super::dictionary::record_extraction(
            project_id.as_deref(),
            &domain,
            &discovered_domains,
            "domain_brute",
            options.auto_add_dictionary,
        );
    }
    report(total_steps, total_steps, "完成");
    Ok(result)
}

/// Resolve the default rate from `OXSY_ASSET_RATE_PER_SEC` (float, backward compatible), then
/// `settings.json` `asset_rate_per_sec` (via `Config::load`), then 20 req/s.
pub fn resolve_brute_rate(cwd: &std::path::Path) -> f64 {
    if let Some(rate) = std::env::var("OXSY_ASSET_RATE_PER_SEC")
        .ok()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|rate| rate.is_finite() && *rate > 0.0)
    {
        return rate;
    }
    match crate::config::Config::load(cwd) {
        Ok(cfg) if cfg.asset_rate_per_sec > 0 => cfg.asset_rate_per_sec as f64,
        _ => DEFAULT_RATE_LIMIT_PER_SEC,
    }
}

// ---------------------------------------------------------------------------
// Built-in tool `domain_brute`
// ---------------------------------------------------------------------------

const DESCRIPTION: &str = "域名爆破：基于目标已有数据生成子域候选（已有子域名与 JS 接口词根、常用后缀组合、已知子域名置换、企业名称/产品名及拼音、内置常用前缀，以及用户提供的候选词），依次做 DNS 解析、泛解析基线剔除，再只对授权范围内的域名发起 HTTP 探测（限速 20 req/s 可配置、每跳策略校验）。发现的子域名写入资产数据层（来源 domain_brute），返回候选数、解析成功数、探测数和域名列表；列表过长会截断并提示用 asset_query 查看完整结果。调用者 project_id/session_id 归属不可放宽。";

struct BruteToolInput {
    domain: String,
    words: Vec<String>,
    sources: Vec<String>,
    status_probe: Option<bool>,
    max_candidates: usize,
    timeout_ms: u64,
}

fn parse_brute_tool_input(input: &Value) -> Result<BruteToolInput, String> {
    let Some(obj) = input.as_object() else {
        return Err("input must be a JSON object".to_string());
    };
    for key in ["domain", "project_id", "session_id"] {
        if let Some(v) = obj.get(key).filter(|v| !v.is_null())
            && !v.is_string()
        {
            return Err(format!("`{key}` must be a string"));
        }
    }
    let domain_raw = obj
        .get("domain")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "`domain` is required (a bare domain such as example.com)".to_string())?;
    let domain = normalize_target_domain(domain_raw)?;
    let words = match obj.get("words").filter(|v| !v.is_null()) {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > MAX_USER_WORDS {
                return Err(format!("`words` accepts at most {MAX_USER_WORDS} entries"));
            }
            let mut out = Vec::new();
            for item in items {
                let raw = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "`words` must be an array of non-empty strings".to_string())?;
                if raw.len() > 200 {
                    return Err("`words` entries must be at most 200 characters".to_string());
                }
                if !out.iter().any(|w| w == raw) {
                    out.push(raw.to_string());
                }
            }
            out
        }
        Some(_) => return Err("`words` must be an array of strings".to_string()),
    };
    let sources = match obj.get("sources").filter(|v| !v.is_null()) {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > 16 {
                return Err("`sources` accepts at most 16 entries".to_string());
            }
            let mut raw_list = Vec::new();
            for item in items {
                let raw = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "`sources` must be an array of non-empty strings".to_string())?;
                raw_list.push(raw.to_string());
            }
            normalize_brute_sources(&raw_list)?
        }
        Some(_) => return Err("`sources` must be an array of strings".to_string()),
    };
    let status_probe = match obj.get("status_probe").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err("`status_probe` must be a boolean".to_string()),
    };
    let max_candidates = match obj.get("max_candidates").filter(|v| !v.is_null()) {
        None => DEFAULT_MAX_CANDIDATES,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("`max_candidates` must be an integer between 1 and {MAX_CANDIDATES_HARD}"))?;
            if n == 0 || n as usize > MAX_CANDIDATES_HARD {
                return Err(format!("`max_candidates` must be an integer between 1 and {MAX_CANDIDATES_HARD}"));
            }
            n as usize
        }
    };
    let timeout_ms = match obj.get("timeout_ms").filter(|v| !v.is_null()) {
        None => DEFAULT_BRUTE_TIMEOUT_MS,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| "`timeout_ms` must be an integer between 1000 and 120000".to_string())?;
            if !(1_000..=120_000).contains(&n) {
                return Err("`timeout_ms` must be an integer between 1000 and 120000".to_string());
            }
            n
        }
    };
    Ok(BruteToolInput {
        domain,
        words,
        sources,
        status_probe,
        max_candidates,
        timeout_ms,
    })
}

/// Built-in `domain_brute` tool.
pub struct DomainBruteTool {
    pool: Option<Arc<BrowserPool>>,
    options: DomainBruteOptions,
}

impl Default for DomainBruteTool {
    fn default() -> Self {
        Self::new()
    }
}

impl DomainBruteTool {
    pub fn new() -> Self {
        Self { pool: None, options: DomainBruteOptions::default() }
    }

    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool), options: DomainBruteOptions::default() }
    }

    /// Test/custom wiring (mock DNS/prober, rate override, wildcard label).
    pub fn with_options(mut self, options: DomainBruteOptions) -> Self {
        self.options = options;
        self
    }
}

#[async_trait]
impl Tool for DomainBruteTool {
    fn name(&self) -> &str {
        DOMAIN_BRUTE_TOOL_NAME
    }

    fn description(&self) -> &str {
        DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "domain": { "type": "string", "description": "目标域名（如 example.com，不含协议/路径）" },
                "words": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": format!("用户提供的额外候选词/子域前缀（可选，最多 {MAX_USER_WORDS} 个，如 api、dev-admin、my.alias）")
                },
                "max_candidates": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_CANDIDATES_HARD,
                    "description": format!("候选域名数量上限（默认 {DEFAULT_MAX_CANDIDATES}，最大 {MAX_CANDIDATES_HARD}）")
                },
                "sources": {
                    "type": "array",
                    "items": { "type": "string", "enum": ["roots", "suffixes", "permute", "company", "builtin", "words"] },
                    "description": "候选生成方式（默认全部）：roots=已有子域名与 JS 接口词根；suffixes=词根+常用后缀（含连字符/数字形式）；permute=已知子域名两两组合；company=企业名称/产品名及拼音；builtin=内置常用前缀补充；words=用户候选词（提供 words 时始终包含）"
                },
                "status_probe": { "type": "boolean", "description": "是否对授权范围内的域名发起 HTTP 探测（默认 true；范围外域名只保留 DNS 结果并注明未探测原因）" },
                "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 120000, "description": "单次 DNS/HTTP 请求超时毫秒（默认 8000）" },
                "project_id": { "type": "string", "description": "项目归属（默认取调用者项目；不能与调用者归属不一致）" },
                "session_id": { "type": "string", "description": "会话归属（默认取调用者会话；不能与调用者归属不一致）" }
            },
            "required": ["domain"]
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        false
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        parse_brute_tool_input(input).map(|_| ())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let args = match parse_brute_tool_input(&input) {
            Ok(args) => args,
            Err(msg) => return Ok(ToolResult::error(format!("domain_brute: {msg}"))),
        };
        let (project_id, session_id) = match resolve_owner(ctx, &input, "domain_brute") {
            Ok(owner) => owner,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let pool = match super::tool::resolve_shared_pool(self.pool.as_ref(), ctx, DOMAIN_BRUTE_TOOL_NAME) {
            Ok(pool) => pool,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let mut options = self.options.clone();
        options.words = args.words;
        options.sources = args.sources;
        if let Some(status_probe) = args.status_probe {
            options.status_probe = status_probe;
        }
        options.max_candidates = args.max_candidates;
        options.timeout_ms = args.timeout_ms;
        if !(options.rate_per_sec.is_finite() && options.rate_per_sec > 0.0) {
            options.rate_per_sec = resolve_brute_rate(&ctx.cwd);
        }
        options.auto_add_dictionary = super::dictionary::auto_add_dictionary_enabled(&ctx.cwd);
        let scope = super::tool::domain_collect_scope(
            ctx,
            project_id.as_deref(),
            session_id.as_deref(),
        );
        let result = match run_domain_brute(
            &args.domain,
            project_id,
            session_id,
            pool.assets_store(),
            pool.policy_config(),
            scope,
            options,
            ctx.cancel_flag(),
            None,
        )
        .await
        {
            Ok(result) => result,
            Err(msg) => {
                return Ok(ToolResult::error(format!("domain_brute: {msg}"))
                    .with_summary("domain_brute: failed"));
            }
        };
        let total_discovered = result.discovered.len();
        let mut value = serde_json::to_value(&result).unwrap_or_else(|_| json!({}));
        if total_discovered > MAX_TOOL_DISCOVERED {
            if let Some(items) = value.get_mut("discovered").and_then(Value::as_array_mut) {
                items.truncate(MAX_TOOL_DISCOVERED);
            }
            value["discovered_truncated"] = json!(total_discovered - MAX_TOOL_DISCOVERED);
            value["hint"] = json!(
                "发现的域名列表已截断；完整结果请使用 asset_query(kind=\"subdomain\") 查询"
            );
        }
        let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
        let summary = format!(
            "domain_brute: {} candidates, {} resolved, {} probed, {} discovered",
            result.candidates_generated,
            result.resolved_count,
            result.probed_count,
            total_discovered
        );
        Ok(ToolResult::ok(text).with_summary(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::assets::AssetStoreConfig;
    use serde_json::json;
    use std::sync::Mutex as StdMutex;
    use tokio::net::UdpSocket;

    fn seed(
        store: &AssetStore,
        kind: AssetKind,
        value: &str,
        label: Option<&str>,
        project: Option<&str>,
        session: Option<&str>,
    ) -> u64 {
        let mut draft = AssetDraft::new(
            kind,
            value,
            AssetSourceRecord::new(AssetSource::Manual, None::<String>, "seed"),
        )
        .with_owner(project.map(str::to_string), session.map(str::to_string));
        if let Some(label) = label {
            draft = draft.with_label(label);
        }
        store.upsert(draft).unwrap().id
    }

    #[test]
    fn candidate_generation_uses_roots_suffixes_permute_company_pinyin_builtin_words() {
        let _dir = TempDir::new("brute-gen");
        let store = AssetStore::new(AssetStoreConfig::default());
        seed(&store, AssetKind::Subdomain, "api.example.com", None, Some("p1"), Some("s1"));
        seed(&store, AssetKind::Subdomain, "a.example.com", None, Some("p1"), Some("s1"));
        seed(&store, AssetKind::Subdomain, "b.example.com", None, Some("p1"), Some("s1"));
        seed(
            &store,
            AssetKind::Endpoint,
            "https://app.example.com/api/v1/order-admin/list",
            None,
            Some("p1"),
            Some("s1"),
        );
        seed(
            &store,
            AssetKind::Company,
            "ent-1",
            Some("示例科技有限公司"),
            Some("p1"),
            Some("s1"),
        );

        let words = vec!["custom".to_string(), "foo-bar".to_string(), "my.alias".to_string()];
        let generated = generate_domain_candidates(
            "example.com",
            Some("p1"),
            Some("s1"),
            Some(&store),
            &words,
            &[],
            600,
        )
        .unwrap();
        let has = |c: &str| generated.candidates.iter().any(|x| x == c);
        // User words.
        assert!(has("custom.example.com"), "{:?}", generated.candidates);
        assert!(has("foo-bar.example.com"));
        assert!(has("my.alias.example.com"));
        // Roots from existing subdomains and JS endpoints.
        assert!(generated.roots.iter().any(|r| r == "api"), "{:?}", generated.roots);
        assert!(generated.roots.iter().any(|r| r == "order"), "{:?}", generated.roots);
        assert!(generated.roots.iter().any(|r| r == "admin"), "{:?}", generated.roots);
        assert!(has("api.example.com"));
        assert!(has("order.example.com"));
        // Suffix combinations incl. hyphen / direct / numeric forms.
        assert!(has("api-dev.example.com"));
        assert!(has("apidev.example.com"));
        assert!(has("api-v2.example.com"));
        assert!(has("api1.example.com"));
        assert!(has("api-2.example.com"));
        // Permutations of known subdomain labels.
        assert!(has("a-b.example.com"));
        assert!(has("b-a.example.com"));
        assert!(has("a.b.example.com"));
        // Company name + pinyin forms (示例科技 -> shili / shilikeji).
        assert!(has("shili.example.com"), "{:?}", generated.candidates);
        assert!(has("shilikeji.example.com"), "{:?}", generated.candidates);
        // Built-in common prefixes.
        assert!(has("www.example.com"));
        assert!(has("cdn.example.com"));
        // Strategy mapping recorded.
        assert!(generated.by_candidate["a-b.example.com"].contains(&"permute".to_string()));
        assert!(generated.by_candidate["shili.example.com"].contains(&"company".to_string()));
        assert!(generated.counts.get("words").copied().unwrap_or(0) >= 3);
        assert!(generated.counts.get("builtin").copied().unwrap_or(0) >= 50);

        // sources filter restricts generators.
        let only_builtin = generate_domain_candidates(
            "example.com",
            Some("p1"),
            Some("s1"),
            Some(&store),
            &[],
            &["builtin".to_string()],
            600,
        )
        .unwrap();
        assert!(only_builtin.candidates.iter().any(|c| c == "cdn.example.com"));
        assert!(!only_builtin.candidates.iter().any(|c| c == "a-b.example.com"));
        assert!(!only_builtin.candidates.iter().any(|c| c == "shili.example.com"));
        assert!(!only_builtin.candidates.iter().any(|c| c == "api-dev.example.com"));
        let only_permute = generate_domain_candidates(
            "example.com",
            Some("p1"),
            Some("s1"),
            Some(&store),
            &[],
            &["permute".to_string()],
            600,
        )
        .unwrap();
        assert!(only_permute.candidates.iter().any(|c| c == "a-b.example.com"));
        assert!(!only_permute.candidates.iter().any(|c| c == "cdn.example.com"));

        // max_candidates caps the list and invalid source errors.
        let capped = generate_domain_candidates(
            "example.com",
            Some("p1"),
            Some("s1"),
            Some(&store),
            &words,
            &[],
            3,
        )
        .unwrap();
        assert_eq!(capped.candidates.len(), 3);
        assert!(capped.candidates.contains(&"custom.example.com".to_string()));
        let err = generate_domain_candidates(
            "example.com",
            None,
            None,
            None,
            &[],
            &["bogus".to_string()],
            10,
        )
        .unwrap_err();
        assert!(err.contains("invalid brute source"), "{err}");
    }

    #[test]
    fn pinyin_table_coverage_and_company_english_abbreviation_prefixes() {
        // The built-in table covers GB2312 level-1 common characters (3,755) plus extras.
        assert!(pinyin_table_size() >= 3755, "table size {}", pinyin_table_size());
        let corpus = "腾讯科技有限公司 阿里巴巴网络技术有限公司 字节跳动信息技术有限公司 美团科技有限公司 京东数字科技控股有限公司 小米通讯技术有限公司 华为技术有限公司 网易网络有限公司 新浪网络技术有限公司 搜狐新媒体信息技术有限公司 携程旅行网络技术有限公司 滴滴出行科技有限公司 快手科技有限公司 哔哩哔哩科技有限公司 知乎网络科技有限公司 微博网络科技有限公司 顺丰速运有限公司 中通快递股份有限公司 圆通速递有限公司 申通快递有限公司 韵达控股股份有限公司 格力电器股份有限公司 美的集团有限公司 海尔智家股份有限公司 比亚迪汽车工业有限公司 宁德时代新能源科技股份有限公司 隆基绿能科技股份有限公司 京东方科技集团股份有限公司 中兴通讯股份有限公司 联想集团有限公司 浪潮电子信息产业股份有限公司 用友网络科技股份有限公司 金蝶软件中国有限公司 恒生电子股份有限公司 同花顺网络信息股份有限公司 东方财富信息股份有限公司 三一重工股份有限公司 中国平安保险集团股份有限公司 中国工商银行股份有限公司 中国建设银行股份有限公司 中国农业银行股份有限公司 中国银行股份有限公司 招商银行股份有限公司 中信证券股份有限公司 华泰证券股份有限公司 万科企业股份有限公司 碧桂园控股有限公司 中国移动通信集团有限公司 中国联合网络通信集团有限公司 中国电信集团有限公司 国家电网有限公司 中国石油天然气股份有限公司 中国石油化工股份有限公司 中国海洋石油集团有限公司 中国中车股份有限公司 中国建筑股份有限公司 中国中铁股份有限公司 中国铁建股份有限公司 中国交通建设股份有限公司 中国电力建设股份有限公司 中国能源建设股份有限公司 贵州茅台酒股份有限公司 宜宾五粮液股份有限公司 内蒙古伊利实业集团股份有限公司 蒙牛乳业有限公司 佛山市海天调味食品股份有限公司 农夫山泉股份有限公司 杭州娃哈哈集团有限公司 康师傅控股有限公司 统一企业中国控股有限公司 安踏体育用品有限公司 李宁有限公司 特步国际控股有限公司 波司登羽绒服装有限公司 海澜之家集团股份有限公司 苏宁易购集团股份有限公司 国美零售控股有限公司 永辉超市股份有限公司 大润发流通事业股份有限公司 物美科技集团有限公司 叮咚买菜有限公司 货拉拉科技有限公司 贝壳找房科技有限公司 链家房地产经纪有限公司 自如生活资产管理有限公司 我爱我家控股集团股份有限公司 北京字节跳动网络技术有限公司 上海寻梦信息技术有限公司 深圳市腾讯计算机系统有限公司 杭州阿里巴巴广告有限公司 广州网易计算机系统有限公司 重庆长安汽车股份有限公司 厦门建发股份有限公司 长城汽车股份有限公司 中国重汽集团济南卡车股份有限公司 音乐科技有限公司 快乐购股份有限公司 大厦建设有限公司 银行科技股份有限公司 收藏文化有限公司 西藏药业股份有限公司";
        let (covered, total) = pinyin_coverage(corpus);
        assert_eq!(covered, total, "all CJK chars in common company names must be covered");
        assert!(total > 400, "corpus should cover many characters, got {total}");
        assert_eq!(transliterate_chinese("示例科技", false).as_deref(), Some("shilikeji"));
        assert_eq!(transliterate_chinese("示例科技", true).as_deref(), Some("slkj"));
        assert_eq!(transliterate_chinese("重庆银行", false).as_deref(), Some("chongqingyinhang"));
        assert_eq!(transliterate_chinese("音乐科技", false).as_deref(), Some("yinyuekeji"));
        assert_eq!(transliterate_chinese("重庆", true).as_deref(), Some("cq"));
        // Unknown rare CJK chars return None instead of a misleading partial pinyin.
        assert_eq!(transliterate_chinese("\u{9fa5}", false), None);

        let dir = TempDir::new("brute-company-abbrev");
        let _ = &dir;
        let store = AssetStore::new(AssetStoreConfig::default());
        seed(
            &store,
            AssetKind::Company,
            "ent-demo",
            Some("示例网络科技有限公司"),
            Some("p1"),
            Some("s1"),
        );
        seed(
            &store,
            AssetKind::Company,
            "ent-bj",
            Some("北京示例科技有限公司"),
            Some("p1"),
            Some("s1"),
        );
        let mut english = AssetDraft::new(
            AssetKind::Company,
            "ent-en",
            AssetSourceRecord::new(AssetSource::CompanyInfo, None::<String>, "seed"),
        );
        english.project_id = Some("p1".to_string());
        english.session_id = Some("s1".to_string());
        english.label = Some("云帆数据有限公司".to_string());
        english.attributes.insert("englishName".to_string(), json!("Tencent Cloud"));
        store.upsert(english).unwrap();

        let generated = generate_domain_candidates(
            "example.com",
            Some("p1"),
            Some("s1"),
            Some(&store),
            &[],
            &["company".to_string()],
            400,
        )
        .unwrap();
        let has = |c: &str| generated.candidates.iter().any(|x| x == c);
        // Full pinyin, pinyin initials and English industry abbreviations.
        assert!(has("shiliwangluokeji.example.com"), "{:?}", generated.candidates);
        assert!(has("shili.example.com"), "{:?}", generated.candidates);
        assert!(has("shilinettech.example.com"), "{:?}", generated.candidates);
        assert!(has("shili-nettech.example.com"), "{:?}", generated.candidates);
        assert!(has("slnettech.example.com"), "{:?}", generated.candidates);
        assert!(has("slkj.example.com") || has("slwlkj.example.com"), "{:?}", generated.candidates);
        // Region abbreviation + core pinyin/English abbreviation.
        assert!(has("bjshili.example.com"), "{:?}", generated.candidates);
        assert!(has("bjshilitech.example.com"), "{:?}", generated.candidates);
        assert!(has("shilitech.example.com"), "{:?}", generated.candidates);
        // English name attribute: joined / hyphenated / initials / words.
        assert!(has("tencentcloud.example.com"), "{:?}", generated.candidates);
        assert!(has("tencent-cloud.example.com"), "{:?}", generated.candidates);
        assert!(has("tc.example.com"), "{:?}", generated.candidates);
        assert!(has("tencent.example.com"), "{:?}", generated.candidates);
        for candidate in generated.candidates.iter().filter(|c| c.starts_with("tencent") || c.starts_with("shili") || c.starts_with("bjshili")) {
            assert!(generated.by_candidate[candidate].contains(&"company".to_string()));
        }
    }

    // Minimal UDP DNS mock: table keyed by lowercase name for A queries; NXDOMAIN otherwise.
    struct MockDns {
        addr: SocketAddr,
    }

    impl MockDns {
        async fn start(a_records: Vec<(String, [u8; 4])>) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let table: Arc<std::collections::HashMap<String, [u8; 4]>> = Arc::new(
                a_records
                    .into_iter()
                    .map(|(name, ip)| (name.to_ascii_lowercase(), ip))
                    .collect(),
            );
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                loop {
                    let Ok((n, peer)) = socket.recv_from(&mut buf).await else { break };
                    if n < 12 {
                        continue;
                    }
                    let query = &buf[..n];
                    let mut idx = 12usize;
                    let mut labels = Vec::new();
                    while idx < n && query[idx] != 0 {
                        let len = query[idx] as usize;
                        if idx + 1 + len > n {
                            break;
                        }
                        labels.push(String::from_utf8_lossy(&query[idx + 1..idx + 1 + len]).to_string());
                        idx += 1 + len;
                    }
                    let qend = (idx + 1 + 4).min(n);
                    let qtype = if idx + 1 + 2 <= n {
                        u16::from_be_bytes([query[idx + 1], query[idx + 2]])
                    } else {
                        0
                    };
                    let name = labels.join(".").to_ascii_lowercase();
                    let ip = if qtype == 1 { table.get(&name).copied() } else { None };
                    let had_name = table.contains_key(&name);
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&query[0..2]);
                    let rcode: u16 = if ip.is_some() || had_name { 0x8180 } else { 0x8183 };
                    resp.extend_from_slice(&rcode.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&(if ip.is_some() { 1u16 } else { 0u16 }).to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&query[12..qend]);
                    if let Some(ip) = ip {
                        resp.extend_from_slice(&[0xC0, 0x0C]);
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&60u32.to_be_bytes());
                        resp.extend_from_slice(&4u16.to_be_bytes());
                        resp.extend_from_slice(&ip);
                    }
                    let _ = socket.send_to(&resp, peer).await;
                }
            });
            Self { addr }
        }
    }

    struct RecordingProber {
        calls: Arc<StdMutex<Vec<String>>>,
        fail_domain: Option<String>,
        times: Arc<StdMutex<Vec<std::time::Instant>>>,
    }

    #[async_trait]
    impl HttpProber for RecordingProber {
        async fn probe(&self, domain: &str, _ctx: &DomainSourceContext) -> Result<u16, String> {
            self.calls.lock().unwrap().push(domain.to_string());
            self.times.lock().unwrap().push(std::time::Instant::now());
            if self.fail_domain.as_deref() == Some(domain) {
                return Err("connection refused".to_string());
            }
            Ok(200)
        }
    }

    #[tokio::test]
    async fn validation_filters_wildcard_skips_out_of_scope_probe_and_writes_assets() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("brute-run").await;
        let dir = TempDir::new("brute-run");
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        let dns = MockDns::start(vec![
            ("rand.example.test".into(), [9, 9, 9, 9]),
            ("api.example.test".into(), [5, 6, 7, 8]),
            ("noise.example.test".into(), [9, 9, 9, 9]),
            ("out.example.test".into(), [6, 6, 6, 6]),
            ("block.example.test".into(), [7, 7, 7, 7]),
            ("fail.example.test".into(), [8, 8, 8, 8]),
        ])
        .await;
        let calls = Arc::new(StdMutex::new(Vec::new()));
        let options = DomainBruteOptions {
            words: vec![
                "api".into(),
                "noise".into(),
                "out".into(),
                "block".into(),
                "fail".into(),
                "missing".into(),
            ],
            sources: vec!["words".into()],
            status_probe: true,
            max_candidates: 50,
            timeout_ms: 2000,
            rate_per_sec: 1000.0,
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("rand".into()),
            probe: Some(Arc::new(RecordingProber {
                calls: Arc::clone(&calls),
                fail_domain: Some("fail.example.test".into()),
                times: Arc::new(StdMutex::new(Vec::new())),
            })),
            auto_add_dictionary: true,
        };
        let scope = ScopePolicy {
            domains: vec![
                "example.test".into(),
                "api.example.test".into(),
                "block.example.test".into(),
                "fail.example.test".into(),
            ],
            ..Default::default()
        };
        let result = run_domain_brute(
            "example.test",
            Some("proj-1".into()),
            Some("sess-1".into()),
            Arc::clone(&store),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
            Some(Arc::new(scope)),
            options,
            None,
            None,
        )
        .await
        .unwrap();
        assert!(result.ok, "{result:?}");
        assert_eq!(result.candidates_generated, 6);
        assert_eq!(result.resolved_count, 5, "5 of 6 candidates resolve: {result:?}");
        assert_eq!(result.wildcard_filtered, 1, "noise matches wildcard baseline");
        assert_eq!(result.discovered_count, 4, "{:?}", result.discovered);
        assert_eq!(result.probed_count, 3, "api, block, fail probed: {result:?}");
        assert_eq!(result.assets_written, 4);

        let prober_calls = calls.lock().unwrap().clone();
        assert!(prober_calls.contains(&"api.example.test".to_string()));
        assert!(prober_calls.contains(&"block.example.test".to_string()));
        assert!(prober_calls.contains(&"fail.example.test".to_string()));
        assert!(
            !prober_calls.contains(&"out.example.test".to_string()),
            "out-of-scope domain must not receive a direct HTTP request: {prober_calls:?}"
        );
        assert!(!prober_calls.contains(&"noise.example.test".to_string()));

        let get = |domain: &str| {
            result
                .discovered
                .iter()
                .find(|d| d.domain == domain)
                .unwrap_or_else(|| panic!("missing {domain} in {:?}", result.discovered))
        };
        let api = get("api.example.test");
        assert_eq!(api.status, DomainStatus::Accessible);
        assert!(api.probed);
        assert_eq!(api.http_status, Some(200));
        assert_eq!(api.resolved_ips, vec!["5.6.7.8"]);
        assert!(api.asset_id.is_some());
        let out = get("out.example.test");
        assert_eq!(out.status, DomainStatus::DnsOnly);
        assert!(!out.probed);
        assert_eq!(out.probe_skipped_reason.as_deref(), Some("out_of_scope"));
        assert_eq!(out.http_status, None);
        let fail = get("fail.example.test");
        assert_eq!(fail.status, DomainStatus::ResolvedNoResponse);
        assert!(fail.probed);
        assert!(fail.error.as_deref().unwrap_or("").contains("connection refused"));
        let noise = result.discovered.iter().find(|d| d.domain == "noise.example.test");
        assert!(noise.is_none(), "wildcard noise must be filtered");

        // Assets written as subdomain nodes with source domain_brute + out-of-scope note.
        let (assets, total) = store.list(&AssetFilter {
            project_id: Some("proj-1".into()),
            session_id: Some("sess-1".into()),
            limit: 50,
            ..Default::default()
        });
        assert_eq!(total, 4, "{assets:?}");
        for node in &assets {
            assert_eq!(node.kind, AssetKind::Subdomain);
            assert_eq!(node.sources[0].source, AssetSource::DomainBrute);
            assert_eq!(node.attributes.get("generated_by").and_then(Value::as_array).map(|a| a.contains(&json!("words"))), Some(true));
        }
        let out_asset = assets.iter().find(|a| a.value == "out.example.test").unwrap();
        assert_eq!(out_asset.attributes.get("probed").and_then(Value::as_bool), Some(false));
        assert_eq!(
            out_asset.attributes.get("probe_skipped_reason").and_then(Value::as_str),
            Some("out_of_scope")
        );
        assert!(
            out_asset.attributes.get("probe_skipped_reason_text").and_then(Value::as_str)
                .is_some_and(|t| !t.is_empty())
        );
        assert_eq!(out_asset.attributes.get("status").and_then(Value::as_str), Some("dns_only"));
        let api_asset = assets.iter().find(|a| a.value == "api.example.test").unwrap();
        assert_eq!(api_asset.attributes.get("probed").and_then(Value::as_bool), Some(true));
        assert_eq!(api_asset.attributes.get("http_status").and_then(Value::as_u64), Some(200));
        let _ = dir;
    }

    #[tokio::test]
    async fn rate_limiter_spaces_probe_requests_for_the_target() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("brute-rate").await;
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        let dns = MockDns::start(vec![
            ("rand.example.test".into(), [9, 9, 9, 9]),
            ("a.example.test".into(), [1, 1, 1, 1]),
            ("b.example.test".into(), [2, 2, 2, 2]),
            ("c.example.test".into(), [3, 3, 3, 3]),
        ])
        .await;
        let calls = Arc::new(StdMutex::new(Vec::new()));
        let times = Arc::new(StdMutex::new(Vec::new()));
        let options = DomainBruteOptions {
            words: vec!["a".into(), "b".into(), "c".into()],
            sources: vec!["words".into()],
            status_probe: true,
            max_candidates: 10,
            timeout_ms: 2000,
            rate_per_sec: 40.0, // 25ms per request
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("rand".into()),
            probe: Some(Arc::new(RecordingProber {
                calls: Arc::clone(&calls),
                fail_domain: None,
                times: Arc::clone(&times),
            })),
            auto_add_dictionary: true,
        };
        let result = run_domain_brute(
            "example.test",
            None,
            None,
            store,
            BrowserPolicyConfig { block_private: false, ..Default::default() },
            None,
            options,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(result.probed_count, 3, "{result:?}");
        let t = times.lock().unwrap().clone();
        assert_eq!(t.len(), 3);
        assert!(
            t[2].duration_since(t[0]) >= Duration::from_millis(40),
            "3 probes at 40 req/s must be spaced ~50ms: {:?}",
            t[2].duration_since(t[0])
        );
    }

    #[tokio::test]
    async fn domain_brute_tool_enforces_ownership_writes_assets_and_truncates_list() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("brute-tool-owner").await;
        let dir = TempDir::new("brute-tool");
        let traffic = Arc::new(crate::traffic::TrafficStore::new(crate::traffic::TrafficConfig::default()));
        let pool = Arc::new(BrowserPool::new(
            crate::browser::BrowserManagerConfig {
                policy: BrowserPolicyConfig {
                    block_private: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            traffic,
            dir.path().join("profiles"),
            dir.path().join("screenshots"),
        ));
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        assert!(pool.install_assets_store(Arc::clone(&store)));
        let dns = MockDns::start(vec![
            ("rand.example.test".into(), [9, 9, 9, 9]),
            ("api.example.test".into(), [1, 2, 3, 4]),
            ("dev.example.test".into(), [1, 2, 3, 5]),
        ])
        .await;
        let options = DomainBruteOptions {
            status_probe: false,
            timeout_ms: 2000,
            rate_per_sec: 1000.0,
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("rand".into()),
            ..Default::default()
        };
        let tool = DomainBruteTool::with_pool(Arc::clone(&pool)).with_options(options);
        let ctx = ToolContext {
            caller_id: None,
            session_id: Some("sess-b".into()),
            project_id: Some("proj-b".into()),
            cwd: dir.path().to_path_buf(),
            bash_timeout_ms: 5_000,
            max_result_size_chars: 32_000,
            tool_output_dir: dir.path().join("tool-output"),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        };
        let res = tool
            .call(
                json!({"domain": "example.test", "sources": ["words"], "words": ["api", "dev", "missing"]}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["candidates_generated"], 3, "{v}");
        assert_eq!(v["resolved_count"], 2, "{v}");
        assert_eq!(v["probed_count"], 0, "status_probe=false: {v}");
        assert_eq!(v["discovered_count"], 2, "{v}");
        assert_eq!(v["assets_written"], 2, "{v}");
        assert_eq!(v["discovered"][0]["status"], "dns_only");
        assert_eq!(
            v["discovered"][0]["probe_skipped_reason"], "status_probe_disabled",
            "disabled probe reason recorded: {v}"
        );
        let (assets, total) = store.list(&AssetFilter {
            project_id: Some("proj-b".into()),
            session_id: Some("sess-b".into()),
            limit: 20,
            ..Default::default()
        });
        assert_eq!(total, 2, "{assets:?}");
        assert!(assets.iter().all(|a| a.sources[0].source == AssetSource::DomainBrute));

        // Caller ownership is a hard filter.
        let res = tool
            .call(json!({"domain": "example.test", "project_id": "other"}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error && res.content.contains("outside the caller's project scope"), "{}", res.content);
        let res = tool
            .call(json!({"domain": "example.test", "session_id": "other"}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error && res.content.contains("outside the caller's session scope"), "{}", res.content);
        // Invalid inputs.
        let res = tool
            .call(json!({"domain": "bad domain"}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error && res.content.contains("domain"), "{}", res.content);
        let res = tool
            .call(json!({"domain": "example.test", "sources": ["bogus"]}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error && res.content.contains("invalid brute source"), "{}", res.content);
        let res = tool
            .call(json!({"domain": "example.test", "max_candidates": 0}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
    }

    #[tokio::test]
    async fn domain_brute_tool_explicit_project_loads_project_scope_when_caller_unscoped() {
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("brute-tool-explicit-scope").await;
        let dir = TempDir::new("brute-tool-explicit-scope");
        let session_dir = crate::session::default_session_dir();
        let project = crate::projects::ProjectStore::open(&session_dir)
            .create(&crate::projects::ProjectInput {
                name: "Scoped Brute Project".into(),
                description: None,
                color: None,
                cwd: Some(dir.path().to_string_lossy().into_owned()),
                scope: Some(ScopePolicy {
                    domains: vec!["allowed.test".into()],
                    ..Default::default()
                }),
            })
            .unwrap();
        let traffic = Arc::new(crate::traffic::TrafficStore::new(
            crate::traffic::TrafficConfig::default(),
        ));
        let pool = Arc::new(BrowserPool::new(
            crate::browser::BrowserManagerConfig {
                policy: BrowserPolicyConfig {
                    block_private: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            traffic,
            dir.path().join("profiles"),
            dir.path().join("screenshots"),
        ));
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        assert!(pool.install_assets_store(Arc::clone(&store)));
        let dns = MockDns::start(vec![
            ("rand.example.test".into(), [9, 9, 9, 9]),
            ("api.example.test".into(), [5, 6, 7, 8]),
        ])
        .await;
        let calls = Arc::new(StdMutex::new(Vec::new()));
        let options = DomainBruteOptions {
            status_probe: true,
            max_candidates: 10,
            timeout_ms: 2000,
            rate_per_sec: 1000.0,
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("rand".into()),
            probe: Some(Arc::new(RecordingProber {
                calls: Arc::clone(&calls),
                fail_domain: None,
                times: Arc::new(StdMutex::new(Vec::new())),
            })),
            ..Default::default()
        };
        let tool = DomainBruteTool::with_pool(Arc::clone(&pool)).with_options(options);
        // Caller has no project/session ownership; explicit project_id must still load its scope.
        let ctx = ToolContext {
            caller_id: None,
            session_id: None,
            project_id: None,
            cwd: dir.path().to_path_buf(),
            bash_timeout_ms: 5_000,
            max_result_size_chars: 32_000,
            tool_output_dir: dir.path().join("tool-output"),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        };
        let res = tool
            .call(
                json!({
                    "domain": "example.test",
                    "sources": ["words"],
                    "words": ["api"],
                    "project_id": project.id
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(
            calls.lock().unwrap().is_empty(),
            "out-of-scope candidate must not be probed with the explicit project's scope: {:?}",
            calls.lock().unwrap()
        );
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["probed_count"], 0, "{value}");
        assert_eq!(
            value["discovered"][0]["probe_skipped_reason"], "out_of_scope",
            "{value}"
        );
        let (assets, _) = store.list(&AssetFilter {
            project_id: Some(project.id.clone()),
            limit: 20,
            ..Default::default()
        });
        let sub = assets
            .iter()
            .find(|a| a.kind == AssetKind::Subdomain && a.value == "api.example.test")
            .expect("discovered subdomain written under explicit project");
        assert_eq!(sub.project_id.as_deref(), Some(project.id.as_str()));
        assert_eq!(
            sub.attributes.get("probe_skipped_reason").and_then(Value::as_str),
            Some("out_of_scope")
        );
    }

    #[tokio::test]
    async fn domain_brute_tool_truncates_long_discovered_list_with_asset_query_hint() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("brute-tool-trunc").await;
        let dir = TempDir::new("brute-tool-trunc");
        let traffic = Arc::new(crate::traffic::TrafficStore::new(crate::traffic::TrafficConfig::default()));
        let pool = Arc::new(BrowserPool::new(
            crate::browser::BrowserManagerConfig {
                policy: BrowserPolicyConfig {
                    block_private: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            traffic,
            dir.path().join("profiles"),
            dir.path().join("screenshots"),
        ));
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        assert!(pool.install_assets_store(Arc::clone(&store)));
        // 105 candidates resolving to distinct IPs; wildcard baseline differs.
        let words: Vec<String> = (0..105).map(|i| format!("w{i}")).collect();
        let mut records: Vec<(String, [u8; 4])> = vec![("rand.example.test".into(), [9, 9, 9, 9])];
        for i in 0..105u16 {
            records.push((format!("w{i}.example.test"), [10, 0, (i / 256) as u8, (i % 256) as u8]));
            let _ = &words;
        }
        let dns = MockDns::start(records).await;
        let tool = DomainBruteTool::with_pool(Arc::clone(&pool)).with_options(DomainBruteOptions {
            status_probe: false,
            timeout_ms: 2000,
            rate_per_sec: 100_000.0,
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("rand".into()),
            ..Default::default()
        });
        let ctx = ToolContext {
            caller_id: None,
            session_id: Some("sess-t".into()),
            project_id: None,
            cwd: dir.path().to_path_buf(),
            bash_timeout_ms: 5_000,
            max_result_size_chars: 200_000,
            tool_output_dir: dir.path().join("tool-output"),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        };
        let res = tool
            .call(
                json!({"domain": "example.test", "sources": ["words"], "words": words, "max_candidates": 200}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["discovered_count"], 105, "{v}");
        assert_eq!(v["discovered"].as_array().unwrap().len(), MAX_TOOL_DISCOVERED, "{v}");
        assert_eq!(v["discovered_truncated"], 5, "{v}");
        assert!(
            v["hint"].as_str().unwrap_or("").contains("asset_query"),
            "{v}"
        );
        assert_eq!(v["assets_written"], 105, "{v}");
    }

    struct SlowProber {
        calls: Arc<StdMutex<usize>>,
    }

    #[async_trait]
    impl HttpProber for SlowProber {
        async fn probe(&self, _domain: &str, _ctx: &DomainSourceContext) -> Result<u16, String> {
            *self.calls.lock().unwrap() += 1;
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(200)
        }
    }

    #[tokio::test]
    async fn cancel_aborts_inflight_probe_and_skips_asset_writes() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("brute-cancel-slow").await;
        let dir = TempDir::new("brute-cancel-slow");
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        let dns = MockDns::start(vec![
            ("rand.example.test".into(), [9, 9, 9, 9]),
            ("api.example.test".into(), [5, 6, 7, 8]),
        ])
        .await;
        let flag = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(StdMutex::new(0usize));
        let options = DomainBruteOptions {
            words: vec!["api".into()],
            status_probe: true,
            max_candidates: 20,
            timeout_ms: 5000,
            rate_per_sec: 1000.0,
            dns_resolver: Some(dns.addr),
            wildcard_random_label: Some("rand".into()),
            probe: Some(Arc::new(SlowProber { calls: Arc::clone(&calls) })),
            auto_add_dictionary: false,
            ..Default::default()
        };
        let trigger = Arc::clone(&flag);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            trigger.store(true, Ordering::SeqCst);
        });
        let started = std::time::Instant::now();
        let result = run_domain_brute(
            "example.test",
            Some("p1".into()),
            Some("s1".into()),
            Arc::clone(&store),
            BrowserPolicyConfig { block_private: false, ..Default::default() },
            None,
            options,
            Some(Arc::clone(&flag)),
            None,
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_millis(1500), "cancel should abort slow probe: {elapsed:?}");
        assert!(result.cancelled && !result.ok, "{result:?}");
        assert_eq!(result.assets_written, 0);
        let (_, total) = store.list(&AssetFilter {
            project_id: Some("p1".into()),
            limit: 20,
            ..Default::default()
        });
        assert_eq!(total, 0);
        let _ = dir;
    }
}
