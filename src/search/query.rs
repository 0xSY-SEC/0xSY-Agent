//! Query parsing, domain matching, redirect unwrapping and URL canonicalization.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathFilter {
    pub host: String,
    pub path_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedQuery {
    pub raw: String,
    pub keywords: String,
    pub domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub path_filters: Vec<PathFilter>,
    pub exclude_path_filters: Vec<PathFilter>,
}

/// Normalize a host or domain-ish string: strip scheme, path, quotes, `www.` and trailing dot.
pub(crate) fn normalize_host(input: &str) -> String {
    let mut s = input.trim().trim_matches(|c| c == '"' || c == '\'').trim().to_ascii_lowercase();
    if let Some(idx) = s.find("://") {
        s = s[idx + 3..].to_string();
    }
    let s = s.split('/').next().unwrap_or("").trim();
    let s = if !s.starts_with('[') {
        match s.split_once(':') {
            Some((h, port)) if !h.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => s,
        }
    } else {
        s
    };
    let s = s.strip_prefix("*.").unwrap_or(s);
    let s = s.trim_end_matches('.');
    let s = s.strip_prefix("www.").unwrap_or(s);
    let s = s.trim_end_matches('.');
    s.to_string()
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !item.is_empty() && !list.iter().any(|existing| existing == item) {
        list.push(item.to_string());
    }
}

fn push_filter_unique(list: &mut Vec<PathFilter>, pf: PathFilter) {
    if pf.host.is_empty() || pf.path_prefix.is_empty() {
        return;
    }
    if !list.contains(&pf) {
        list.push(pf);
    }
}

/// Tokenize by whitespace, keeping quoted spans (e.g. `site:"example.com/a b"`) together.
fn tokenize(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for tok in raw.split_whitespace() {
        if cur.is_empty() {
            cur.push_str(tok);
        } else {
            cur.push(' ');
            cur.push_str(tok);
        }
        if cur.matches('"').count() % 2 == 0 {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Split a `site:` target into `(host, Option<path_prefix>)`.
fn split_site_target(target: &str) -> Option<(String, Option<String>)> {
    let t = target.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if t.is_empty() {
        return None;
    }
    let with_scheme = if t.contains("://") { t.to_string() } else { format!("https://{t}") };
    let u = Url::parse(&with_scheme).ok()?;
    let host = normalize_host(u.host_str()?);
    if host.is_empty() {
        return None;
    }
    let raw_path = u.path();
    let trimmed = raw_path.trim_end_matches('/');
    let prefix = if trimmed.is_empty() {
        None
    } else {
        Some(if trimmed.starts_with('/') { trimmed.to_string() } else { format!("/{trimmed}") })
    };
    Some((host, prefix))
}

pub fn parse_query(raw: &str, extra_domains: &[String], extra_exclude: &[String]) -> ParsedQuery {
    let mut keywords: Vec<String> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    let mut exclude_domains: Vec<String> = Vec::new();
    let mut path_filters: Vec<PathFilter> = Vec::new();
    let mut exclude_path_filters: Vec<PathFilter> = Vec::new();

    for token in tokenize(raw) {
        let bytes = token.as_bytes();
        let is_neg = bytes.len() >= 6 && token.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("-site:"));
        let is_pos = !is_neg && bytes.len() >= 5 && token.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("site:"));
        if is_neg {
            let target = &token[6..];
            match split_site_target(target) {
                Some((host, Some(prefix))) => {
                    push_filter_unique(&mut exclude_path_filters, PathFilter { host, path_prefix: prefix });
                }
                Some((host, None)) => push_unique(&mut exclude_domains, &host),
                None if target.trim().trim_matches(|c| c == '"' || c == '\'').trim().is_empty() => {}
                None => keywords.push(token),
            }
        } else if is_pos {
            let target = &token[5..];
            match split_site_target(target) {
                Some((host, path)) => {
                    push_unique(&mut domains, &host);
                    if let Some(path_prefix) = path {
                        push_filter_unique(&mut path_filters, PathFilter { host, path_prefix });
                    }
                }
                None if target.trim().trim_matches(|c| c == '"' || c == '\'').trim().is_empty() => {}
                None => keywords.push(token),
            }
        } else {
            keywords.push(token);
        }
    }

    for d in extra_domains {
        let h = normalize_host(d);
        push_unique(&mut domains, &h);
    }
    for d in extra_exclude {
        let h = normalize_host(d);
        push_unique(&mut exclude_domains, &h);
    }

    ParsedQuery {
        raw: raw.to_string(),
        keywords: keywords.join(" "),
        domains,
        exclude_domains,
        path_filters,
        exclude_path_filters,
    }
}

pub fn normalize_recency(v: &str) -> Option<&'static str> {
    match v.trim().to_ascii_lowercase().as_str() {
        "d" | "day" | "24h" | "1d" => Some("day"),
        "w" | "week" | "7d" | "1w" => Some("week"),
        "m" | "month" | "30d" | "1m" => Some("month"),
        "y" | "year" | "365d" | "1y" => Some("year"),
        _ => None,
    }
}

pub fn recency_days(recency: &str) -> Option<i64> {
    match normalize_recency(recency) {
        Some("day") => Some(1),
        Some("week") => Some(7),
        Some("month") => Some(30),
        Some("year") => Some(365),
        _ => None,
    }
}

pub fn matches_domain(host: &str, domain: &str) -> bool {
    let h = normalize_host(host);
    let d = normalize_host(domain);
    if h.is_empty() || d.is_empty() {
        return false;
    }
    let is_x_root = |s: &str| s == "x.com" || s == "twitter.com";
    let in_x_tree = |s: &str| {
        s == "x.com" || s.ends_with(".x.com") || s == "twitter.com" || s.ends_with(".twitter.com")
    };
    if is_x_root(&d) && in_x_tree(&h) {
        return true;
    }
    if is_x_root(&h) && in_x_tree(&d) {
        return true;
    }
    h == d || h.ends_with(&format!(".{d}"))
}

fn query_param(u: &Url, key: &str) -> Option<String> {
    u.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .filter(|v| !v.trim().is_empty())
}

pub fn unwrap_redirect_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Ok(u) = Url::parse(trimmed) else {
        return raw.to_string();
    };
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    let path = u.path();

    // Google /goto?url=...
    let is_google = host == "google.com"
        || host.ends_with(".google.com")
        || host.starts_with("google.")
        || host.starts_with("www.google.");
    if is_google && path == "/goto" {
        if let Some(target) = query_param(&u, "url") {
            return target;
        }
    }

    // DuckDuckGo /l/?uddg=...
    if (host == "duckduckgo.com" || host.ends_with(".duckduckgo.com"))
        && (path == "/l" || path.starts_with("/l/"))
    {
        if let Some(target) = query_param(&u, "uddg") {
            return target;
        }
    }

    // Bing /ck/a?u=a1<base64url>
    if host.ends_with("bing.com") && (path == "/ck/a" || path.starts_with("/ck/a/")) {
        if let Some(mut encoded) = query_param(&u, "u") {
            if let Some(rest) = encoded.strip_prefix("a1") {
                encoded = rest.to_string();
            }
            let rem = encoded.len() % 4;
            if rem != 0 {
                for _ in 0..(4 - rem) {
                    encoded.push('=');
                }
            }
            if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE.decode(encoded.as_bytes()) {
                if let Ok(decoded) = String::from_utf8(bytes) {
                    if !decoded.trim().is_empty() {
                        return decoded;
                    }
                }
            }
        }
    }

    raw.to_string()
}

pub fn normalize_url_for_dedup(raw: &str) -> String {
    let unwrapped = unwrap_redirect_url(raw);
    let Ok(mut u) = Url::parse(unwrapped.trim()) else {
        return raw.to_string();
    };
    if u.scheme() == "http" {
        let _ = u.set_scheme("https");
    }
    let _ = u.set_username("");
    let _ = u.set_password(None);
    if let Some(host) = u.host_str() {
        let clean = normalize_host(host);
        if !clean.is_empty() {
            let _ = u.set_host(Some(&clean));
        }
    }
    u.set_fragment(None);
    if u.path().len() > 1 {
        let p = u.path().trim_end_matches('/').to_string();
        u.set_path(if p.is_empty() { "/" } else { &p });
    }

    let keep: Vec<(String, String)> = u
        .query_pairs()
        .filter(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            !(kl.starts_with("utm_")
                || matches!(kl.as_str(), "ref" | "fbclid" | "gclid" | "spm" | "nm_src"))
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if keep.is_empty() {
        u.set_query(None);
    } else {
        u.query_pairs_mut()
            .clear()
            .extend_pairs(keep.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    }
    u.to_string()
}

pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    if p.is_empty() {
        return true;
    }
    path == p || path.starts_with(&format!("{p}/"))
}

pub(crate) fn matches_host_path(url: &str, pf: &PathFilter) -> bool {
    let Ok(u) = Url::parse(url) else {
        return false;
    };
    let Some(host) = u.host_str() else {
        return false;
    };
    matches_domain(host, &pf.host) && path_matches_prefix(u.path(), &pf.path_prefix)
}

pub(crate) fn extract_date(s: &str) -> Option<String> {
    let t = s.trim();
    let b = t.as_bytes();
    if b.len() < 10 {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| b[range].iter().all(|c| c.is_ascii_digit());
    if !digits(0..4) || b[4] != b'-' || !digits(5..7) || b[7] != b'-' || !digits(8..10) {
        return None;
    }
    let month: u32 = t[5..7].parse().ok()?;
    let day: u32 = t[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(t[..10].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE;

    #[test]
    fn parses_site_path_and_keywords() {
        let p = parse_query("site:example.com/a/b rust async", &[], &[]);
        assert_eq!(p.domains, vec!["example.com"]);
        assert_eq!(
            p.path_filters,
            vec![PathFilter { host: "example.com".into(), path_prefix: "/a/b".into() }]
        );
        assert_eq!(p.keywords, "rust async");
        assert!(!p.keywords.contains("site:"));
    }

    #[test]
    fn negative_site_path_vs_host_exclusion() {
        let p = parse_query("-site:csdn.net -site:example.com/sub rust", &[], &[]);
        assert_eq!(p.exclude_domains, vec!["csdn.net"]);
        assert_eq!(
            p.exclude_path_filters,
            vec![PathFilter { host: "example.com".into(), path_prefix: "/sub".into() }]
        );
        assert!(p.domains.is_empty());
        assert_eq!(p.keywords, "rust");
    }

    #[test]
    fn quoted_site_and_extra_filters_and_case() {
        let extra = vec!["HTTPS://WWW.Example.com/".to_string(), "foo.org".to_string()];
        let p = parse_query("SITE:\"example.com/a\" -SITE:WWW.Bar.COM. hello", &extra, &["www.baz.com".into()]);
        assert!(p.domains.contains(&"example.com".to_string()));
        assert!(p.domains.contains(&"foo.org".to_string()));
        assert_eq!(p.path_filters.len(), 1);
        assert_eq!(p.path_filters[0].path_prefix, "/a");
        assert_eq!(p.exclude_domains, vec!["bar.com", "baz.com"]);
        assert_eq!(p.keywords, "hello");
    }

    #[test]
    fn domain_matching_including_x_twitter_equivalence() {
        assert!(matches_domain("mobile.x.com", "x.com"));
        assert!(matches_domain("x.com", "twitter.com"));
        assert!(matches_domain("twitter.com", "x.com"));
        assert!(matches_domain("api.twitter.com", "x.com"));
        assert!(matches_domain("www.example.com", "example.com"));
        assert!(matches_domain("sub.example.com.", "WWW.EXAMPLE.COM"));
        assert!(!matches_domain("notexample.com", "example.com"));
        assert!(!matches_domain("example.com.evil.org", "example.com"));
    }

    #[test]
    fn recency_aliases() {
        assert_eq!(normalize_recency(""), None);
        assert_eq!(normalize_recency("24h"), Some("day"));
        assert_eq!(normalize_recency(" W "), Some("week"));
        assert_eq!(normalize_recency("30D"), Some("month"));
        assert_eq!(normalize_recency("1y"), Some("year"));
        assert_eq!(normalize_recency("bogus"), None);
        assert_eq!(recency_days("week"), Some(7));
    }

    #[test]
    fn unwraps_google_ddg_and_bing_redirects() {
        let g = "https://www.google.com/goto?url=https%3A%2F%2Fexample.com%2Fa%3Fx%3D1";
        assert_eq!(unwrap_redirect_url(g), "https://example.com/a?x=1");

        let ddg = "https://duckduckgo.com/l/?uddg=https%3A%2F%2Frust-lang.org%2F&rut=abc";
        assert_eq!(unwrap_redirect_url(ddg), "https://rust-lang.org/");

        let target = "https://x.com/someone/status/1234567890";
        let b64 = URL_SAFE.encode(target.as_bytes());
        let url = format!("https://www.bing.com/ck/a?ptn=3&u=a1{}", b64);
        assert_eq!(unwrap_redirect_url(&url), target);

        // Invalid / missing params stay unchanged.
        let other = "https://example.com/goto?url=https%3A%2F%2Fother.com";
        assert_eq!(unwrap_redirect_url(other), other);
    }

    #[test]
    fn normalizes_urls_for_dedup() {
        let a = "http://www.example.com/a/?utm_source=x&id=1#top";
        let b = "https://example.com/a?id=1";
        assert_eq!(normalize_url_for_dedup(a), normalize_url_for_dedup(b));
        assert_eq!(normalize_url_for_dedup(a), "https://example.com/a?id=1");
        let wrapped = format!(
            "https://www.google.com/goto?url={}",
            url::form_urlencoded::byte_serialize(a.as_bytes()).collect::<String>()
        );
        assert_eq!(normalize_url_for_dedup(&wrapped), "https://example.com/a?id=1");
        assert_eq!(
            normalize_url_for_dedup("https://u:p@example.com/"),
            "https://example.com/"
        );
    }

    #[test]
    fn path_prefix_boundaries() {
        assert!(path_matches_prefix("/a/b", "/a/b"));
        assert!(path_matches_prefix("/a/b/c", "/a/b"));
        assert!(!path_matches_prefix("/a/bc", "/a/b"));
        assert!(path_matches_prefix("/anything", "/"));
    }
}
