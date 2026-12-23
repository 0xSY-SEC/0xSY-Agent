//! URL / origin / path normalization helpers shared by extraction, indexing and HTTP layers.

use std::collections::BTreeSet;
use url::Url;

/// Extract canonical `scheme://host[:port]` origin from an http/https/ws/wss URL string.
///
/// `ws` is normalized to `http` and `wss` to `https` so WebSocket endpoints group with
/// their HTTP counterparts. Default ports (80 for http, 443 for https) are omitted.
pub fn origin_of(url_str: &str) -> Option<String> {
    let u = Url::parse(url_str.trim()).ok()?;
    origin_of_url(&u)
}

/// Origin string from a parsed [`Url`] (`http`, `https`, `ws`, `wss` only).
pub fn origin_of_url(u: &Url) -> Option<String> {
    let scheme = match u.scheme() {
        "http" | "ws" => "http",
        "https" | "wss" => "https",
        _ => return None,
    };
    let host = u.host_str()?.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let mut out = format!("{scheme}://{host}");
    if let Some(port) = u.port() {
        let default_port = if scheme == "https" { 443 } else { 80 };
        if port != default_port {
            out.push_str(&format!(":{port}"));
        }
    }
    Some(out)
}

/// Lowercase hostname (no port, IPv6 brackets preserved) from an origin or URL string.
pub fn host_of(origin_or_url: &str) -> String {
    let s = origin_or_url.trim();
    if let Ok(u) = Url::parse(s)
        && let Some(h) = u.host_str()
    {
        return h.to_ascii_lowercase();
    }
    let no_scheme = s.split_once("://").map(|(_, r)| r).unwrap_or(s);
    let authority = no_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return format!("[{}]", rest[..end].to_ascii_lowercase());
        }
    }
    authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Normalize a raw path (or path+query fragment) into a readable path string without `?` or `#`.
///
/// Preserves non-ASCII characters (readable Chinese labels) and `{param}` template tokens.
pub fn normalize_path(raw_path: &str) -> String {
    let s = raw_path.trim();
    let no_frag = s.split('#').next().unwrap_or("");
    let no_query = no_frag.split('?').next().unwrap_or("");
    let t = no_query.trim();
    if t.is_empty() {
        return "/".to_string();
    }
    if t.starts_with('/') {
        t.to_string()
    } else {
        format!("/{t}")
    }
}

/// Extract query parameter names from a URL or path+query string (deduplicated, sorted, max 30).
pub fn query_keys_of(raw: &str) -> Vec<String> {
    let Some(q_pos) = raw.find('?') else {
        return Vec::new();
    };
    let after = &raw[q_pos + 1..];
    let query = after.split('#').next().unwrap_or("");
    if query.is_empty() {
        return Vec::new();
    }
    let mut set = BTreeSet::new();
    for (k, _) in url::form_urlencoded::parse(query.as_bytes()) {
        let key = k.trim();
        if !key.is_empty() {
            set.insert(key.to_string());
            if set.len() >= 30 {
                break;
            }
        }
    }
    set.into_iter().take(30).collect()
}

/// Extract the readable path portion of a full URL string (after authority, before `?`/`#`).
pub fn path_from_full_url(clean_url: &str) -> String {
    if let Some(scheme_pos) = clean_url.find("://") {
        let after = &clean_url[scheme_pos + 3..];
        let tail_pos = after.find(['/', '?', '#']);
        match tail_pos {
            Some(p) if after.as_bytes()[p] == b'/' => return normalize_path(&after[p..]),
            _ => return "/".to_string(),
        }
    }
    normalize_path(clean_url)
}

/// Filename of a script URL: last path segment, falling back to host or `script`.
pub fn script_filename(script_url: &str) -> String {
    if let Ok(u) = Url::parse(script_url) {
        if let Some(last) = u.path_segments().into_iter().flatten().filter(|s| !s.is_empty()).next_back()
        {
            return last.to_string();
        }
        if let Some(h) = u.host_str() {
            return h.to_string();
        }
    }
    let no_q = script_url.split(['?', '#']).next().unwrap_or(script_url);
    if let Some(last) = no_q.rsplit('/').next().filter(|s| !s.is_empty()) {
        if last != no_q || !no_q.contains("://") {
            return last.to_string();
        }
    }
    let h = host_of(script_url);
    if !h.is_empty() { h } else { "script".to_string() }
}

/// Re-export traffic module's script detection helpers for callers inside sitemap.
pub use crate::traffic::{is_script_mime, is_script_resource};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_and_host_helpers() {
        assert_eq!(origin_of("https://Target.COM:443/a?b=1"), Some("https://target.com".into()));
        assert_eq!(origin_of("http://example.com:80/x"), Some("http://example.com".into()));
        assert_eq!(origin_of("https://example.com:8443/x"), Some("https://example.com:8443".into()));
        assert_eq!(origin_of("ws://ws.test:8080/chat"), Some("http://ws.test:8080".into()));
        assert_eq!(origin_of("wss://ws.test/chat"), Some("https://ws.test".into()));
        assert_eq!(origin_of("file:///etc/passwd"), None);
        assert_eq!(origin_of("javascript:alert(1)"), None);
        assert_eq!(origin_of("http://[::1]:8080/x"), Some("http://[::1]:8080".into()));
        assert_eq!(host_of("https://sub.target.com:8443/a"), "sub.target.com");
        assert_eq!(host_of("http://[::1]:8080/x"), "[::1]");
    }

    #[test]
    fn path_query_and_filename_helpers() {
        assert_eq!(normalize_path(" /a/b?x=1#top "), "/a/b");
        assert_eq!(normalize_path("api/user?id=3"), "/api/user");
        assert_eq!(normalize_path(""), "/");
        assert_eq!(normalize_path("/api/v1/{param}"), "/api/v1/{param}");
        assert_eq!(query_keys_of("https://a.test/x?b=2&a=1&b=3&empty=&%E4%B8%AD=9"), vec!["a", "b", "empty", "中"]);
        assert!(query_keys_of("https://a.test/x").is_empty());
        assert_eq!(path_from_full_url("https://a.test/api/x?q=1#h"), "/api/x");
        assert_eq!(path_from_full_url("https://a.test"), "/");
        assert_eq!(script_filename("https://a.test/static/js/app.8f21.js?v=2"), "app.8f21.js");
        assert_eq!(script_filename("https://a.test/"), "a.test");
    }
}
