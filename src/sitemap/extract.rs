//! Lightweight static URL / API path extractor for JavaScript bundles.
//!
//! Pure-Rust hand-written literal scanner (plus `regex` for small call-site method windows):
//! - Scans single (`'`), double (`"`) and template (`` ` ``) string literals, skipping `//` and
//!   `/* */` comments and regex literals (`/.../flags`).
//! - Template `${expr}` holes are replaced with the `{param}` token; simple identifier holes
//!   (`${userId}`) contribute `param_hints`, complex expressions (`${a.b.c}`) do not.
//! - Call-site method inference looks in the 40 chars before and 60 chars after each literal.
//! - Positions are UTF-8 safe: `line` is 1-based, `column` is 1-based byte column on that line,
//!   `offset` is the byte offset of the literal's opening quote, `snippet` <= 240 chars.

use crate::sitemap::normalize::{normalize_path, origin_of, path_from_full_url, query_keys_of};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::OnceLock;
use url::Url;

/// One URL path candidate extracted from a JS string/template literal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractedEndpoint {
    pub path: String,
    pub resolved_origin: String,
    pub resolved_url: String,
    pub query_keys: Vec<String>,
    pub raw_sample: String,
    pub param_hints: Vec<String>,
    pub inferred_method: Option<String>,
    pub confidence: String,
    pub asset: bool,
    pub line: usize,
    pub column: usize,
    pub offset: usize,
    pub snippet: String,
    /// Semantic endpoint tag (`list|get|add|update|delete|export|upload|auth|other`).
    #[serde(default)]
    pub category_tag: String,
    /// True when the endpoint was derived by prepending a baseURL to a relative path.
    #[serde(default)]
    pub base_inferred: bool,
}

const ASSET_SUFFIXES: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".woff", ".woff2", ".ttf",
    ".otf", ".eot", ".css", ".map", ".mp4", ".webm", ".mp3", ".wav", ".pdf", ".zip", ".gz",
];

const PUBLIC_CDNS: &[&str] = &[
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "ajax.googleapis.com",
    "code.jquery.com",
    "cdn.bootcdn.net",
    "cdn.staticfile.org",
    "lib.baomitu.com",
    "esm.sh",
];

/// Whether `script_host` is a known public CDN host (or a subdomain of one).
pub fn is_public_cdn_host(script_host: &str) -> bool {
    let h = script_host.to_ascii_lowercase();
    PUBLIC_CDNS
        .iter()
        .any(|cdn| h == *cdn || h.strip_suffix(cdn).is_some_and(|p| p.ends_with('.')))
}

/// Third-party determination: public CDN host, or host not equal to / subdomain of the site host.
pub fn is_third_party_script(script_url: &str, site_origin: &str) -> bool {
    let script_host = Url::parse(script_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    let site_host = crate::sitemap::normalize::host_of(site_origin);
    if script_host.is_empty() || site_host.is_empty() {
        return false;
    }
    let same_site_host = script_host == site_host
        || script_host
            .strip_suffix(site_host.as_str())
            .is_some_and(|prefix| prefix.ends_with('.'));
    if same_site_host {
        return false;
    }
    let _ = is_public_cdn_host(&script_host);
    true
}

/// True when host is a known public CDN (exposed for detail tests / diagnostics).
pub fn is_known_cdn(script_url: &str) -> bool {
    Url::parse(script_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|h| is_public_cdn_host(&h))
}

pub(crate) fn is_simple_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else { return false };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn floor_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Advance past a backslash escape at byte `i` (which points at `\\`): skip the backslash
/// plus the next whole UTF-8 character, so `\` followed by a multi-byte character (e.g. a
/// full-width space U+3000 in a real bundle) never leaves the cursor inside a character.
pub(crate) fn skip_escape(src: &str, i: usize) -> usize {
    let len = src.len();
    let next = i + 1;
    if next >= len {
        return len;
    }
    let ch_len = src[next..].chars().next().map(char::len_utf8).unwrap_or(1);
    (next + ch_len).min(len)
}

fn push_unescape(src: &str, i: &mut usize, out: &mut String) {
    let b = src.as_bytes();
    let len = b.len();
    if *i + 1 >= len {
        *i = len;
        return;
    }
    let esc = b[*i + 1];
    match esc {
        b'n' => {
            out.push('\n');
            *i += 2;
        }
        b't' => {
            out.push('\t');
            *i += 2;
        }
        b'r' => {
            out.push('\r');
            *i += 2;
        }
        b'b' => {
            out.push('\u{0008}');
            *i += 2;
        }
        b'f' => {
            out.push('\u{000c}');
            *i += 2;
        }
        b'/' | b'\\' | b'\'' | b'"' | b'`' => {
            out.push(esc as char);
            *i += 2;
        }
        b'u' if *i + 5 < len => {
            if let Ok(hex) = std::str::from_utf8(&b[*i + 2..*i + 6])
                && let Ok(code) = u32::from_str_radix(hex, 16)
                && let Some(ch) = char::from_u32(code)
            {
                out.push(ch);
                *i += 6;
                return;
            }
            out.push('u');
            *i += 2;
        }
        _ => {
            let ch = src[*i + 1..].chars().next().unwrap_or('\\');
            out.push(ch);
            *i += 1 + ch.len_utf8();
        }
    }
}

/// Decode escapes in a plain quoted string body (between quotes).
pub(crate) fn decode_plain_inner(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw.as_bytes()[i] == b'\\' {
            push_unescape(raw, &mut i, &mut out);
        } else {
            let ch = raw[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Find closing brace for `${` at `open_brace` (byte index of `{`); depth limit 5.
pub(crate) fn find_matching_brace(src: &str, open_brace: usize, depth_guard: usize) -> Option<usize> {
    if depth_guard > 5 {
        return None;
    }
    let b = src.as_bytes();
    let len = b.len();
    let mut depth = 1usize;
    let mut i = open_brace + 1;
    while i < len {
        match b[i] {
            b'\\' => {
                i = skip_escape(src, i);
            }
            b'\'' | b'"' => {
                let quote = b[i];
                i += 1;
                while i < len {
                    if b[i] == b'\\' {
                        i = skip_escape(src, i);
                    } else if b[i] == quote {
                        i += 1;
                        break;
                    } else if b[i] == b'\n' && quote != b'`' {
                        i += 1;
                        break;
                    } else if b[i] < 0x80 {
                        i += 1;
                    } else {
                        let ch = src[i..].chars().next()?;
                        i += ch.len_utf8();
                    }
                }
            }
            b'`' => {
                let (end, _, _) = scan_template(src, i, depth_guard + 1);
                i = end;
            }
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
            b'{' => {
                depth += 1;
                if depth > 5 {
                    return None;
                }
                i += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
                i += 1;
            }
            _ => {
                // Fast path for ordinary ASCII bytes; only decode UTF-8 for multi-byte chars.
                if b[i] < 0x80 {
                    i += 1;
                } else {
                    let ch = src[i..].chars().next()?;
                    i += ch.len_utf8();
                }
            }
        }
    }
    None
}

/// Scan a template literal starting at `start` (byte index of opening backtick).
/// Returns `(byte_index_after_closing_backtick, substituted_text, param_hints)`.
fn scan_template(src: &str, start: usize, depth_guard: usize) -> (usize, String, Vec<String>) {
    let b = src.as_bytes();
    let len = b.len();
    let mut out = String::new();
    let mut hints = BTreeSet::new();
    let mut i = start + 1;
    if depth_guard > 5 {
        return (len, out, Vec::new());
    }
    while i < len {
        match b[i] {
            b'\\' => push_unescape(src, &mut i, &mut out),
            b'`' => return (i + 1, out, hints.into_iter().collect()),
            b'$' if i + 1 < len && b[i + 1] == b'{' => {
                if let Some(close) = find_matching_brace(src, i + 1, depth_guard) {
                    let expr = src[i + 2..close].trim();
                    if is_simple_ident(expr) {
                        hints.insert(expr.to_string());
                    }
                    out.push_str("{param}");
                    i = close + 1;
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            _ => {
                if b[i] < 0x80 {
                    out.push(b[i] as char);
                    i += 1;
                } else {
                    let ch = src[i..].chars().next().unwrap_or(' ');
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
    }
    (len, out, hints.into_iter().collect())
}

/// Whether a `/` at `slash_pos` plausibly starts a JS regex literal (rather than division).
fn regex_allowed_before(src: &str, slash_pos: usize) -> bool {
    let before = &src[..slash_pos];
    let trimmed = before.trim_end();
    if trimmed.is_empty() {
        return true;
    }
    let last_byte = trimmed.as_bytes()[trimmed.len() - 1];
    if b"([{:;,=!?&|+-*%<>~^".contains(&last_byte) {
        return true;
    }
    if last_byte.is_ascii_alphanumeric() || last_byte == b'_' || last_byte == b'$' {
        let word_start = trimmed
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
            .last()
            .map(|(idx, _)| idx)
            .unwrap_or(trimmed.len());
        let word = &trimmed[word_start..];
        return matches!(
            word,
            "return" | "typeof" | "case" | "in" | "of" | "void" | "delete" | "instanceof" | "new" | "yield" | "await"
        );
    }
    false
}

/// Try to skip a regex literal starting at `slash_pos` (byte of `/`). Returns end index after flags.
fn skip_regex_literal(src: &str, slash_pos: usize) -> Option<usize> {
    if !regex_allowed_before(src, slash_pos) {
        return None;
    }
    let b = src.as_bytes();
    let len = b.len();
    // JS regex literals are short. Bounding the scan prevents an O(n^2) blow-up on
    // single-line minified bundles where a misclassified `/` division would otherwise scan
    // to the end of the file looking for a closing delimiter.
    const MAX_REGEX_SCAN: usize = 4096;
    let scan_end = slash_pos.saturating_add(MAX_REGEX_SCAN).min(len);
    let mut i = slash_pos + 1;
    let mut in_class = false;
    let mut first = true;
    while i < scan_end {
        match b[i] {
            b'\\' => {
                i = skip_escape(src, i);
                first = false;
            }
            b'\n' | b'\r' => return None,
            b'[' => {
                in_class = true;
                i += 1;
                first = false;
            }
            b']' => {
                in_class = false;
                i += 1;
                first = false;
            }
            b'/' if !in_class && !first => {
                i += 1;
                while i < len && b[i].is_ascii_alphabetic() {
                    i += 1;
                }
                return Some(i);
            }
            _ => {
                if b[i] < 0x80 {
                    i += 1;
                } else {
                    let ch = src[i..].chars().next()?;
                    i += ch.len_utf8();
                }
                first = false;
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub(crate) struct ScannedLiteral {
    pub inner_raw: String,
    pub text: String,
    pub hints: Vec<String>,
    pub had_interp: bool,
    pub start: usize,
    pub end: usize,
    /// Opening quote byte: `'`, `"` or `` ` ``.
    pub quote: u8,
}

pub(crate) fn scan_literals(src: &str) -> Vec<ScannedLiteral> {
    let b = src.as_bytes();
    let len = b.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < len {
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
            b'/' => {
                if let Some(end) = skip_regex_literal(src, i) {
                    i = end;
                } else {
                    i += 1;
                }
            }
            b'\'' | b'"' => {
                let quote = b[i];
                let start = i;
                i += 1;
                let mut closed = false;
                while i < len {
                    if b[i] == b'\\' {
                        i = skip_escape(src, i);
                    } else if b[i] == quote {
                        closed = true;
                        break;
                    } else if b[i] == b'\n' || b[i] == b'\r' {
                        break;
                    } else if b[i] < 0x80 {
                        i += 1;
                    } else {
                        let ch = src[i..].chars().next().unwrap_or(' ');
                        i += ch.len_utf8();
                    }
                }
                if closed {
                    let end = i + 1;
                    let inner_raw = &src[start + 1..i];
                    let text = decode_plain_inner(inner_raw);
                    out.push(ScannedLiteral {
                        inner_raw: inner_raw.to_string(),
                        text,
                        hints: Vec::new(),
                        had_interp: false,
                        start,
                        end,
                        quote,
                    });
                    i = end;
                } else {
                    i = start + 1;
                }
            }
            b'`' => {
                let start = i;
                let (end, text, hints) = scan_template(src, i, 0);
                let inner_raw = if end > start + 1 && end <= len && b[end - 1] == b'`' {
                    &src[start + 1..end - 1]
                } else {
                    &src[start + 1..end]
                };
                let had_interp = inner_raw.contains("${");
                out.push(ScannedLiteral {
                    inner_raw: inner_raw.to_string(),
                    text,
                    hints,
                    had_interp,
                    start,
                    end,
                    quote: b'`',
                });
                i = end.max(start + 1);
            }
            _ => {
                if b[i] < 0x80 {
                    i += 1;
                } else {
                    let ch = src[i..].chars().next().unwrap_or(' ');
                    i += ch.len_utf8();
                }
            }
        }
    }
    out
}

fn cut_url_tail(s: &str) -> &str {
    let mut end = s.len();
    for (idx, ch) in s.char_indices() {
        if ch.is_whitespace() || matches!(ch, '<' | '>' | '"' | '\'' | '`') {
            end = idx;
            break;
        }
    }
    s[..end].trim_end_matches(['.', ',', ';'])
}

fn asset_for_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    ASSET_SUFFIXES.iter().any(|suf| p.ends_with(suf))
}

fn before_method(before: &str) -> Option<&'static str> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?:axios\.)?(get|post|put|delete|patch)\s*\(\s*$").expect("method regex")
    });
    let lower = before.to_ascii_lowercase();
    let trimmed = lower.trim_end();
    // Also support bare `fetch(` or `.get(` / `.post(` calls without axios prefix.
    static FETCH_RE: OnceLock<Regex> = OnceLock::new();
    let fetch_re = FETCH_RE.get_or_init(|| Regex::new(r"(?:^|[^\w$])(fetch|\.get|\.post|\.put|\.delete|\.patch|get|post|put|delete|patch)\s*\(\s*$").expect("fetch re"));
    if let Some(c) = re.captures(trimmed).and_then(|c| c.get(1)) {
        let m = match c.as_str() {
            "get" => "GET",
            "post" => "POST",
            "put" => "PUT",
            "delete" => "DELETE",
            "patch" => "PATCH",
            _ => return None,
        };
        // Only accept bare `get(` / `.get(` via explicit before-window suffix check below too.
        if trimmed.ends_with(&format!("axios.{}(", c.as_str())) || trimmed.ends_with(&format!(".{}(", c.as_str())) {
            return Some(m);
        }
    }
    if let Some(c) = fetch_re.captures(trimmed).and_then(|c| c.get(1)) {
        let name = c.as_str().trim_start_matches('.');
        let is_method_call = before.trim_end().ends_with('(')
            && (name == "fetch" || before.trim_end().contains('.'));
        if name == "fetch" {
            return Some("GET");
        }
        if is_method_call {
            return match name {
                "get" => Some("GET"),
                "post" => Some("POST"),
                "put" => Some("PUT"),
                "delete" => Some("DELETE"),
                "patch" => Some("PATCH"),
                _ => None,
            };
        }
    }
    None
}

pub(crate) fn infer_callsite(src: &str, lit_start: usize, lit_end: usize) -> (Option<String>, bool) {
    static METHOD_OBJ_RE: OnceLock<Regex> = OnceLock::new();
    let method_re = METHOD_OBJ_RE.get_or_init(|| {
        Regex::new(r#"method\s*:\s*["']([A-Za-z]+)["']"#).expect("method object regex")
    });
    let b_start = floor_boundary(src, lit_start.saturating_sub(40));
    let before = &src[b_start..lit_start];
    let after_end = {
        let mut e = (lit_end + 60).min(src.len());
        while e > lit_end && !src.is_char_boundary(e) {
            e -= 1;
        }
        e
    };
    let after = &src[lit_end..after_end];

    let after_method_match = method_re.captures(after).and_then(|c| {
        let whole = c.get(0)?;
        let prefix = &after[..whole.start()];
        // Only treat `method:` as belonging to this literal when it still lies inside the
        // same call's argument/options region (not after `);` or inside a later statement).
        let trimmed_p = prefix.trim_start();
        let clean_region = !prefix.contains(';')
            && !trimmed_p.starts_with(')')
            && !prefix.contains("fetch(")
            && !prefix.contains("axios.")
            && !prefix.contains("const ")
            && !prefix.contains("let ")
            && !prefix.contains("var ");
        if clean_region { c.get(1) } else { None }
    });
    if let Some(c) = after_method_match {
        let m = c.as_str().to_ascii_uppercase();
        let valid = matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS");
        if valid {
            return (Some(m), true);
        }
    }
    if let Some(m) = before_method(before) {
        return (Some(m.to_string()), true);
    }
    (None, false)
}

/// Redact secret-looking values from JS code snippets / raw samples before they are stored
/// in the site map, returned by `site_map`, or persisted in snapshot JSON.
///
/// Covers quoted/unquoted assignments to common secret keys (`api_key`, `token`, `secret`,
/// `password`, `authorization`, `cookie`, `session_*`, ...), `Bearer`/`Basic` credentials,
/// JWTs, common token prefixes (OpenAI/GitHub/AWS/Slack) and PEM private-key headers.
pub fn redact_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    static PEM_RE: OnceLock<Regex> = OnceLock::new();
    static AUTH_SCHEME_RE: OnceLock<Regex> = OnceLock::new();
    static ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
    static JWT_RE: OnceLock<Regex> = OnceLock::new();
    static PREFIX_RE: OnceLock<Regex> = OnceLock::new();

    let mut out = input.to_string();
    let pem = PEM_RE.get_or_init(|| {
        Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").expect("pem regex")
    });
    out = pem.replace_all(&out, "[REDACTED PRIVATE KEY]").into_owned();

    let auth_scheme = AUTH_SCHEME_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}").expect("auth scheme regex")
    });
    out = auth_scheme.replace_all(&out, "$1 [REDACTED]").into_owned();

    let assign = ASSIGN_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|password|passwd|passphrase|pwd|secret|token|credential|authorization|cookie|session[_-]?(?:id|key|token))["']?\s*[:=]\s*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|`([^`\r\n]*)`|([A-Za-z0-9._~+/=-]+))"#,
        )
        .expect("secret assignment regex")
    });
    out = assign
        .replace_all(&out, |caps: &regex::Captures<'_>| {
            let prefix = &caps[1];
            if caps.get(2).is_some() {
                format!("{prefix}\"[REDACTED]\"")
            } else if caps.get(3).is_some() {
                format!("{prefix}'[REDACTED]'")
            } else if caps.get(4).is_some() {
                format!("{prefix}`[REDACTED]`")
            } else {
                format!("{prefix}[REDACTED]")
            }
        })
        .into_owned();

    let jwt = JWT_RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
            .expect("jwt regex")
    });
    out = jwt.replace_all(&out, "[REDACTED]").into_owned();

    let prefix = PREFIX_RE.get_or_init(|| {
        Regex::new(
            r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{8,})\b",
        )
        .expect("token prefix regex")
    });
    out = prefix.replace_all(&out, "[REDACTED]").into_owned();
    out
}

pub(crate) fn make_snippet(src: &str, start: usize, end: usize) -> String {
    let s = floor_boundary(src, start.min(src.len()));
    let e = floor_boundary(src, end.min(src.len())).max(s);
    let left_start = {
        let mut count = 0usize;
        let mut idx = s;
        while idx > 0 && count < 105 {
            idx -= 1;
            while idx > 0 && !src.is_char_boundary(idx) {
                idx -= 1;
            }
            count += 1;
        }
        idx
    };
    let right_end = {
        let mut count = 0usize;
        let mut idx = e;
        while idx < src.len() && count < 105 {
            let ch = src[idx..].chars().next().unwrap_or(' ');
            idx += ch.len_utf8();
            count += 1;
        }
        idx
    };
    src[left_start..right_end].chars().take(240).collect()
}

pub(crate) struct Classified {
    pub resolved_origin: String,
    pub path: String,
    pub query_keys: Vec<String>,
}

/// XML namespace / spec / schema hosts that appear in vendor bundles as URL strings but are
/// never real API endpoints.
fn is_noise_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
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

pub(crate) fn classify_candidate(t: &str, default_origin: &str, had_interp: bool) -> Option<Classified> {
    if t.is_empty() {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("ws://") || lower.starts_with("wss://") {
        let clean = cut_url_tail(t);
        let u = Url::parse(clean).ok()?;
        if u.host_str().is_none_or(str::is_empty) {
            return None;
        }
        let origin = origin_of(clean)?;
        if is_noise_host(&crate::sitemap::normalize::host_of(&origin)) {
            return None;
        }
        let path = path_from_full_url(clean);
        let query_keys = query_keys_of(clean);
        // A bare root URL mentioned in JS (e.g. internal default-config hosts) is noise;
        // real root navigations are captured from traffic as Document requests.
        if path == "/" && query_keys.is_empty() {
            return None;
        }
        return Some(Classified { resolved_origin: origin, path, query_keys });
    }
    if let Some(rest) = t.strip_prefix("//") {
        if rest.is_empty() || rest.starts_with('/') {
            return None;
        }
        let clean = cut_url_tail(t);
        let after_slashes = &clean[2..];
        if after_slashes.starts_with(['{', '}']) {
            return None;
        }
        let auth_end = after_slashes.find(['/', '?', '#']).unwrap_or(after_slashes.len());
        let authority = &after_slashes[..auth_end];
        if authority.is_empty()
            || !authority
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
        {
            return None;
        }
        let full = format!("https:{clean}");
        let u = Url::parse(&full).ok()?;
        if u.host_str().is_none_or(str::is_empty) {
            return None;
        }
        let origin = origin_of(&full)?;
        if is_noise_host(&crate::sitemap::normalize::host_of(&origin)) {
            return None;
        }
        let path = normalize_path(&after_slashes[auth_end..]);
        let query_keys = query_keys_of(&full);
        if path == "/" && query_keys.is_empty() {
            return None;
        }
        return Some(Classified { resolved_origin: origin, path, query_keys });
    }
    if !t.starts_with('/') {
        return None;
    }
    let char_len = t.chars().count();
    if !(2..=200).contains(&char_len) {
        return None;
    }
    let path = normalize_path(t);
    if path.len() < 2 {
        return None;
    }
    // Zip/xlsx internal entry names, glob/regex residual fragments, PDF array fragments and
    // dot-segments are not URLs.
    if path.contains('!')
        || path.contains('*')
        || path.contains('=')
        || path.contains('[')
        || path.contains(']')
        || path == "/."
        || path == "/.."
    {
        return None;
    }
    for c in path.chars() {
        if c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\') {
            return None;
        }
    }
    let without_templates: String = if had_interp {
        path.replace("{param}", "")
    } else {
        path.clone()
    };
    if without_templates.contains('{') || without_templates.contains('}') {
        return None;
    }
    let pl = path.to_ascii_lowercase();
    if pl.contains("=>")
        || pl.contains(".*")
        || pl.contains("function")
        || pl.contains("classname")
        || pl.contains("var(")
        || pl.contains("px;")
        || pl.contains("rgba(")
        || pl.contains("translate")
    {
        return None;
    }
    // Strip query-only spaces check: path has already been validated without `?query`.
    let query_keys = query_keys_of(t);
    Some(Classified {
        resolved_origin: default_origin.to_string(),
        path,
        query_keys,
    })
}

/// Extract `//# sourceMappingURL=...` or `//@ sourceMappingURL=...` from the tail of a bundle.
pub fn extract_sourcemap(source: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"sourceMappingURL=([^\s]+)").expect("sourcemap regex"));
    let start = floor_boundary(source, source.len().saturating_sub(500));
    let tail = &source[start..];
    re.captures_iter(tail)
        .last()
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim_end_matches("*/").trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Extract distinct path candidates and optional sourcemap URL from JS source.
///
/// `default_origin` is the owning website origin used for relative `/api/...` paths.
/// Results are deduplicated by `(resolved_origin, path, line)`.
pub fn extract(source: &str, default_origin: &str) -> (Vec<ExtractedEndpoint>, Option<String>) {
    let sourcemap = extract_sourcemap(source);
    let literals = scan_literals(source);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    // Literals arrive in ascending byte order: advance line tracking incrementally instead of
    // rescanning `source[..lit.start]` for every candidate (which is O(n^2) on huge bundles).
    let src_bytes = source.as_bytes();
    let mut line = 1usize;
    let mut line_start = 0usize;
    let mut scanned = 0usize;
    for lit in literals {
        if lit.start >= scanned {
            for (off, &byte) in src_bytes[scanned..lit.start].iter().enumerate() {
                if byte == b'\n' {
                    line += 1;
                    line_start = scanned + off + 1;
                }
            }
            scanned = lit.start;
        }
        let t = lit.text.trim();
        let Some(c) = classify_candidate(t, default_origin, lit.had_interp) else {
            continue;
        };
        if !seen.insert((c.resolved_origin.clone(), c.path.clone(), lit.start)) {
            continue;
        }
        // Avoid near-identical duplicates from same literal already deduped by offset; merge
        // identical (origin, path) entries into first occurrence below via store-side merge.
        let (inferred_method, is_callsite) = infer_callsite(source, lit.start, lit.end);
        let column = lit.start.saturating_sub(line_start) + 1;
        let snippet: String = redact_text(&make_snippet(source, lit.start, lit.end))
            .chars()
            .take(240)
            .collect();
        let raw_sample: String = redact_text(&lit.inner_raw).chars().take(160).collect();
        let resolved_url = format!("{}{}", c.resolved_origin, c.path);
        // Single-segment PascalCase strings (`"/AcroForm"`, `"/FontDescriptor"`, PDF dictionary
        // keys baked into vendor bundles) are not callsite-confirmed API paths: classify them
        // as hidden-by-default `asset` entries instead of polluting the endpoint list.
        let single_segment = c.path.strip_prefix('/').unwrap_or(&c.path);
        let single_pascal = !single_segment.contains('/')
            && single_segment.chars().next().is_some_and(|ch| ch.is_ascii_uppercase())
            && single_segment
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        let asset = asset_for_path(&c.path) || (single_pascal && !is_callsite);
        let category_tag =
            crate::jsintel::eval::category_tag(&c.path, inferred_method.as_deref()).to_string();
        out.push(ExtractedEndpoint {
            path: c.path,
            resolved_origin: c.resolved_origin,
            resolved_url,
            query_keys: c.query_keys,
            raw_sample,
            param_hints: lit.hints.into_iter().take(10).collect(),
            inferred_method,
            confidence: if is_callsite { "callsite".to_string() } else { "string".to_string() },
            asset,
            line,
            column,
            offset: lit.start,
            snippet,
            category_tag,
            base_inferred: false,
        });
    }
    (out, sourcemap)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(src: &str) -> Vec<ExtractedEndpoint> {
        extract(src, "https://target.com").0
    }

    fn find<'a>(list: &'a [ExtractedEndpoint], path: &str) -> &'a ExtractedEndpoint {
        list.iter().find(|e| e.path == path).unwrap_or_else(|| panic!("missing path {path} in {list:#?}"))
    }

    #[test]
    fn basic_fetch_and_axios_methods() {
        let src = r#"
fetch('/api/v1/users');
fetch("/api/order", { method: "POST", body: "{}" });
axios.post('/api/login', data);
axios.get("/api/me");
http.delete('/api/item/1');
client.put('/api/update');
api.patch('/api/patch');
const plain = "/api/plain";
"#;
        let list = ex(src);
        assert_eq!(find(&list, "/api/v1/users").inferred_method.as_deref(), Some("GET"));
        assert_eq!(find(&list, "/api/v1/users").confidence, "callsite");
        assert_eq!(find(&list, "/api/order").inferred_method.as_deref(), Some("POST"));
        assert_eq!(find(&list, "/api/login").inferred_method.as_deref(), Some("POST"));
        assert_eq!(find(&list, "/api/me").inferred_method.as_deref(), Some("GET"));
        assert_eq!(find(&list, "/api/item/1").inferred_method.as_deref(), Some("DELETE"));
        assert_eq!(find(&list, "/api/update").inferred_method.as_deref(), Some("PUT"));
        assert_eq!(find(&list, "/api/patch").inferred_method.as_deref(), Some("PATCH"));
        let p = find(&list, "/api/plain");
        assert_eq!(p.confidence, "string");
        assert_eq!(p.inferred_method, None);
        assert_eq!(p.resolved_origin, "https://target.com");
        assert_eq!(p.resolved_url, "https://target.com/api/plain");
        // fetch method overridden by method: "post" case-insensitive
        let list2 = ex(r#"fetch('/api/lower', { method: 'post' })"#);
        assert_eq!(find(&list2, "/api/lower").inferred_method.as_deref(), Some("POST"));
    }

    #[test]
    fn template_literals_and_param_hints() {
        let src = r#"
fetch(`/api/v1/user/${userId}/profile`);
const u2 = `/api/orders/${order.id}/items/${itemId}`;
fetch(`${BASE}/api/skip-root/${a + b}`);
"#;
        let list = ex(src);
        let e1 = find(&list, "/api/v1/user/{param}/profile");
        assert_eq!(e1.param_hints, vec!["userId".to_string()]);
        assert!(e1.raw_sample.contains("${userId}"), "{}", e1.raw_sample);
        assert!(!e1.path.contains("userId"));
        let e2 = find(&list, "/api/orders/{param}/items/{param}");
        assert_eq!(e2.param_hints, vec!["itemId".to_string()], "a.b complex expr gives no hint");
        // `${BASE}/api/...` becomes `{param}/api/...` which does not start with `/` -> not a path candidate.
        assert!(!list.iter().any(|e| e.path.contains("skip-root")));
    }

    #[test]
    fn full_urls_protocol_relative_and_ws() {
        let list = ex(r#"
const a = "https://api.other.com/v1/search?q=test&limit=10#frag";
const b = "//cdn.other.com/api/v2/ping?x=1";
const c = "wss://ws.example.com/socket?token=abc";
const d = "ws://ws2.example.com/live";
"#);
        let a = find(&list, "/v1/search");
        assert_eq!(a.resolved_origin, "https://api.other.com");
        assert_eq!(a.resolved_url, "https://api.other.com/v1/search");
        assert_eq!(a.query_keys, vec!["limit".to_string(), "q".to_string()]);
        let b = find(&list, "/api/v2/ping");
        assert_eq!(b.resolved_origin, "https://cdn.other.com");
        let c = find(&list, "/socket");
        assert_eq!(c.resolved_origin, "https://ws.example.com");
        assert_eq!(c.resolved_url, "https://ws.example.com/socket");
        assert_eq!(c.query_keys, vec!["token".to_string()]);
        assert_eq!(find(&list, "/live").resolved_origin, "http://ws2.example.com");
    }

    #[test]
    fn chinese_paths_and_context_do_not_panic() {
        let prefix = "中文前缀上下文".repeat(60);
        let src = format!("{prefix}\nfetch('/api/用户/详情?城市=北京') // 中文注释尾随文字\nconst x = 1;");
        let list = ex(&src);
        let e = find(&list, "/api/用户/详情");
        assert_eq!(e.line, 2);
        assert!(e.column >= 1);
        assert_eq!(&src[e.offset..e.offset + 1], "'");
        assert!(e.snippet.chars().count() <= 240);
        assert!(e.snippet.contains("/api/用户/详情"));
        assert!(e.query_keys.contains(&"城市".to_string()));
    }

    #[test]
    fn assets_marked_not_dropped_and_sources_kept() {
        let list = ex(r#"
const a = "/static/logo.png";
const b = "/fonts/icon.woff2";
const c = "/app.css";
const d = "/api/export.pdf";
"#);
        assert_eq!(list.len(), 4);
        assert!(find(&list, "/static/logo.png").asset);
        assert!(find(&list, "/fonts/icon.woff2").asset);
        assert!(find(&list, "/app.css").asset);
        assert!(find(&list, "/api/export.pdf").asset);
    }

    #[test]
    fn rejects_non_urls_and_false_positives() {
        let src = r#"
const a = "getUserInfo";
const b = "user/list";
const c = "file:///etc/passwd";
const d = "javascript:alert(1)";
const e = "/";
const f = "/foo bar";
const g = "/width:10px;";
const h = "/translate(10px)";
const i = "/var(--x)";
const j = "/function test()";
const k = "/a=>b";
const l = "/\\d+\\/api\\w+";
const m = "/raw/{not-template}";
const n = "//";
const o = "https://";
// fetch('/api/commented-line')
/* '/api/commented-block' */
const re1 = /["']/g;
const re2 = /\/api\/regexpath/g;
"#;
        let list = ex(src);
        assert!(list.is_empty(), "unexpected extracted paths: {list:#?}");
    }

    #[test]
    fn escaped_slashes_and_trailing_slash_rules() {
        let list = ex(r#"
const a = "\/api\/v2\/escaped";
const b = "/api/";
const ab = "/ab";
const longok = "/api/v1/this/is/a/perfectly/valid/path/segment/with/many/parts/and/some-longer-name-here/ending";
"#);
        assert_eq!(find(&list, "/api/v2/escaped").resolved_url, "https://target.com/api/v2/escaped");
        assert!(list.iter().any(|e| e.path == "/api/"));
        assert!(list.iter().any(|e| e.path == "/ab"));
        assert_eq!(list.len(), 4);
    }

    #[test]
    fn sourcemap_and_third_party_and_line_column() {
        let src = "const a = 1;\nfetch('/api/one');\n//# sourceMappingURL=app.js.map\n";
        let (list, map) = extract(src, "https://t.test");
        assert_eq!(map.as_deref(), Some("app.js.map"));
        let e = find(&list, "/api/one");
        assert_eq!(e.line, 2);
        assert_eq!(e.column, 7, "1-based byte column of opening quote");
        assert_eq!(&src[e.offset..], "'/api/one');\n//# sourceMappingURL=app.js.map\n");

        let legacy = "/*@ sourceMappingURL=legacy.map */";
        assert_eq!(extract_sourcemap(legacy).as_deref(), Some("legacy.map"));

        assert!(!is_third_party_script("https://target.com/static/app.js", "https://target.com"));
        assert!(!is_third_party_script("https://static.target.com/app.js", "https://target.com"));
        assert!(is_third_party_script("https://cdn.jsdelivr.net/npm/x.js", "https://target.com"));
        assert!(is_third_party_script("https://unpkg.com/x.js", "https://static.target.com"));
        assert!(is_third_party_script("https://other.example.com/app.js", "https://target.com"));
        assert!(is_known_cdn("https://cdnjs.cloudflare.com/a.js"));
        assert!(!is_known_cdn("https://static.target.com/a.js"));
    }

    #[test]
    fn escaped_multibyte_chars_and_multibyte_before_return_do_not_panic() {
        // Reproduces the crash seen on real bundles: a backslash escape immediately followed
        // by a full-width space (U+3000) inside regex / string / template literals, plus a
        // multibyte character right before an ASCII keyword (word boundary scan).
        let src = "const re = /\\\u{3000}+/g;\nconst q = \"\\\u{3000}/api/from-string\";\nconst t = `\\\u{3000}/api/from-template`;\n中文return /[a-z]+/g;\nfetch('/api/after-all-escapes');";
        let list = ex(src);
        let e = find(&list, "/api/after-all-escapes");
        assert_eq!(e.resolved_url, "https://target.com/api/after-all-escapes");
        // The escaped full-width space is unescaped and trimmed, so the following path is found.
        assert!(list.iter().any(|x| x.path == "/api/from-string"), "{list:#?}");
        assert!(list.iter().any(|x| x.path == "/api/from-template"), "{list:#?}");
    }

    #[test]
    fn noise_hosts_root_urls_zip_entries_and_single_pascal_tokens_filtered() {
        let src = r#"
const a = "https://www.w3.org/1999/xhtml";
const b = "https://www.w3.org/TR/REC-html40";
const c = "http://10.1.6.137:8080/";
const d = "/!DataSpaces/Version";
const e = "/./";
const f = "/value=api/campusPayNotify";
const g = "/AcroForm";
const h = "/Fit]";
fetch('/real/api/list');
"#;
        let list = ex(src);
        assert!(!list.iter().any(|e| e.resolved_origin.contains("w3.org")), "w3 namespaces filtered");
        assert!(!list.iter().any(|e| e.resolved_origin.contains("10.1.6.137")), "root URL noise filtered");
        assert!(!list.iter().any(|e| e.path.contains('!')), "zip internals filtered");
        assert!(!list.iter().any(|e| e.path == "/." || e.path.contains('=')), "dot / query-fragment filtered");
        assert!(!list.iter().any(|e| e.path.contains(']')), "PDF array fragments filtered");
        let pdf = find(&list, "/AcroForm");
        assert!(pdf.asset, "single PascalCase token classified as hidden asset");
        let real = find(&list, "/real/api/list");
        assert!(!real.asset);
        assert_eq!(real.confidence, "callsite");
    }

    #[test]
    fn unterminated_regex_on_single_line_is_bounded_and_later_endpoints_survive() {
        let mut src = String::from("const r = = / ");
        src.push_str(&"'x,'".repeat(6000));
        src.push_str("; fetch('/api/after-long-regex');");
        let list = ex(&src);
        let hit = find(&list, "/api/after-long-regex");
        assert_eq!(hit.confidence, "callsite");
    }


    #[test]
    fn redact_text_masks_secrets_and_extract_snippets_are_redacted() {
        assert_eq!(redact_text("const api_key = 'sk-test0000000000000001';"), "const api_key = '[REDACTED]';");
        assert_eq!(redact_text("headers: { Authorization: \"Bearer abcdef1234567890\" }"), "headers: { Authorization: \"[REDACTED]\" }");
        assert_eq!(redact_text("Bearer abcdef1234567890"), "Bearer [REDACTED]");
        assert_eq!(redact_text("fetch('/api/x?token=testtoken12345')"), "fetch('/api/x?token=[REDACTED]')");
        assert_eq!(redact_text("password: \"hunter2\""), "password: \"[REDACTED]\"");
        assert_eq!(
            redact_text("jwt=eyJxHyoIcZKFbQ7YxC9.agFliFPuEnLaOkB1XOF1LCxpFi2.vkczsNduZ7L0cAvKCk7w3B_OgA5i6Z5GlCRP9UHjN8E"),
            "jwt=[REDACTED]"
        );
        assert!(redact_text("key AKIAIOSFODNN7EXAMPLE end").contains("[REDACTED]"));
        assert!(redact_text("-----BEGIN RSA PRIVATE KEY-----").contains("[REDACTED PRIVATE KEY]"));
        assert_eq!(redact_text("fetch('/api/merge')"), "fetch('/api/merge')", "normal paths stay readable");

        let src = r#"
            const api_key = "sk-test0000000000000001";
            fetch('/api/users?token=testtoken12345', { headers: { Authorization: "Bearer abcdef1234567890" } });
        "#;
        let found = ex(src);
        let user = find(&found, "/api/users");
        assert!(!user.snippet.contains("sk-test0000000000000001"), "{}", user.snippet);
        assert!(!user.snippet.contains("testtoken12345"), "{}", user.snippet);
        assert!(!user.snippet.contains("abcdef1234567890"), "{}", user.snippet);
        assert!(user.snippet.contains("[REDACTED]"), "{}", user.snippet);
        assert!(user.snippet.chars().count() <= 240);
        assert!(!user.raw_sample.contains("testtoken12345"), "{}", user.raw_sample);
        assert!(user.raw_sample.contains("[REDACTED]"), "{}", user.raw_sample);
    }

}
