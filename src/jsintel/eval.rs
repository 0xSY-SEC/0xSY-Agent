//! Lightweight JS lexical evaluation: constant table, adjacent `+` concatenation,
//! template literal evaluation, `baseURL` inference, chunk map extraction and
//! semantic endpoint tagging.

use crate::jsintel::IntelEndpoint;
use crate::sitemap::extract::{
    classify_candidate, decode_plain_inner, find_matching_brace, infer_callsite, is_simple_ident,
    make_snippet, redact_text, scan_literals, skip_escape, ScannedLiteral,
};
use crate::sitemap::normalize::{origin_of, path_from_full_url};
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;
use url::Url;

const MAX_CONSTS: usize = 5_000;
const MAX_BASE_CANDIDATES: usize = 4;
const MAX_CHUNK_CANDIDATES: usize = 200;

/// Confidence ordering for endpoint deduplication (`callsite` > `string` > `base_inferred`).
pub fn confidence_rank(c: &str) -> u8 {
    match c {
        "traffic" => 4,
        "callsite" => 3,
        "string" => 2,
        "base_inferred" => 1,
        _ => 0,
    }
}

fn method_matches(method: Option<&str>, target: &str) -> bool {
    method
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .is_some_and(|m| m.eq_ignore_ascii_case(target))
}

fn last_segment(path: &str) -> String {
    let trimmed = path.split(['?', '#']).next().unwrap_or(path).trim_end_matches('/');
    trimmed
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn kw_hit(seg: &str, kw: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if kw.len() <= 4 {
        seg.starts_with(kw)
            || seg.ends_with(kw)
            || seg.contains(&format!("_{kw}"))
            || seg.contains(&format!("-{kw}"))
    } else {
        seg.contains(kw)
    }
}

/// Semantic endpoint category:
/// `list|get|add|update|delete|export|upload|auth|other`.
pub fn category_tag(path: &str, method: Option<&str>) -> &'static str {
    let seg = last_segment(path);
    let hit = |words: &[&str]| words.iter().any(|w| kw_hit(&seg, w));
    if hit(&["login", "logout", "signin", "signout", "auth", "captcha", "token", "sso"]) {
        return "auth";
    }
    if hit(&["upload", "import"]) {
        return "upload";
    }
    if hit(&["export", "download", "excel", "csv"]) {
        return "export";
    }
    if hit(&["delete", "remove", "del"]) || method_matches(method, "DELETE") {
        return "delete";
    }
    if hit(&["add", "create", "insert", "save"]) || method_matches(method, "POST") {
        return "add";
    }
    if hit(&["update", "edit", "modify", "put"]) || method_matches(method, "PUT") || method_matches(method, "PATCH") {
        return "update";
    }
    if hit(&["list", "page", "query", "search", "findall", "all"]) {
        return "list";
    }
    if hit(&["get", "detail", "info", "view", "read"]) || method_matches(method, "GET") {
        return "get";
    }
    "other"
}

/// Build the literal constant table: `const|let|var IDENT = "str"` and object properties
/// `IDENT: "str"` (cap 5000 entries; first definition wins).
pub fn extract_consts(source: &str) -> HashMap<String, String> {
    static DECL_RE: OnceLock<Regex> = OnceLock::new();
    static PROP_RE: OnceLock<Regex> = OnceLock::new();
    let decl_re = DECL_RE.get_or_init(|| {
        Regex::new(r#"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:"([^"\n]{1,200})"|'([^'\n]{1,200})'|`([^`$\n]{1,200})`)"#)
            .expect("const decl regex")
    });
    let prop_re = PROP_RE.get_or_init(|| {
        Regex::new(r#"([A-Za-z_$][\w$]*)\s*:\s*(?:"([^"\n]{1,200})"|'([^'\n]{1,200})'|`([^`$\n]{1,200})`)"#)
            .expect("const prop regex")
    });
    let mut out: HashMap<String, String> = HashMap::new();
    for caps in decl_re.captures_iter(source) {
        if out.len() >= MAX_CONSTS {
            break;
        }
        let key = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let val = caps
            .get(2)
            .or_else(|| caps.get(3))
            .or_else(|| caps.get(4))
            .map(|m| m.as_str())
            .unwrap_or("");
        if is_simple_ident(key) && !val.is_empty() {
            out.entry(key.to_string()).or_insert_with(|| val.to_string());
        }
    }
    for caps in prop_re.captures_iter(source) {
        if out.len() >= MAX_CONSTS {
            break;
        }
        let key = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let val = caps
            .get(2)
            .or_else(|| caps.get(3))
            .or_else(|| caps.get(4))
            .map(|m| m.as_str())
            .unwrap_or("");
        if is_simple_ident(key) && !val.is_empty() {
            out.entry(key.to_string()).or_insert_with(|| val.to_string());
        }
    }
    out
}

fn normalize_base(raw: &str) -> Option<String> {
    let mut b = raw.trim().to_string();
    if b.is_empty() || b == "/" || b.len() > 120 {
        return None;
    }
    if b.contains(char::is_whitespace) || b.contains('"') || b.contains('\'') || b.contains("${") {
        return None;
    }
    if b.starts_with("http://") || b.starts_with("https://") {
        while b.ends_with('/') && b.len() > "https://".len() {
            b.pop();
        }
    } else {
        if b.starts_with("//") {
            return None;
        }
        if !b.starts_with('/') {
            b.insert(0, '/');
        }
        while b.ends_with('/') && b.len() > 1 {
            b.pop();
        }
    }
    if b.is_empty() || b == "/" {
        return None;
    }
    Some(b)
}

/// Extract up to 4 candidate `baseURL` values (literal, const-resolved, or Vite env naming).
pub fn base_url_candidates(source: &str) -> Vec<String> {
    static LITERAL_RE: OnceLock<Regex> = OnceLock::new();
    static IDENT_RE: OnceLock<Regex> = OnceLock::new();
    static ENV_RE: OnceLock<Regex> = OnceLock::new();
    static ENV_IDENT_RE: OnceLock<Regex> = OnceLock::new();
    let literal_re = LITERAL_RE.get_or_init(|| {
        Regex::new(r#"baseURL\s*:\s*(?:"([^"\n]{1,120})"|'([^'\n]{1,120})'|`([^`$\n]{1,120})`)"#)
            .expect("baseURL literal regex")
    });
    let ident_re = IDENT_RE.get_or_init(|| {
        Regex::new(r#"baseURL\s*:\s*([A-Za-z_$][\w$]*)"#).expect("baseURL ident regex")
    });
    let env_re = ENV_RE.get_or_init(|| {
        Regex::new(
            r#"(?:VITE_APP_BASE_API|VITE_API_BASE|APP_BASE_API|VUE_APP_BASE_API)\s*[:=]\s*(?:"([^"\n]{1,120})"|'([^'\n]{1,120})'|`([^`$\n]{1,120})`)"#,
        )
        .expect("env base regex")
    });
    let env_ident_re = ENV_IDENT_RE.get_or_init(|| {
        Regex::new(
            r#"(?:VITE_APP_BASE_API|VITE_API_BASE|APP_BASE_API|VUE_APP_BASE_API)\s*[:=]\s*([A-Za-z_$][\w$]*)"#,
        )
        .expect("env base ident regex")
    });
    let consts = extract_consts(source);
    let mut out: Vec<String> = Vec::new();
    let push = |raw: &str, out: &mut Vec<String>| {
        if out.len() >= MAX_BASE_CANDIDATES {
            return;
        }
        if let Some(b) = normalize_base(raw)
            && !out.iter().any(|x| x == &b)
        {
            out.push(b);
        }
    };
    for caps in literal_re.captures_iter(source) {
        if let Some(m) = caps.get(1).or_else(|| caps.get(2)).or_else(|| caps.get(3)) {
            push(m.as_str(), &mut out);
        }
    }
    for caps in ident_re.captures_iter(source) {
        if let Some(m) = caps.get(1)
            && let Some(v) = consts.get(m.as_str())
        {
            push(v, &mut out);
        }
    }
    for caps in env_re.captures_iter(source) {
        if let Some(m) = caps.get(1).or_else(|| caps.get(2)).or_else(|| caps.get(3)) {
            push(m.as_str(), &mut out);
        }
    }
    for caps in env_ident_re.captures_iter(source) {
        if let Some(m) = caps.get(1)
            && let Some(v) = consts.get(m.as_str())
        {
            push(v, &mut out);
        }
    }
    out
}

fn skip_ws_comments(src: &str, mut i: usize) -> usize {
    let b = src.as_bytes();
    let len = b.len();
    loop {
        while i < len && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i + 1 < len && b[i] == b'/' && b[i + 1] == b'/' {
            while i < len && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        break;
    }
    i
}

fn skip_ws_comments_backward(src: &str, mut end: usize) -> usize {
    let b = src.as_bytes();
    end = end.min(b.len());
    loop {
        while end > 0 && b[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        if end >= 2 && b[end - 2] == b'*' && b[end - 1] == b'/'
            && let Some(pos) = src[..end - 2].rfind("/*")
        {
            end = pos;
            continue;
        }
        break;
    }
    end
}

fn parse_ident_forward(src: &str, p: usize) -> Option<(&str, usize)> {
    let b = src.as_bytes();
    let len = b.len();
    if p >= len {
        return None;
    }
    let first = b[p];
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$') {
        return None;
    }
    let mut end = p + 1;
    while end < len && (b[end].is_ascii_alphanumeric() || b[end] == b'_' || b[end] == b'$') {
        end += 1;
    }
    Some((&src[p..end], end))
}

fn ident_ending_at(src: &str, end: usize) -> Option<&str> {
    let b = src.as_bytes();
    let mut start = end.min(b.len());
    while start > 0 && (b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_' || b[start - 1] == b'$') {
        start -= 1;
    }
    if start == end {
        return None;
    }
    if start > 0 && b[start - 1] == b'.' {
        return None;
    }
    let ident = &src[start..end];
    if is_simple_ident(ident) { Some(ident) } else { None }
}

/// If the literal is preceded by `IDENT +` (e.g. `BASE + "/x"`), return `IDENT`.
fn prefix_ident_before(src: &str, lit_start: usize) -> Option<&str> {
    let p = skip_ws_comments_backward(src, lit_start);
    if p == 0 || src.as_bytes()[p - 1] != b'+' {
        return None;
    }
    let q = skip_ws_comments_backward(src, p - 1);
    ident_ending_at(src, q)
}

fn eval_template(raw: &str, consts: &HashMap<String, String>) -> (String, Vec<String>) {
    let b = raw.as_bytes();
    let len = b.len();
    let mut out = String::new();
    let mut hints: BTreeSet<String> = BTreeSet::new();
    let mut i = 0usize;
    let mut seg_start = 0usize;
    while i < len {
        if b[i] == b'\\' {
            i = skip_escape(raw, i);
            continue;
        }
        if b[i] == b'$' && i + 1 < len && b[i + 1] == b'{' {
            out.push_str(&decode_plain_inner(&raw[seg_start..i]));
            if let Some(close) = find_matching_brace(raw, i + 1, 0) {
                let expr = raw[i + 2..close].trim();
                if is_simple_ident(expr) {
                    if let Some(v) = consts.get(expr) {
                        out.push_str(v);
                    } else {
                        hints.insert(expr.to_string());
                        out.push_str("{param}");
                    }
                } else {
                    out.push_str("{param}");
                }
                i = close + 1;
                seg_start = i;
                continue;
            }
            out.push('$');
            i += 1;
            continue;
        }
        let ch = raw[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }
    out.push_str(&decode_plain_inner(&raw[seg_start..]));
    (out, hints.into_iter().collect())
}

fn eval_literal(lit: &ScannedLiteral, consts: &HashMap<String, String>) -> (String, Vec<String>) {
    if lit.quote == b'`' && lit.had_interp {
        eval_template(&lit.inner_raw, consts)
    } else {
        (lit.text.clone(), Vec::new())
    }
}

fn normalize_brace_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '{'
            && let Some(rel_end) = chars[i + 1..].iter().position(|c| *c == '}')
        {
            let end = i + 1 + rel_end;
            let inner: String = chars[i + 1..end].iter().collect();
            if inner == "param" {
                out.push_str("{param}");
            } else if !inner.is_empty() && !inner.contains(char::is_whitespace) && inner.len() <= 40 {
                out.push_str("{param}");
            } else {
                out.push('{');
                out.push_str(&inner);
                out.push('}');
            }
            i = end + 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn restore_brace_tokens(path: &str, raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut orig: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '{'
            && let Some(rel_end) = chars[i + 1..].iter().position(|c| *c == '}')
        {
            let end = i + 1 + rel_end;
            let inner: String = chars[i + 1..end].iter().collect();
            if !inner.is_empty() && !inner.contains(char::is_whitespace) && inner.len() <= 40 {
                orig.push(format!("{{{inner}}}"));
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    if orig.is_empty() {
        return path.to_string();
    }
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    let mut idx = 0usize;
    while let Some(pos) = rest.find("{param}") {
        out.push_str(&rest[..pos]);
        if idx < orig.len() {
            out.push_str(&orig[idx]);
        } else {
            out.push_str("{param}");
        }
        idx += 1;
        rest = &rest[pos + "{param}".len()..];
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Clone)]
struct ChainEval {
    text: String,
    hints: Vec<String>,
    start: usize,
    end: usize,
}

fn collect_chains(
    source: &str,
    literals: &[ScannedLiteral],
    consts: &HashMap<String, String>,
) -> Vec<ChainEval> {
    let mut by_start: HashMap<usize, usize> = HashMap::with_capacity(literals.len());
    for (i, lit) in literals.iter().enumerate() {
        by_start.insert(lit.start, i);
    }
    let mut consumed = vec![false; literals.len()];
    let mut out = Vec::new();
    for i in 0..literals.len() {
        if consumed[i] {
            continue;
        }
        let lit = &literals[i];
        let (mut text, mut hints) = eval_literal(lit, consts);
        if let Some(ident) = prefix_ident_before(source, lit.start)
            && let Some(v) = consts.get(ident)
        {
            let mut prefixed = String::with_capacity(v.len() + text.len());
            prefixed.push_str(v);
            prefixed.push_str(&text);
            text = prefixed;
        }
        let start = lit.start;
        let mut end = lit.end;
        let mut consumed_here = vec![i];
        let mut hint_set: BTreeSet<String> = hints.into_iter().collect();
        loop {
            if consumed_here.len() > 64 {
                break;
            }
            let plus = skip_ws_comments(source, end);
            if source.as_bytes().get(plus) != Some(&b'+') {
                break;
            }
            let next = skip_ws_comments(source, plus + 1);
            if let Some(&j) = by_start.get(&next) {
                if j == i || consumed[j] {
                    break;
                }
                let (t2, h2) = eval_literal(&literals[j], consts);
                text.push_str(&t2);
                for h in h2 {
                    hint_set.insert(h);
                }
                end = literals[j].end;
                consumed_here.push(j);
                continue;
            }
            if let Some((ident, ident_end)) = parse_ident_forward(source, next) {
                if let Some(v) = consts.get(ident) {
                    text.push_str(v);
                } else {
                    text.push('{');
                    text.push_str(ident);
                    text.push('}');
                    hint_set.insert(ident.to_string());
                }
                end = ident_end;
                continue;
            }
            break;
        }
        for j in consumed_here {
            consumed[j] = true;
        }
        hints = hint_set.into_iter().collect();
        out.push(ChainEval { text, hints, start, end });
    }
    out
}

fn build_newlines(source: &str) -> Vec<usize> {
    source
        .as_bytes()
        .iter()
        .enumerate()
        .filter_map(|(i, b)| (*b == b'\n').then_some(i))
        .collect()
}

fn line_col_at(newlines: &[usize], offset: usize) -> (usize, usize) {
    let line = newlines.partition_point(|&p| p < offset) + 1;
    let line_start = if line >= 2 {
        newlines.get(line - 2).map(|p| p + 1).unwrap_or(0)
    } else {
        0
    };
    let column = offset.saturating_sub(line_start) + 1;
    (line, column)
}

fn join_base(origin: &str, base: &str, path: &str) -> Option<(String, String, String)> {
    if base.starts_with("http://") || base.starts_with("https://") {
        let b = base.trim_end_matches('/');
        let full = format!("{b}{path}");
        let resolved_origin = origin_of(&full)?;
        let full_path = path_from_full_url(&full);
        Some((resolved_origin, full_path, full))
    } else {
        let b = if base.starts_with('/') {
            base.trim_end_matches('/').to_string()
        } else {
            format!("/{}", base.trim_end_matches('/'))
        };
        if b.is_empty() || b == "/" {
            return None;
        }
        let full_path = format!("{b}{path}");
        let resolved_url = format!("{}{}", origin.trim_end_matches('/'), full_path);
        Some((origin.trim_end_matches('/').to_string(), full_path, resolved_url))
    }
}

fn path_starts_with_base(path: &str, base: &str) -> bool {
    let bpath = if base.starts_with("http://") || base.starts_with("https://") {
        path_from_full_url(base)
    } else if base.starts_with('/') {
        base.to_string()
    } else {
        format!("/{}", base)
    };
    let b = bpath.trim_end_matches('/');
    if b.is_empty() || b == "/" {
        return true;
    }
    path == b || path.starts_with(&format!("{b}/"))
}

fn insert_endpoint(
    order: &mut Vec<IntelEndpoint>,
    index: &mut HashMap<(String, String), usize>,
    ep: IntelEndpoint,
) {
    let key = (
        ep.resolved_url.clone(),
        ep.method.as_deref().unwrap_or("").trim().to_ascii_uppercase(),
    );
    if let Some(&pos) = index.get(&key) {
        let cur = &mut order[pos];
        let prefer_new = (!ep.base_inferred && cur.base_inferred)
            || (ep.base_inferred == cur.base_inferred
                && confidence_rank(&ep.confidence) > confidence_rank(&cur.confidence))
            || (ep.base_inferred == cur.base_inferred
                && confidence_rank(&ep.confidence) == confidence_rank(&cur.confidence)
                && !ep.asset
                && cur.asset);
        if prefer_new {
            *cur = ep;
        }
        return;
    }
    index.insert(key, order.len());
    order.push(ep);
}

/// Evaluate JS source into normalized endpoint candidates:
/// 1. run the existing literal extractor,
/// 2. add `+` / template / const-table evaluated endpoints,
/// 3. expand relative paths with candidate `baseURL` values (`base_inferred = true`),
/// 4. deduplicate by `(resolved_url, method)` preferring stronger confidence.
pub fn evaluate_endpoints(source: &str, default_origin: &str, script_url: &str) -> Vec<IntelEndpoint> {
    let origin = default_origin.trim_end_matches('/').to_string();
    let literals = scan_literals(source);
    let consts = extract_consts(source);
    let bases = base_url_candidates(source);
    let newlines = build_newlines(source);

    // Map literal offsets to whether the literal is a relative path (starts with single `/`).
    let mut relative_by_offset: HashMap<usize, bool> = HashMap::new();
    for lit in &literals {
        let t = lit.text.trim();
        relative_by_offset.insert(lit.start, t.starts_with('/') && !t.starts_with("//"));
    }

    // `(IntelEndpoint, is_relative_path)`
    let mut staged: Vec<(IntelEndpoint, bool)> = Vec::new();
    let mut seen_stage: HashSet<(String, String, usize)> = HashSet::new();

    let (extracted, _sourcemap) = crate::sitemap::extract::extract(source, &origin);
    for ex in extracted {
        if !seen_stage.insert((ex.resolved_url.clone(), ex.inferred_method.clone().unwrap_or_default(), ex.offset)) {
            continue;
        }
        let relative = relative_by_offset.get(&ex.offset).copied().unwrap_or(false);
        let tag = if ex.category_tag.is_empty() {
            category_tag(&ex.path, ex.inferred_method.as_deref()).to_string()
        } else {
            ex.category_tag.clone()
        };
        staged.push((
            IntelEndpoint {
                path: ex.path,
                resolved_url: ex.resolved_url,
                method: ex.inferred_method,
                category_tag: tag,
                confidence: ex.confidence,
                base_inferred: ex.base_inferred,
                asset: ex.asset,
                script_url: script_url.to_string(),
                line: ex.line,
                param_hints: ex.param_hints,
                snippet: ex.snippet,
            },
            relative,
        ));
    }

    // Evaluated concatenation / template chains.
    let chains = collect_chains(source, &literals, &consts);
    for chain in chains {
        let raw = chain.text.trim();
        if raw.is_empty() {
            continue;
        }
        let is_relative = raw.starts_with('/') && !raw.starts_with("//");
        let norm = normalize_brace_tokens(raw);
        let had_interp = norm.contains("{param}");
        let Some(c) = classify_candidate(&norm, &origin, had_interp) else {
            continue;
        };
        let display_path = restore_brace_tokens(&c.path, raw);
        let (inferred_method, is_callsite) = infer_callsite(source, chain.start, chain.end);
        let (line, column) = line_col_at(&newlines, chain.start);
        let _ = column;
        let snippet: String = redact_text(&make_snippet(source, chain.start, chain.end))
            .chars()
            .take(240)
            .collect();
        let resolved_url = format!("{}{}", c.resolved_origin, display_path);
        let key = (
            resolved_url.clone(),
            inferred_method.clone().unwrap_or_default(),
            chain.start,
        );
        if !seen_stage.insert(key) {
            continue;
        }
        staged.push((
            IntelEndpoint {
                path: display_path,
                resolved_url,
                method: inferred_method.clone(),
                category_tag: category_tag(&c.path, inferred_method.as_deref()).to_string(),
                confidence: if is_callsite { "callsite".to_string() } else { "string".to_string() },
                base_inferred: false,
                asset: false,
                script_url: script_url.to_string(),
                line,
                param_hints: chain.hints.into_iter().take(10).collect(),
                snippet,
            },
            is_relative,
        ));
    }

    let mut order: Vec<IntelEndpoint> = Vec::new();
    let mut index: HashMap<(String, String), usize> = HashMap::new();
    for (ep, _) in &staged {
        insert_endpoint(&mut order, &mut index, ep.clone());
    }

    // Base-inferred completions for relative non-asset paths.
    if !bases.is_empty() {
        let mut inferred: Vec<IntelEndpoint> = Vec::new();
        for (ep, relative) in &staged {
            if !*relative || ep.asset || ep.base_inferred {
                continue;
            }
            if !ep.path.starts_with('/') || ep.path.starts_with("//") {
                continue;
            }
            for base in &bases {
                if path_starts_with_base(&ep.path, base) {
                    continue;
                }
                let Some((res_origin, full_path, resolved_url)) = join_base(&origin, base, &ep.path) else {
                    continue;
                };
                let _ = res_origin;
                inferred.push(IntelEndpoint {
                    path: full_path.clone(),
                    resolved_url,
                    method: ep.method.clone(),
                    category_tag: category_tag(&full_path, ep.method.as_deref()).to_string(),
                    confidence: "base_inferred".to_string(),
                    base_inferred: true,
                    asset: false,
                    script_url: ep.script_url.clone(),
                    line: ep.line,
                    param_hints: ep.param_hints.clone(),
                    snippet: ep.snippet.clone(),
                });
            }
        }
        for ep in inferred {
            insert_endpoint(&mut order, &mut index, ep);
        }
    }

    order
}

fn resolve_chunk(page_origin: &str, raw: &str) -> String {
    let raw = raw.trim();
    if raw.starts_with("http://") || raw.starts_with("https://") {
        return raw.to_string();
    }
    let origin = page_origin.trim();
    if let Ok(base) = Url::parse(origin) {
        if let Ok(joined) = base.join(raw) {
            return joined.to_string();
        }
    }
    let o = origin.trim_end_matches('/');
    if raw.starts_with('/') {
        format!("{o}{raw}")
    } else {
        format!("{o}/{raw}")
    }
}

fn extract_public_path(source: &str) -> String {
    static P_RE: OnceLock<Regex> = OnceLock::new();
    static PUBLIC_RE: OnceLock<Regex> = OnceLock::new();
    let p_re = P_RE.get_or_init(|| {
        Regex::new(r#"__webpack_require__\.p\s*=\s*["']([^"']*)["']"#).expect("webpack p regex")
    });
    let public_re = PUBLIC_RE.get_or_init(|| {
        Regex::new(r#"publicPath\s*[:=]\s*["']([^"']*)["']"#).expect("publicPath regex")
    });
    let raw = p_re
        .captures(source)
        .and_then(|c| c.get(1))
        .or_else(|| public_re.captures(source).and_then(|c| c.get(1)))
        .map(|m| m.as_str().trim())
        .unwrap_or("");
    if raw.is_empty() || raw == "/" {
        return "/".to_string();
    }
    if raw.starts_with("http://") || raw.starts_with("https://") || raw.starts_with('/') {
        if raw.ends_with('/') {
            raw.to_string()
        } else {
            format!("{raw}/")
        }
    } else if raw.ends_with('/') {
        format!("/{raw}")
    } else {
        format!("/{raw}/")
    }
}

fn webpack_chunk_candidates(source: &str) -> Vec<String> {
    static U_RE: OnceLock<Regex> = OnceLock::new();
    static BRACE_RE: OnceLock<Regex> = OnceLock::new();
    static PAIR_RE: OnceLock<Regex> = OnceLock::new();
    static PREFIX_RE: OnceLock<Regex> = OnceLock::new();
    static SUFFIX_RE: OnceLock<Regex> = OnceLock::new();
    let u_re = U_RE.get_or_init(|| {
        Regex::new(r#"\.u\s*=\s*(?:function\s*\([^)]*\)|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"#)
            .expect("webpack u regex")
    });
    let brace_re =
        BRACE_RE.get_or_init(|| Regex::new(r#"\{([^{}]{2,4000})\}"#).expect("brace regex"));
    let pair_re = PAIR_RE.get_or_init(|| {
        Regex::new(r#"(?:["']?([A-Za-z0-9_$-]+)["']?)\s*:\s*["']([A-Za-z0-9_.-]{1,80})["']"#)
            .expect("chunk pair regex")
    });
    let prefix_re = PREFIX_RE.get_or_init(|| {
        Regex::new(r#"["']((?:static/)?js/(?:[A-Za-z0-9_.-]+/)*)["']\s*\+"#)
            .expect("chunk prefix regex")
    });
    let suffix_re = SUFFIX_RE.get_or_init(|| {
        Regex::new(r#"["'](\.[A-Za-z0-9._-]*\.js|\.js)["']"#).expect("chunk suffix regex")
    });

    let public_path = extract_public_path(source);
    let mut out: Vec<String> = Vec::new();
    for m in u_re.find_iter(source) {
        let start = m.start();
        let mut end = (m.end() + 2500).min(source.len());
        while end > m.end() && !source.is_char_boundary(end) {
            end -= 1;
        }
        let window = &source[start..end];
        let prefix = prefix_re
            .captures(window)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| "static/js/".to_string());
        let suffix = suffix_re
            .captures(window)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| ".js".to_string());

        let mut pairs: Vec<(String, String)> = Vec::new();
        for bc in brace_re.captures_iter(window) {
            let inner = bc.get(1).map(|m| m.as_str()).unwrap_or("");
            let mut local: Vec<(String, String)> = Vec::new();
            for pc in pair_re.captures_iter(inner) {
                let id = pc.get(1).map(|m| m.as_str()).unwrap_or("");
                let hash = pc.get(2).map(|m| m.as_str()).unwrap_or("");
                if id.is_empty() || hash.is_empty() {
                    continue;
                }
                local.push((id.to_string(), hash.to_string()));
            }
            if !local.is_empty() {
                pairs.extend(local);
            }
        }
        for (id, hash) in pairs {
            let candidate = format!("{public_path}{prefix}{id}.{hash}{suffix}");
            if !out.contains(&candidate) {
                out.push(candidate);
            }
            if out.len() >= MAX_CHUNK_CANDIDATES {
                return out;
            }
        }
    }
    out
}

/// Extract lazy-loaded chunk URLs from webpack runtime (`__webpack_require__.u` /
/// `publicPath` mappings) and Vite `assets/*.js` literals (`__vite__mapDeps`).
pub fn extract_chunk_urls(source: &str, page_origin: &str) -> Vec<String> {
    static VITE_RE: OnceLock<Regex> = OnceLock::new();
    let vite_re = VITE_RE.get_or_init(|| {
        Regex::new(r#"["'](assets/[A-Za-z0-9_.-]+\.js)["']"#).expect("vite assets regex")
    });
    let mut raw: Vec<String> = Vec::new();
    for m in vite_re.find_iter(source) {
        let text = m.as_str();
        let inner = text
            .strip_prefix('"')
            .or_else(|| text.strip_prefix('\''))
            .unwrap_or(text);
        let inner = inner
            .strip_suffix('"')
            .or_else(|| inner.strip_suffix('\''))
            .unwrap_or(inner);
        if !raw.contains(&inner.to_string()) {
            raw.push(inner.to_string());
        }
        if raw.len() >= MAX_CHUNK_CANDIDATES {
            break;
        }
    }
    for c in webpack_chunk_candidates(source) {
        if !raw.contains(&c) {
            raw.push(c);
        }
        if raw.len() >= MAX_CHUNK_CANDIDATES {
            break;
        }
    }
    let mut out: Vec<String> = Vec::new();
    for r in raw.into_iter().take(MAX_CHUNK_CANDIDATES) {
        let resolved = resolve_chunk(page_origin, &r);
        if !resolved.is_empty() && !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    out.truncate(MAX_CHUNK_CANDIDATES);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_concat_and_template_evaluation() {
        let src = r#"
const BASE = "/prod-api";
const api = axios.create({ baseURL: BASE });
fetch("/system/user/list");
const t = `${BASE}/user/${id}`;
"#;
        let eps = evaluate_endpoints(src, "https://target.com", "https://target.com/app.js");
        let list = eps
            .iter()
            .find(|e| e.resolved_url == "https://target.com/prod-api/system/user/list")
            .unwrap_or_else(|| panic!("missing base-inferred endpoint: {eps:#?}"));
        assert!(list.base_inferred);
        assert_eq!(list.path, "/prod-api/system/user/list");
        assert_eq!(list.confidence, "base_inferred");
        // Original relative path is still kept as a non-inferred candidate.
        assert!(eps
            .iter()
            .any(|e| e.resolved_url == "https://target.com/system/user/list" && !e.base_inferred));

        let tpl = eps
            .iter()
            .find(|e| e.resolved_url == "https://target.com/prod-api/user/{param}")
            .unwrap_or_else(|| panic!("missing template endpoint: {eps:#?}"));
        assert_eq!(tpl.path, "/prod-api/user/{param}");
        assert!(tpl.param_hints.contains(&"id".to_string()));

        let concat_src = r#"fetch(BASE + "/detail/" + userId + "/info");"#;
        let ceps = evaluate_endpoints(
            &format!("const BASE = \"/prod-api\";\n{concat_src}"),
            "https://target.com",
            "https://target.com/app.js",
        );
        assert!(
            ceps.iter().any(|e| e.path == "/prod-api/detail/{userId}/info" && !e.base_inferred),
            "{ceps:#?}"
        );
        assert!(ceps
            .iter()
            .any(|e| e.path == "/prod-api/detail/{userId}/info"
                && e.param_hints.contains(&"userId".to_string())));
    }

    #[test]
    fn category_tags_cover_common_patterns() {
        assert_eq!(category_tag("/api/user/export", Some("GET")), "export");
        assert_eq!(category_tag("/api/file/upload", None), "upload");
        assert_eq!(category_tag("/api/auth/login", Some("POST")), "auth");
        assert_eq!(category_tag("/auth/findAll", Some("GET")), "list");
        assert_eq!(category_tag("/api/user/delete", Some("GET")), "delete");
        assert_eq!(category_tag("/api/user/list", Some("DELETE")), "delete");
        assert_eq!(category_tag("/api/user/save", Some("GET")), "add");
        assert_eq!(category_tag("/api/user/create", None), "add");
        assert_eq!(category_tag("/api/user/update", None), "update");
        assert_eq!(category_tag("/api/user/modify", None), "update");
        assert_eq!(category_tag("/api/user/detail", None), "get");
        assert_eq!(category_tag("/api/user", Some("GET")), "get");
        assert_eq!(category_tag("/api/whatever", Some("POST")), "add");
        assert_eq!(category_tag("/api/whatever", Some("DELETE")), "delete");
        assert_eq!(category_tag("/api/whatever", Some("PUT")), "update");
        assert_eq!(category_tag("/api/whatever", None), "other");
    }

    #[test]
    fn webpack_and_vite_chunk_extraction() {
        let webpack = r#"
!function(){var __webpack_require__={};
__webpack_require__.p = "/";
__webpack_require__.u = function(e) {
  return "static/js/" + e + "." + {123:"abc123hash",456:"def456hash"}[e] + ".js";
};
}();
"#;
        let urls = extract_chunk_urls(webpack, "https://target.com");
        assert!(
            urls.contains(&"https://target.com/static/js/123.abc123hash.js".to_string()),
            "{urls:#?}"
        );
        assert!(urls.contains(&"https://target.com/static/js/456.def456hash.js".to_string()));

        let vite = r#"const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/index-abc123.js","assets/vendor-def456.js"])))=>i.map(i=>d[i]);
"#;
        let vurls = extract_chunk_urls(vite, "https://target.com");
        assert!(vurls.contains(&"https://target.com/assets/index-abc123.js".to_string()), "{vurls:#?}");
        assert!(vurls.contains(&"https://target.com/assets/vendor-def456.js".to_string()));
    }

    #[test]
    fn webpack_js_prefix_and_public_path_variant() {
        let src = r#"
__webpack_require__.p = "/assets/";
__webpack_require__.u = (e) => "js/" + e + "." + {7:"h7h7h7h7"}[e] + ".js";
"#;
        let urls = extract_chunk_urls(src, "https://target.com");
        assert!(
            urls.contains(&"https://target.com/assets/js/7.h7h7h7h7.js".to_string()),
            "{urls:#?}"
        );
    }
}
