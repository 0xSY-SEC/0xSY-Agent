//! Persistent vulnerability/finding annotation store (`VulnStore`).
//!
//! The store keeps one record per `(traffic_id, category)` pair (upsert semantics) so the AI
//! can annotate captured traffic after testing/replaying, and the web UI can display and edit
//! the vulnerability library. Records are kept thread-safe in memory and, when a path is
//! configured, rewritten atomically as JSONL on every mutation (one [`VulnRecord`] per line;
//! corrupt/unparseable lines are ignored on load).
//!
//! Live mutations are broadcast on a bounded channel as [`VulnStreamEvent`] frames
//! (`{"type":"vulns","action":"new"|"update"|"delete"|"clear","item":...,"id":...}`).

use crate::traffic::{BodyEncoding, TrafficDetail, TrafficSummary, base64_decode, now_unix_ms};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex as StdMutex;
use tokio::sync::broadcast;

/// Broadcast channel capacity for live vulnerability events.
pub const VULN_EVENT_CHANNEL_CAP: usize = 256;

/// Reserved traffic_id range for findings recorded without a captured traffic entry
/// (e.g. verified with bash/curl). < 2^53 so it stays exact in JavaScript.
pub const MANUAL_TRAFFIC_ID_BASE: u64 = 1_000_000_000_000;
pub const MANUAL_TRAFFIC_ID_SPAN: u64 = 1_000_000_000_000;

/// Whether `id` belongs to the reserved synthetic range for manual (non-captured) findings.
pub fn is_manual_traffic_id(id: u64) -> bool {
    id >= MANUAL_TRAFFIC_ID_BASE
}

/// Minimal copy-pasteable curl PoC for a record without a captured request (manual mode).
pub fn minimal_curl_poc(method: &str, url: &str) -> String {
    let method = {
        let m = method.trim().to_ascii_uppercase();
        if m.is_empty() { "GET".to_string() } else { m }
    };
    format!(
        "# 手动记录：如复现需要请求头 / Cookie / 请求体，请按实际请求补全后执行\ncurl -i -sS -X {} {}",
        method,
        crate::traffic::export::shell_single_quote(url.trim())
    )
}

/// Request path (+ query) derived from a URL when the summary lacks a usable `path`.
fn http_path_from_url(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let tail = &rest[idx..];
            let tail = tail.split('#').next().unwrap_or(tail);
            if tail.is_empty() || tail == "?" {
                "/".to_string()
            } else if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            }
        }
        None => "/".to_string(),
    }
}

/// Query string (without `?`) from a URL, when present and non-empty.
fn http_query_from_url(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let (_, query) = no_frag.split_once('?')?;
    (!query.is_empty()).then(|| query.to_string())
}

/// Host (with optional port) derived from a URL when the captured headers lack `Host`.
fn http_host_from_url(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map(|(_, host)| host).unwrap_or(authority);
    strip_ws_control(authority)
}

/// Remove all whitespace and control characters (used for `Host` values so header/request-line
/// injection cannot slip through).
fn strip_ws_control(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace() && !c.is_control()).collect()
}

/// Whether `s` is a non-empty RFC 7230 HTTP token (`tchar+`).
fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Sanitize an HTTP method for a generated request line: keep a valid uppercase token, otherwise
/// fall back to `GET`.
fn sanitize_http_method(raw: &str) -> String {
    let m = raw.trim();
    if is_http_token(m) {
        m.to_ascii_uppercase()
    } else {
        "GET".to_string()
    }
}

/// Percent-encode whitespace and control characters in a request-target path so the generated
/// request line cannot be broken or injected.
fn encode_path_ws_control(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if c.is_whitespace() || c.is_control() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).as_bytes() {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Sanitize a header value for a single raw packet line: control characters (including CR/LF)
/// become spaces and leading/trailing whitespace is trimmed.
fn sanitize_header_value(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Whether `trimmed` is exactly the minimal raw HTTP/1.1 skeleton produced by
/// [`minimal_http_poc`]: a request line, at most one `Host` header, then `\r\n\r\n` with no body.
fn looks_like_minimal_http_poc(trimmed: &str) -> bool {
    if !trimmed.ends_with("\r\n\r\n") {
        return false;
    }
    let mut lines: Vec<&str> = trimmed.split("\r\n").collect();
    // Drop the two trailing empty segments produced by the terminating CRLFCRLF.
    if lines.len() < 3 || lines.pop() != Some("") || lines.pop() != Some("") {
        return false;
    }
    let Some(request_line) = lines.first().copied() else {
        return false;
    };
    let mut parts = request_line.split(' ');
    let (Some(method), Some(path), Some(version), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    if method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || !path.starts_with('/')
        || !version.starts_with("HTTP/1.")
    {
        return false;
    }
    match &lines[1..] {
        [] => true,
        [only] => only
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("host:")),
        _ => false,
    }
}

/// Known system-generated `# NOTE:` prefixes emitted by [`curl_poc_from_detail`]. Only PoCs
/// starting with one of these exact notes (plus a curl/printf line) are considered auto-generated;
/// arbitrary hand-written `# NOTE:` scripts are preserved by backfill.
const SYSTEM_NOTE_PREFIXES: &[&str] = &[
    "# NOTE: 抓包请求体不完整或未捕获，执行前请补全请求体",
    "# NOTE: 抓包请求体已被截断，执行前请补全请求体",
    "# NOTE: 该流量条目没有捕获到请求详情（headers/body），执行前请补全",
    "# NOTE: WebSocket 条目无 HTTP 请求详情，请使用 websocat/wscat 连接 ",
];

/// Whether a stored header value is a redaction placeholder (`[REDACTED]`, `***`, ...).
fn is_redacted_header_value(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.eq_ignore_ascii_case(crate::traffic::REDACTED_HEADER_VALUE)
        || trimmed == crate::traffic::SECRET_REDACTED_VALUE
        || trimmed.eq_ignore_ascii_case("[REDACTED]")
        || trimmed.eq_ignore_ascii_case("<REDACTED>")
}

/// Whether a stored PoC looks like one the system generated automatically, as opposed to a
/// hand-written script. Only these exact legacy/auto formats are recognized:
///
/// * the legacy minimal curl (`# 手动记录：` comment + one bare `curl -i -sS -X ...` line),
/// * a captured-traffic curl with a known system `# NOTE:` prefix and a curl/printf line,
/// * the minimal raw HTTP request skeleton (`METHOD /path HTTP/1.1`, at most a `Host` header,
///   `\r\n\r\n` terminator, no extra headers/body).
///
/// Hand-written curl commands (with `-H` / `--data`) and HTTP packets with extra headers or a
/// body are NOT considered auto-generated and are preserved by the backfill endpoint.
/// Prefer [`poc_looks_auto_generated_for`] when a record/detail is available (it also verifies
/// the minimal HTTP packet's method/path/Host match the record).
pub fn poc_looks_auto_generated(poc: &str) -> bool {
    let trimmed = poc.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Legacy minimal curl PoC generated by `minimal_curl_poc`.
    if trimmed.starts_with("# 手动记录：") {
        let mut lines = trimmed.lines();
        let _comment = lines.next();
        let rest: Vec<&str> = lines.map(str::trim).filter(|l| !l.is_empty()).collect();
        return rest.len() == 1
            && rest[0].starts_with("curl -i -sS -X ")
            && !rest[0].contains(" -H ")
            && !rest[0].contains("--data")
            && !rest[0].contains(" -d ");
    }
    // Captured-traffic curl PoC generated by `curl_poc_from_detail`: only the exact system note
    // prefixes count (a hand-written `# NOTE:` script must not be overwritten by backfill).
    if trimmed.starts_with("# NOTE:") {
        let known = SYSTEM_NOTE_PREFIXES
            .iter()
            .any(|prefix| trimmed.starts_with(prefix));
        return known
            && trimmed.lines().any(|line| {
                let line = line.trim_start();
                line.starts_with("curl ") || line.starts_with("printf ")
            });
    }
    // `poc.trim_start()` keeps the trailing `\r\n\r\n` terminator intact (unlike `trim()`).
    looks_like_minimal_http_poc(poc.trim_start())
}

/// Parse the request line + optional Host header of a minimal raw HTTP packet.
fn parse_minimal_http_poc(poc: &str) -> Option<(String, String, Option<String>)> {
    let trimmed = poc.trim_start();
    if !looks_like_minimal_http_poc(trimmed) {
        return None;
    }
    let mut lines = trimmed.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let host = lines
        .find_map(|line| line.get(..5).filter(|p| p.eq_ignore_ascii_case("host:")).map(|_| strip_ws_control(&line[5..])))
        .filter(|h| !h.is_empty());
    Some((method, target, host))
}

/// Expected request target for a captured detail / record URL (encoded like the generated PoC).
fn expected_poc_target(detail: Option<&TrafficDetail>, url: Option<&str>, path: Option<&str>) -> Option<String> {
    if let Some(d) = detail {
        let raw = d.summary.path.trim();
        let mut path = if raw.is_empty() || raw.starts_with("http://") || raw.starts_with("https://") {
            http_path_from_url(&d.summary.url)
        } else if raw.starts_with('/') {
            raw.to_string()
        } else {
            format!("/{raw}")
        };
        if !path.contains('?')
            && let Some(query) = http_query_from_url(&d.summary.url)
        {
            path.push('?');
            path.push_str(&query);
        }
        return Some(encode_path_ws_control(&path));
    }
    let url = url?.trim();
    if url.is_empty() {
        return None;
    }
    let path = path
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| if p.starts_with('/') { p.to_string() } else { format!("/{p}") })
        .unwrap_or_else(|| http_path_from_url(url));
    let mut full = path;
    if !full.contains('?')
        && let Some(query) = http_query_from_url(url)
    {
        full.push('?');
        full.push_str(&query);
    }
    Some(encode_path_ws_control(&full))
}

/// Context-aware auto-PoC detection used by backfill: a minimal HTTP packet is considered
/// auto-generated only when its method/path (and Host, when present) match the record/detail
/// being backfilled. This prevents a hand-written packet for another request from being
/// overwritten.
pub fn poc_looks_auto_generated_for(
    poc: &str,
    detail: Option<&TrafficDetail>,
    record_url: Option<&str>,
    record_method: Option<&str>,
    record_path: Option<&str>,
) -> bool {
    if !poc_looks_auto_generated(poc) {
        return false;
    }
    let trimmed = poc.trim_start();
    if trimmed.starts_with("# 手动记录：") || trimmed.starts_with("# NOTE:") {
        return true;
    }
    let Some((method, target, host)) = parse_minimal_http_poc(poc) else {
        return false;
    };
    let expected_method = detail
        .map(|d| d.summary.method.clone())
        .or_else(|| record_method.map(str::to_string))
        .map(|m| sanitize_http_method(&m))
        .unwrap_or_else(|| "GET".to_string());
    if !method.eq_ignore_ascii_case(&expected_method) {
        return false;
    }
    let Some(expected_target) = expected_poc_target(detail, record_url, record_path) else {
        return false;
    };
    if target != expected_target {
        return false;
    }
    if let Some(host) = host {
        let expected_host = detail
            .map(|d| d.summary.host.clone())
            .filter(|h| !h.trim().is_empty())
            .or_else(|| record_url.map(http_host_from_url))
            .map(|h| strip_ws_control(&h));
        if let Some(expected_host) = expected_host
            && !expected_host.is_empty()
            && !host.eq_ignore_ascii_case(&expected_host)
        {
            return false;
        }
    }
    true
}

/// Minimal raw HTTP/1.1 request packet for a record without a captured request (manual mode).
///
/// Produces a valid, pasteable packet skeleton (`METHOD /path?query HTTP/1.1`, `Host`, blank
/// line) from only the method and URL so it can be dropped into Burp Repeater / Yakit and
/// completed with the headers/cookies/body of the actual request when needed.
pub fn minimal_http_poc(method: &str, url: &str) -> String {
    let method = sanitize_http_method(method);
    let url = url.trim();
    let path = encode_path_ws_control(&http_path_from_url(url));
    let host = strip_ws_control(&http_host_from_url(url));
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    if !host.is_empty() {
        out.push_str(&format!("Host: {host}\r\n"));
    }
    out.push_str("\r\n");
    out
}

/// Whether `url` uses the HTTP or HTTPS scheme (or has no scheme at all, treated as HTTP).
pub fn is_http_url(url: &str) -> bool {
    match url.trim().split_once("://") {
        Some((scheme, _)) => scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"),
        None => true,
    }
}

/// Minimal directly reproducible PoC for a manual record without captured traffic: a raw
/// HTTP/1.1 packet skeleton for http(s) URLs ([`minimal_http_poc`]), or a minimal curl command
/// ([`minimal_curl_poc`]) for non-HTTP schemes (ldap://, smb://, ws://, ...).
pub fn manual_poc_for(method: &str, url: &str) -> String {
    if is_http_url(url) {
        minimal_http_poc(method, url)
    } else {
        minimal_curl_poc(method, url)
    }
}

/// Build a raw HTTP/1.1 request packet from a captured traffic entry that can be pasted
/// directly into Burp Suite Repeater / Yakit Repeater: request line, headers (with `Host` and
/// an accurate `Content-Length`), a blank line and the request body.
///
/// Returns `None` when no pasteable packet can be built: no captured request, an incomplete or
/// unavailable body, an undecodable/non-UTF-8/binary (NUL-containing) body, or a truncated
/// capture. Callers fall back to [`curl_poc_from_detail`] in that case.
/// Secret-redacted copy of a traffic detail used for PoC generation, so configured
/// `sensitive_data` values never leak back into model context through an auto-generated PoC.
fn redact_detail_for_poc(detail: &TrafficDetail) -> TrafficDetail {
    let secrets = crate::traffic::redaction_secrets();
    let mut out = detail.clone();
    if secrets.is_empty() {
        return out;
    }
    for text in [
        &mut out.summary.url,
        &mut out.summary.path,
        &mut out.summary.host,
    ] {
        if secrets.iter().any(|s| !s.is_empty() && text.contains(s.as_str())) {
            *text = crate::traffic::redact_secret_text(text, &secrets);
        }
    }
    if let Some(err) = out.error.as_mut()
        && secrets.iter().any(|s| !s.is_empty() && err.contains(s.as_str()))
    {
        *err = crate::traffic::redact_secret_text(err, &secrets);
    }
    for body in [out.request.as_mut(), out.response.as_mut()].into_iter().flatten() {
        crate::traffic::redact_traffic_body(body, &secrets);
        for value in body.headers.values_mut() {
            if secrets.iter().any(|s| !s.is_empty() && value.contains(s.as_str())) {
                *value = crate::traffic::redact_secret_text(value, &secrets);
            }
        }
    }
    out
}

pub fn http_request_poc_from_detail(detail: &TrafficDetail) -> Option<String> {
    let owned = redact_detail_for_poc(detail);
    let detail = &owned;
    let req = detail.request.as_ref()?;
    if req.body_unavailable || req.body_partial || req.body_truncated {
        return None;
    }
    let method = sanitize_http_method(&detail.summary.method);
    let mut path = {
        let raw = detail.summary.path.trim();
        if raw.is_empty() || raw.starts_with("http://") || raw.starts_with("https://") {
            http_path_from_url(&detail.summary.url)
        } else if raw.starts_with('/') {
            raw.to_string()
        } else {
            format!("/{raw}")
        }
    };
    // Ensure the request target carries the query string even if the stored path omitted it.
    if !path.contains('?')
        && let Some(query) = http_query_from_url(&detail.summary.url)
    {
        path.push('?');
        path.push_str(&query);
    }
    let path = encode_path_ws_control(&path);
    // Decode the request body; binary or non-UTF-8 bodies cannot be embedded in a text packet.
    let body_text: Option<String> = match (&req.body, req.body_encoding) {
        (Some(raw), _) if raw.is_empty() => None,
        (Some(raw), BodyEncoding::Text) => {
            if raw.contains('\0') {
                return None;
            }
            Some(raw.clone())
        }
        (Some(raw), BodyEncoding::Base64) => {
            let bytes = base64_decode(raw).ok()?;
            if bytes.is_empty() {
                None
            } else {
                let text = String::from_utf8(bytes).ok()?;
                if text.contains('\0') {
                    return None;
                }
                Some(text)
            }
        }
        (None, _) => None,
    };

    let mut headers: Vec<String> = Vec::new();
    let mut host: Option<String> = None;
    for (name, value) in &req.headers {
        let name = name.trim();
        if name.is_empty() || name.starts_with(':') || !is_http_token(name) {
            continue;
        }
        // Content-Length is recomputed from the body; a captured chunked encoding header would
        // make an unchunked raw packet invalid, so both are replaced by an exact length.
        // Content-Encoding is dropped too: captured bodies are stored decoded, so forwarding
        // `Content-Encoding: gzip` with a plaintext body makes the packet unreproducible.
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-encoding")
        {
            continue;
        }
        // Redacted credential placeholders (`Cookie: [REDACTED]`, ...) are omitted rather than
        // emitted as fake credentials that would fail on replay.
        if is_redacted_header_value(value) {
            continue;
        }
        let clean = sanitize_header_value(value);
        if name.eq_ignore_ascii_case("host") {
            let clean_host = strip_ws_control(&clean);
            if !clean_host.is_empty() {
                host = Some(format!("Host: {clean_host}"));
            }
        } else {
            headers.push(format!("{name}: {clean}"));
        }
    }
    let host = host.or_else(|| {
        let from_url = http_host_from_url(&detail.summary.url);
        let host = if from_url.is_empty() {
            strip_ws_control(detail.summary.host.trim())
        } else {
            from_url
        };
        (!host.is_empty()).then(|| format!("Host: {host}"))
    });

    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("{method} {path} HTTP/1.1"));
    if let Some(host) = host {
        lines.push(host);
    }
    lines.extend(headers);
    if let Some(body) = &body_text {
        lines.push(format!("Content-Length: {}", body.len()));
    }
    let mut out = lines.join("\r\n");
    out.push_str("\r\n\r\n");
    if let Some(body) = body_text {
        out.push_str(&body);
    }
    Some(out)
}

/// Names of request headers whose stored value is a redaction placeholder.
fn redacted_request_header_names(detail: &TrafficDetail) -> Vec<String> {
    detail
        .request
        .as_ref()
        .map(|req| {
            req.headers
                .iter()
                .filter(|(k, v)| {
                    !k.trim().is_empty()
                        && !k.eq_ignore_ascii_case("content-encoding")
                        && is_redacted_header_value(v)
                })
                .map(|(k, _)| k.trim().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Build a directly reproducible PoC from a captured traffic entry: prefer a raw HTTP/1.1
/// request packet ([`http_request_poc_from_detail`], pasteable into Burp Repeater / Yakit and
/// other HTTP clients); fall back to a runnable curl command ([`curl_poc_from_detail`]) when no
/// text HTTP packet can be built (missing/partial/truncated/binary body) or when captured
/// credential headers were redacted (the curl form carries a `# NOTE:` telling the user which
/// headers to fill in).
pub fn repro_poc_from_detail(detail: &TrafficDetail) -> String {
    if !redacted_request_header_names(detail).is_empty() {
        return curl_poc_from_detail(detail);
    }
    http_request_poc_from_detail(detail).unwrap_or_else(|| curl_poc_from_detail(detail))
}

/// Build a directly reproducible curl PoC from a captured traffic entry (method, URL, request
/// headers and body, including a preserved `Host` header for virtual-host targets). Reuses the
/// traffic export's [`crate::traffic::export::curl_command`] so binary bodies are handled the
/// same way; incomplete/unavailable/truncated request bodies get a prepended warning comment.
/// Redacted credential headers and a stale `Content-Encoding` are stripped with a clear note.
///
/// WebSocket entries (`method == "WS"` or a `ws://` / `wss://` URL) have no HTTP request
/// details to replay, so they get a readable note pointing at websocat/wscat instead of an
/// unusable `curl -X 'WS'` command.
pub fn curl_poc_from_detail(detail: &TrafficDetail) -> String {
    let owned = redact_detail_for_poc(detail);
    let detail = &owned;
    let method = detail.summary.method.trim();
    let url = detail.summary.url.trim();
    let ws_scheme = url.split_once("://").is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("ws") || scheme.eq_ignore_ascii_case("wss")
    });
    if method.eq_ignore_ascii_case("WS") || ws_scheme {
        let target = if url.is_empty() { "<url>" } else { url };
        return format!("# NOTE: WebSocket 条目无 HTTP 请求详情，请使用 websocat/wscat 连接 {target}");
    }
    let mut sanitized = detail.clone();
    let mut redacted_names = Vec::new();
    let mut had_content_encoding = false;
    if let Some(req) = sanitized.request.as_mut() {
        req.headers.retain(|name, value| {
            if name.eq_ignore_ascii_case("content-encoding") {
                had_content_encoding = true;
                return false;
            }
            if is_redacted_header_value(value) {
                redacted_names.push(name.trim().to_string());
                return false;
            }
            true
        });
    }
    let mut cmd = crate::traffic::export::curl_command(&sanitized);
    let mut notes: Vec<String> = Vec::new();
    if !redacted_names.is_empty() {
        notes.push(format!(
            "# NOTE: 以下请求头已脱敏，执行前请补全真实凭据: {}",
            redacted_names.join(", ")
        ));
    }
    if had_content_encoding {
        notes.push("# NOTE: 已移除 Content-Encoding（抓包请求体为解码后的明文）".to_string());
    }
    match &detail.request {
        Some(req) => {
            // `curl_command` drops `Host`; a PoC against a virtual host needs it to reproduce
            // the same virtual host even when the URL uses an IP address.
            if let Some((_, host)) = req
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("host"))
                .filter(|(_, host)| !is_redacted_header_value(host))
            {
                let clean = host.replace(['\r', '\n'], " ");
                cmd.push_str(&format!(
                    " -H {}",
                    crate::traffic::export::shell_single_quote(&format!("Host: {}", clean.trim()))
                ));
            }
            if req.body_partial || req.body_unavailable {
                notes.push("# NOTE: 抓包请求体不完整或未捕获，执行前请补全请求体".to_string());
            }
            if req.body_truncated {
                notes.push("# NOTE: 抓包请求体已被截断，执行前请补全请求体".to_string());
            }
        }
        None => {
            notes.push("# NOTE: 该流量条目没有捕获到请求详情（headers/body），执行前请补全".to_string());
        }
    }
    if notes.is_empty() {
        cmd
    } else {
        format!("{}\n{cmd}", notes.join("\n"))
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Next id in the synthetic manual traffic-id range (wraps around the reserved span).
fn next_manual_traffic_id(id: u64) -> u64 {
    let offset = id.saturating_sub(MANUAL_TRAFFIC_ID_BASE) % MANUAL_TRAFFIC_ID_SPAN;
    MANUAL_TRAFFIC_ID_BASE + ((offset + 1) % MANUAL_TRAFFIC_ID_SPAN)
}

/// Deterministic synthetic traffic_id from `(method, url, category, param)` so re-recording the
/// same finding upserts instead of creating duplicates. Always inside the reserved manual range.
///
/// `param` is matched case-sensitively (`userId` and `userid` are distinct parameters); the
/// `(method, url, category, param)` hash collision case is resolved by linear probing in
/// [`VulnStore::add_or_update`]. Unattributed (`None` project) callers use this legacy hash;
/// project-attributed callers must use [`manual_traffic_id_for_project`] so different projects
/// never share a synthetic id for the same URL (BUG-44).
pub fn manual_traffic_id(method: &str, url: &str, category: &str, param: Option<&str>) -> u64 {
    manual_traffic_id_for_project(None, method, url, category, param)
}

/// Project-aware variant of [`manual_traffic_id`]: `project_id` (trimmed) is part of the hash
/// input, so two projects finding the same URL/method/category/param get distinct synthetic ids
/// and never overwrite each other's records.
pub fn manual_traffic_id_for_project(
    project_id: Option<&str>,
    method: &str,
    url: &str,
    category: &str,
    param: Option<&str>,
) -> u64 {
    let project = project_id.map(str::trim).unwrap_or_default();
    let method = method.trim().to_ascii_uppercase();
    let url = url.trim();
    let category = category.trim().to_ascii_lowercase();
    let param = param.map(|p| p.trim()).unwrap_or_default();
    let key = if project.is_empty() {
        format!("{method}\n{url}\n{category}\n{param}")
    } else {
        format!("{project}\n{method}\n{url}\n{category}\n{param}")
    };
    fnv1a64(key.as_bytes()) % MANUAL_TRAFFIC_ID_SPAN + MANUAL_TRAFFIC_ID_BASE
}

/// Canonical vulnerability categories and their display labels (fixed order).
pub const VULN_CATEGORIES: &[(&str, &str)] = &[
    ("sqli", "SQL 注入"),
    ("xss", "XSS"),
    ("ssrf", "SSRF"),
    ("idor", "越权/IDOR"),
    ("auth_bypass", "认证绕过"),
    ("cmd_injection", "命令注入"),
    ("path_traversal", "路径穿越"),
    ("upload", "文件上传"),
    ("info_leak", "信息泄露"),
    ("csrf", "CSRF"),
    ("other", "其他"),
];

/// Canonical category keys in fixed order.
pub const VULN_CATEGORY_KEYS: &[&str] = &[
    "sqli",
    "xss",
    "ssrf",
    "idor",
    "auth_bypass",
    "cmd_injection",
    "path_traversal",
    "upload",
    "info_leak",
    "csrf",
    "other",
];

/// Canonical verdicts and their display labels (fixed order).
pub const VULN_VERDICTS: &[(&str, &str)] = &[
    ("confirmed", "已确认"),
    ("suspected", "可疑"),
    ("not_vulnerable", "未发现"),
    ("skipped", "跳过"),
];

/// Canonical verdict keys in fixed order.
pub const VULN_VERDICT_KEYS: &[&str] = &["confirmed", "suspected", "not_vulnerable", "skipped"];

/// Allowed confidence levels.
pub const VULN_CONFIDENCES: &[&str] = &["low", "medium", "high"];

/// Normalize a category string to its canonical key (trim + lowercase).
pub fn normalize_category(input: &str) -> Option<&'static str> {
    let key = input.trim().to_ascii_lowercase();
    VULN_CATEGORIES
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(k, _)| *k)
}

/// Display label for a canonical category key (trim + case-insensitive lookup).
pub fn vuln_category_label(cat: &str) -> Option<&'static str> {
    let key = cat.trim().to_ascii_lowercase();
    VULN_CATEGORIES
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, label)| *label)
}

/// Validate/normalize a category key, returning a canonical key or an error message.
pub fn validate_category(input: &str) -> Result<String, String> {
    match normalize_category(input) {
        Some(cat) => Ok(cat.to_string()),
        None => Err(format!(
            "invalid vulnerability category `{}` (expected one of: {})",
            input.trim(),
            VULN_CATEGORY_KEYS.join(", ")
        )),
    }
}

/// Normalize a verdict string to its canonical key (trim + lowercase).
pub fn normalize_verdict(input: &str) -> Option<&'static str> {
    let key = input.trim().to_ascii_lowercase();
    VULN_VERDICTS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(k, _)| *k)
}

/// Display label for a canonical verdict key (trim + case-insensitive lookup).
pub fn vuln_verdict_label(verdict: &str) -> Option<&'static str> {
    let key = verdict.trim().to_ascii_lowercase();
    VULN_VERDICTS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, label)| *label)
}

/// Validate/normalize a verdict key, returning a canonical key or an error message.
pub fn validate_verdict(input: &str) -> Result<String, String> {
    match normalize_verdict(input) {
        Some(verdict) => Ok(verdict.to_string()),
        None => Err(format!(
            "invalid vulnerability verdict `{}` (expected one of: confirmed, suspected, not_vulnerable, skipped)",
            input.trim()
        )),
    }
}

/// Normalize a confidence string (trim + lowercase).
pub fn normalize_confidence(input: &str) -> Option<&'static str> {
    let key = input.trim().to_ascii_lowercase();
    VULN_CONFIDENCES.iter().copied().find(|c| *c == key)
}

/// Validate/normalize a confidence level, returning a canonical level or an error message.
pub fn validate_confidence(input: &str) -> Result<String, String> {
    match normalize_confidence(input) {
        Some(conf) => Ok(conf.to_string()),
        None => Err(format!(
            "invalid vulnerability confidence `{}` (expected one of: low, medium, high)",
            input.trim()
        )),
    }
}

/// Default JSONL path (`<oxsy_home>/vulns/vulns.jsonl`).
pub fn default_vuln_persist_path() -> PathBuf {
    match crate::config::oxsy_home_dir() {
        Some(home) => home.join("vulns").join("vulns.jsonl"),
        None => std::env::temp_dir().join("oxsy-vulns").join("vulns.jsonl"),
    }
}

/// One vulnerability/finding annotation attached to a captured traffic entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnRecord {
    pub id: u64,
    pub traffic_id: u64,
    #[serde(default)]
    pub related_traffic_ids: Vec<u64>,
    #[serde(default)]
    pub session_id: Option<String>,
    /// Owning project id (`None` = unattributed, e.g. manually created legacy records).
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    pub category: String,
    #[serde(default)]
    pub category_label: String,
    pub verdict: String,
    #[serde(default)]
    pub confidence: Option<String>,
    #[serde(default)]
    pub param: Option<String>,
    #[serde(default)]
    pub payload: Option<String>,
    /// Ready-to-run proof of concept (copy-pasteable curl command or standalone script) that
    /// reproduces the finding against the target. Always populated for new records: an
    /// explicit `poc` is preserved, otherwise it is generated from the captured traffic
    /// request (full method/URL/headers/body) or a minimal curl for manual records.
    #[serde(default)]
    pub poc: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
}

/// Input for creating or upserting a vulnerability annotation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewVuln {
    pub traffic_id: u64,
    pub related_traffic_ids: Vec<u64>,
    pub session_id: Option<String>,
    pub project_id: Option<String>,
    pub owner: Option<String>,
    pub category: String,
    pub verdict: String,
    pub confidence: Option<String>,
    pub param: Option<String>,
    pub payload: Option<String>,
    pub poc: Option<String>,
    pub note: Option<String>,
    pub url: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub author: Option<String>,
}

/// Snapshot of the primary traffic entry metadata copied onto a vulnerability record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub url: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub session_id: Option<String>,
    pub project_id: Option<String>,
    pub owner: Option<String>,
}

impl TrafficSnapshot {
    pub fn from_summary(summary: &TrafficSummary) -> Self {
        let clean = |s: &str| {
            if s.trim().is_empty() {
                None
            } else {
                Some(s.to_string())
            }
        };
        Self {
            url: clean(&summary.url),
            method: clean(&summary.method),
            path: clean(&summary.path),
            session_id: summary
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            project_id: summary
                .project_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            owner: summary
                .owner
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        }
    }

    pub fn from_detail(detail: &TrafficDetail) -> Self {
        Self::from_summary(&detail.summary)
    }
}

/// Partial update for an existing record (`None` = leave unchanged; list a field in `clear`
/// to explicitly reset an optional field to `None`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VulnPatch {
    pub category: Option<String>,
    pub verdict: Option<String>,
    pub confidence: Option<String>,
    pub param: Option<String>,
    pub payload: Option<String>,
    pub poc: Option<String>,
    pub note: Option<String>,
    pub related_traffic_ids: Option<Vec<u64>>,
    /// Deprecated / rejected: `project_id` is immutable after creation (`BUG-41`). Passing
    /// `Some` here makes [`VulnStore::update`] return [`VulnUpdateError::ProjectIdImmutable`].
    pub project_id: Option<String>,
    /// Deprecated / rejected: clearing `project_id` is immutable-violating (`BUG-41`).
    pub clear_project: bool,
    /// Optional field names explicitly cleared (`confidence`, `param`, `payload`, `poc`, `note`).
    pub clear: Vec<String>,
}

/// Filter + pagination for [`VulnStore::list`]/[`VulnStore::list_with_categories`].
/// `offset`/`limit` affect only returned items; facet counts ignore them and each drop their
/// own dimension (`counts` drops `verdict`, `categories` drops `category`).
///
/// `unassigned = true` selects records without an owning project (`project_id = None`) and
/// takes precedence over `project_id` (matching the usage ledger's `unassigned` semantics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnFilter {
    pub session_id: Option<String>,
    pub project_id: Option<String>,
    pub unassigned: bool,
    pub traffic_id: Option<u64>,
    pub category: Option<String>,
    pub verdict: Option<String>,
    pub q: Option<String>,
    pub offset: usize,
    pub limit: usize,
}

impl Default for VulnFilter {
    fn default() -> Self {
        Self {
            session_id: None,
            project_id: None,
            unassigned: false,
            traffic_id: None,
            category: None,
            verdict: None,
            q: None,
            offset: 0,
            limit: 200,
        }
    }
}

/// Error returned by [`VulnStore::update`]. The web layer maps variants to HTTP status codes
/// (`Invalid` → 400, `CategoryConflict` / `ManualCategoryLocked` → 409 with a stable `code`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VulnUpdateError {
    /// Invalid patch value (category/verdict/confidence), before any mutation.
    Invalid(String),
    /// Changing `category` would collide with another record of the same primary `traffic_id`.
    CategoryConflict {
        traffic_id: u64,
        category: String,
        existing_id: u64,
    },
    /// Manual records use a synthetic `traffic_id` derived from method/url/category/param, so
    /// changing `category` would break the id ↔ record invariant.
    ManualCategoryLocked,
    /// `project_id` cannot be changed or cleared after a record is created (BUG-41).
    ProjectIdImmutable,
}

impl VulnUpdateError {
    /// Stable machine-readable error code for the HTTP API (`None` for generic validation errors).
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Invalid(_) => None,
            Self::CategoryConflict { .. } => Some("category_conflict"),
            Self::ManualCategoryLocked => Some("manual_category_locked"),
            Self::ProjectIdImmutable => Some("project_id_immutable"),
        }
    }
}

impl std::fmt::Display for VulnUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(msg) => f.write_str(msg),
            Self::ProjectIdImmutable => f.write_str(
                "project_id is immutable after creation and cannot be changed or cleared; delete and re-create the record under the target project instead",
            ),
            Self::CategoryConflict {
                traffic_id,
                category,
                existing_id,
            } => write!(
                f,
                "traffic entry {traffic_id} already has a vulnerability record for category `{category}` (id {existing_id}); delete or change that record first"
            ),
            Self::ManualCategoryLocked => f.write_str(
                "category cannot be changed on a manual record: its synthetic traffic_id is derived from method, url, category and param; delete and re-create the finding instead",
            ),
        }
    }
}

impl std::error::Error for VulnUpdateError {}

/// Aggregate counts by verdict over a filtered (non-paginated) record set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnCounts {
    pub total: usize,
    pub confirmed: usize,
    pub suspected: usize,
    pub not_vulnerable: usize,
    pub skipped: usize,
}

/// SSE payload for `/api/vulns/stream`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnStreamEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<VulnRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counts: Option<VulnCounts>,
}

#[derive(Default)]
struct VulnInner {
    next_id: u64,
    records: Vec<VulnRecord>,
}

/// Thread-safe vulnerability annotation store with optional atomic JSONL persistence.
pub struct VulnStore {
    persist_path: Option<PathBuf>,
    inner: StdMutex<VulnInner>,
    /// Serializes disk snapshots so an older snapshot can never overwrite a newer one; also lets
    /// mutations release `inner` before doing the (expensive) serialization + write.
    persist_lock: StdMutex<()>,
    events: broadcast::Sender<VulnStreamEvent>,
}

impl std::fmt::Debug for VulnStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VulnStore")
            .field("persist_path", &self.persist_path)
            .field("len", &self.len())
            .finish()
    }
}

fn clean_opt(value: Option<String>) -> Option<String> {
    value.filter(|s| !s.trim().is_empty())
}

fn clean_related(ids: impl IntoIterator<Item = u64>, primary: u64) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    for id in ids {
        if id == primary || out.contains(&id) {
            continue;
        }
        out.push(id);
    }
    out
}

fn record_matches_traffic(record: &VulnRecord, traffic_id: u64) -> bool {
    record.traffic_id == traffic_id || record.related_traffic_ids.contains(&traffic_id)
}

fn record_search_text(record: &VulnRecord) -> String {
    let mut parts: Vec<String> = Vec::new();
    let push = |parts: &mut Vec<String>, s: &str| parts.push(s.to_lowercase());
    push(&mut parts, &record.category);
    push(&mut parts, &record.category_label);
    push(&mut parts, &record.verdict);
    if let Some(label) = vuln_verdict_label(&record.verdict) {
        push(&mut parts, label);
    }
    for field in [
        &record.confidence,
        &record.param,
        &record.payload,
        &record.poc,
        &record.note,
        &record.url,
        &record.method,
        &record.path,
        &record.author,
        &record.owner,
        &record.session_id,
        &record.project_id,
    ] {
        if let Some(v) = field {
            push(&mut parts, v);
        }
    }
    parts.push(record.traffic_id.to_string());
    for id in &record.related_traffic_ids {
        parts.push(id.to_string());
    }
    parts.join("\n")
}

fn matches_filter(record: &VulnRecord, filter: &VulnFilter) -> bool {
    if let Some(sid) = filter
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && record.session_id.as_deref() != Some(sid)
    {
        return false;
    }
    if filter.unassigned {
        // `unassigned=true` takes precedence over `project_id` (mirrors `UsageFilter`).
        if record.project_id.is_some() {
            return false;
        }
    } else if let Some(pid) = filter
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && record.project_id.as_deref() != Some(pid)
    {
        return false;
    }
    if let Some(traffic_id) = filter.traffic_id
        && !record_matches_traffic(record, traffic_id)
    {
        return false;
    }
    if let Some(cat) = filter
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let wanted = normalize_category(cat)
            .map(str::to_string)
            .unwrap_or_else(|| cat.to_ascii_lowercase());
        if record.category != wanted {
            return false;
        }
    }
    if let Some(verdict) = filter
        .verdict
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let wanted = normalize_verdict(verdict)
            .map(str::to_string)
            .unwrap_or_else(|| verdict.to_ascii_lowercase());
        if record.verdict != wanted {
            return false;
        }
    }
    if let Some(q) = filter
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let needle = q.to_lowercase();
        if !record_search_text(record).contains(&needle) {
            return false;
        }
    }
    true
}

fn sort_records(records: &mut [VulnRecord]) {
    records.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| b.id.cmp(&a.id))
    });
}

/// Atomically persist `records` as sorted JSONL. Writes a unique sibling temp file, fsyncs it
/// and renames it over `path` with brief retries (Windows can reject the rename while another
/// handle is open). The destination is NEVER truncated/overwritten in place: on failure the
/// previous file stays intact and the temp file is removed.
fn persist_records(path: &Option<PathBuf>, records: &[VulnRecord]) -> Result<(), String> {
    let Some(path) = path else { return Ok(()) };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create vulns persistence dir {}: {err}", parent.display()))?;
    }
    let sorted_in_place = records.windows(2).all(|w| w[0].id <= w[1].id);
    let mut content = String::new();
    if sorted_in_place {
        for record in records {
            let json = serde_json::to_string(record)
                .map_err(|err| format!("cannot serialize vulnerability record: {err}"))?;
            content.push_str(&json);
            content.push('\n');
        }
    } else {
        let mut sorted: Vec<&VulnRecord> = records.iter().collect();
        sorted.sort_by_key(|r| r.id);
        for record in sorted {
            let json = serde_json::to_string(record)
                .map_err(|err| format!("cannot serialize vulnerability record: {err}"))?;
            content.push_str(&json);
            content.push('\n');
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vulns.jsonl");
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}", uuid::Uuid::new_v4().simple()));
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("failed to write vulns temp file {}: {err}", tmp.display()));
    }
    const ATTEMPTS: u32 = 5;
    let mut last_err: Option<std::io::Error> = None;
    for attempt in 0..ATTEMPTS {
        match std::fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(5 * u64::from(attempt + 1)));
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(format!(
        "failed to atomically replace {}: {}",
        path.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "rename failed".to_string())
    ))
}

impl VulnStore {
    /// Create a store, loading existing records from `persist_path` when provided.
    pub fn new(persist_path: Option<PathBuf>) -> Self {
        let store = Self {
            persist_path,
            inner: StdMutex::new(VulnInner {
                next_id: 1,
                records: Vec::new(),
            }),
            persist_lock: StdMutex::new(()),
            events: broadcast::channel(VULN_EVENT_CHANNEL_CAP).0,
        };
        store.load_persisted();
        store
    }

    /// Persist the current records and release the inner lock. A snapshot is cloned while the
    /// inner lock is held (cheap compared to JSON serialization), then serialized/written
    /// outside it under `persist_lock`, whose ordering prevents stale snapshots from winning.
    /// Persistence failures are logged loudly; the in-memory mutation remains applied.
    fn commit(&self, guard: std::sync::MutexGuard<'_, VulnInner>) {
        if self.persist_path.is_none() {
            drop(guard);
            return;
        }
        let persist_guard = self.persist_lock.lock().unwrap_or_else(|p| p.into_inner());
        let records = guard.records.clone();
        drop(guard);
        if let Err(err) = persist_records(&self.persist_path, &records) {
            tracing::error!(
                path = ?self.persist_path,
                %err,
                "failed to persist vulnerabilities JSONL"
            );
        }
        drop(persist_guard);
    }

    pub fn persist_path(&self) -> Option<&Path> {
        self.persist_path.as_deref()
    }

    fn load_persisted(&self) {
        let Some(path) = &self.persist_path else { return };
        let Ok(file) = std::fs::File::open(path) else { return };
        let reader = BufReader::new(file);
        let mut by_id: HashMap<u64, VulnRecord> = HashMap::new();
        for line in reader.lines() {
            let Ok(line) = line else {
                // Stop on IO errors (e.g. persist_path pointing at a directory) instead of
                // spinning forever on a non-advancing reader.
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(mut record) = serde_json::from_str::<VulnRecord>(trimmed) else {
                continue;
            };
            let Some(category) = normalize_category(&record.category) else {
                continue;
            };
            let Some(verdict) = normalize_verdict(&record.verdict) else {
                continue;
            };
            record.category = category.to_string();
            record.category_label = vuln_category_label(category).unwrap_or("").to_string();
            record.verdict = verdict.to_string();
            if let Some(conf) = record.confidence.as_deref() {
                record.confidence = normalize_confidence(conf).map(str::to_string);
            }
            record.related_traffic_ids =
                clean_related(record.related_traffic_ids, record.traffic_id);
            if record.created_at == 0 {
                record.created_at = record.updated_at;
            }
            if record.updated_at == 0 {
                record.updated_at = record.created_at;
            }
            by_id.insert(record.id, record);
        }
        let mut records: Vec<VulnRecord> = by_id.into_values().collect();
        records.sort_by_key(|r| r.id);
        let max_id = records.iter().map(|r| r.id).max().unwrap_or(0);
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.records = records;
        guard.next_id = max_id.saturating_add(1).max(1);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<VulnStreamEvent> {
        self.events.subscribe()
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .records
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, id: u64) -> Option<VulnRecord> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.records.iter().find(|r| r.id == id).cloned()
    }

    fn emit(&self, action: &str, item: Option<VulnRecord>, id: Option<u64>) {
        let _ = self.events.send(VulnStreamEvent {
            event_type: "vulns".to_string(),
            action: action.to_string(),
            item,
            id,
            counts: None,
        });
    }

    /// Create a new record, or update the existing record with the same
    /// `(primary traffic_id, category)` pair. Returns `(record, updated)`.
    ///
    /// A non-empty `new.poc` is treated as an explicit, caller-provided PoC and always
    /// overwrites the stored one on upsert.
    pub fn add_or_update(
        &self,
        new: NewVuln,
        snapshot: TrafficSnapshot,
    ) -> Result<(VulnRecord, bool), String> {
        self.add_or_update_inner(new, snapshot, false)
    }

    /// Like [`VulnStore::add_or_update`], but `new.poc` is an automatically generated PoC:
    /// on upsert it only fills a missing/blank stored `poc`, never overwriting an existing
    /// non-empty PoC (so repeated annotate/POST calls without an explicit `poc` keep a
    /// hand-written or previously stored PoC). New records store the auto-generated PoC.
    pub fn add_or_update_auto_poc(
        &self,
        new: NewVuln,
        snapshot: TrafficSnapshot,
    ) -> Result<(VulnRecord, bool), String> {
        self.add_or_update_inner(new, snapshot, true)
    }

    fn add_or_update_inner(
        &self,
        new: NewVuln,
        snapshot: TrafficSnapshot,
        poc_is_auto: bool,
    ) -> Result<(VulnRecord, bool), String> {
        let category = validate_category(&new.category)?;
        let verdict = validate_verdict(&new.verdict)?;
        let confidence = match clean_opt(new.confidence.clone()) {
            Some(c) => Some(validate_confidence(&c)?),
            None => None,
        };
        let category_label = vuln_category_label(&category).unwrap_or("").to_string();

        let param = new
            .param
            .clone()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let payload = clean_opt(new.payload.clone());
        let poc = clean_opt(new.poc.clone());
        let note = clean_opt(new.note.clone());
        let author = clean_opt(new.author.clone());
        let explicit_session = clean_opt(new.session_id.clone());
        let explicit_project = clean_opt(new.project_id.clone());
        let explicit_owner = clean_opt(new.owner.clone());
        let explicit_url = clean_opt(new.url.clone());
        let explicit_method = clean_opt(new.method.clone());
        let explicit_path = clean_opt(new.path.clone());

        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());

        // Manual (synthetic) ids derive from `(project_id, method, url, category, param)`.
        // Hash collisions (and legacy ids from other projects) are resolved by linear
        // probing: only a record with the same project + finding identity (url/method/param)
        // is treated as an upsert, otherwise the next free id is used (BUG-44).
        let manual_project = explicit_project.clone().or_else(|| snapshot.project_id.clone());
        let manual_project_norm = manual_project
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty());
        let mut traffic_id = new.traffic_id;
        if is_manual_traffic_id(traffic_id) {
            let want_url = explicit_url.clone().or_else(|| snapshot.url.clone());
            let want_method = explicit_method.clone().or_else(|| snapshot.method.clone());
            let want_param = param.clone();
            let mut candidate = traffic_id;
            let mut resolved = false;
            for _ in 0..10_000u32 {
                match guard
                    .records
                    .iter()
                    .find(|r| r.traffic_id == candidate && r.category == category)
                {
                    Some(existing) => {
                        let existing_project = existing
                            .project_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|p| !p.is_empty());
                        if existing.url == want_url
                            && existing.method == want_method
                            && existing.param == want_param
                            && existing_project == manual_project_norm
                        {
                            traffic_id = candidate;
                            resolved = true;
                            break;
                        }
                        candidate = next_manual_traffic_id(candidate);
                    }
                    None => {
                        traffic_id = candidate;
                        resolved = true;
                        break;
                    }
                }
            }
            if !resolved {
                return Err("manual traffic_id space exhausted while probing collisions".to_string());
            }
        }
        let related = clean_related(new.related_traffic_ids.iter().copied(), traffic_id);

        if let Some(idx) = guard
            .records
            .iter()
            .position(|r| r.traffic_id == traffic_id && r.category == category)
        {
            // Ownership gate (BUG-27): an existing project-owned record must not be overwritten
            // by a different project or by a caller without a project (same traffic_id +
            // category is not proof of ownership).
            if let Some(existing_project) = guard.records[idx]
                .project_id
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                let incoming_project = explicit_project
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .or_else(|| {
                        snapshot
                            .project_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|p| !p.is_empty())
                    });
                if incoming_project != Some(existing_project) {
                    return Err(format!(
                        "vulnerability record #{} (traffic_id={traffic_id}, category={category}) belongs to project `{existing_project}` and cannot be overwritten under project `{}`",
                        guard.records[idx].id,
                        incoming_project.unwrap_or("<none>")
                    ));
                }
            }
            let updated_record = {
                let record = &mut guard.records[idx];
                record.verdict = verdict;
                if confidence.is_some() {
                    record.confidence = confidence;
                }
                if let Some(v) = param {
                    record.param = Some(v);
                }
                if let Some(v) = payload {
                    record.payload = Some(v);
                }
                if let Some(v) = poc {
                    let existing_blank = record
                        .poc
                        .as_deref()
                        .map_or(true, |existing| existing.trim().is_empty());
                    if !poc_is_auto || existing_blank {
                        record.poc = Some(v);
                    }
                }
                if let Some(v) = note {
                    record.note = Some(v);
                }
                record.category_label = category_label;
                for id in related {
                    if id != record.traffic_id && !record.related_traffic_ids.contains(&id) {
                        record.related_traffic_ids.push(id);
                    }
                }
                if record.session_id.is_none() {
                    record.session_id = explicit_session.or_else(|| snapshot.session_id.clone());
                }
                if record.project_id.is_none() {
                    record.project_id = explicit_project.or_else(|| snapshot.project_id.clone());
                }
                if record.owner.is_none() {
                    record.owner = explicit_owner.or_else(|| snapshot.owner.clone());
                }
                if record.url.is_none() {
                    record.url = explicit_url.or_else(|| snapshot.url.clone());
                }
                if record.method.is_none() {
                    record.method = explicit_method.or_else(|| snapshot.method.clone());
                }
                if record.path.is_none() {
                    record.path = explicit_path.or_else(|| snapshot.path.clone());
                }
                if record.author.is_none() {
                    record.author = author;
                }
                let now = now_unix_ms();
                record.updated_at = if now > record.updated_at {
                    now
                } else {
                    record.updated_at.saturating_add(1)
                };
                record.clone()
            };
            self.commit(guard);
            self.emit("update", Some(updated_record.clone()), Some(updated_record.id));
            return Ok((updated_record, true));
        }

        let id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1).max(1);
        let now = now_unix_ms();
        let record = VulnRecord {
            id,
            traffic_id,
            related_traffic_ids: related,
            session_id: explicit_session.or_else(|| snapshot.session_id.clone()),
            project_id: explicit_project.or_else(|| snapshot.project_id.clone()),
            owner: explicit_owner.or_else(|| snapshot.owner.clone()),
            category,
            category_label,
            verdict,
            confidence,
            param,
            payload,
            poc,
            note,
            url: explicit_url.or_else(|| snapshot.url.clone()),
            method: explicit_method.or_else(|| snapshot.method.clone()),
            path: explicit_path.or_else(|| snapshot.path.clone()),
            author,
            created_at: now,
            updated_at: now,
        };
        guard.records.push(record.clone());
        self.commit(guard);
        self.emit("new", Some(record.clone()), Some(record.id));
        Ok((record, false))
    }

    /// Apply a partial update by id. `Ok(None)` when no record has that id; `Err` on invalid
    /// patch values (before any mutation).
    ///
    /// Category changes are restricted to keep the `(traffic_id, category)` key unique:
    /// * manual records (synthetic `traffic_id`) reject any category change with
    ///   [`VulnUpdateError::ManualCategoryLocked`];
    /// * captured-traffic records reject a change that would collide with another record for
    ///   the same `traffic_id` with [`VulnUpdateError::CategoryConflict`].
    /// Setting the category to its current value is always a no-op.
    pub fn update(&self, id: u64, patch: VulnPatch) -> Result<Option<VulnRecord>, VulnUpdateError> {
        let invalid = |msg: String| VulnUpdateError::Invalid(msg);
        let category = match patch.category.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(validate_category(raw).map_err(invalid)?),
            None => None,
        };
        let verdict = match patch.verdict.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(validate_verdict(raw).map_err(invalid)?),
            None => None,
        };
        if patch.project_id.is_some() || patch.clear_project {
            return Err(VulnUpdateError::ProjectIdImmutable);
        }
        let confidence = match clean_opt(patch.confidence.clone()) {
            Some(raw) => Some(Some(validate_confidence(&raw).map_err(invalid)?)),
            None => None,
        };
        let clear = |name: &str| patch.clear.iter().any(|c| c == name);

        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(idx) = guard.records.iter().position(|r| r.id == id) else {
            return Ok(None);
        };

        let has_change = category.is_some()
            || verdict.is_some()
            || confidence.is_some()
            || patch.param.is_some()
            || patch.payload.is_some()
            || patch.poc.is_some()
            || patch.note.is_some()
            || patch.related_traffic_ids.is_some()
            || clear("confidence")
            || clear("param")
            || clear("payload")
            || clear("poc")
            || clear("note");
        if !has_change {
            return Ok(Some(guard.records[idx].clone()));
        }

        if let Some(cat) = category.as_deref() {
            let current_traffic_id = guard.records[idx].traffic_id;
            let current_category = guard.records[idx].category.as_str();
            if cat != current_category {
                if is_manual_traffic_id(current_traffic_id) {
                    return Err(VulnUpdateError::ManualCategoryLocked);
                }
                if let Some(existing) = guard
                    .records
                    .iter()
                    .enumerate()
                    .find(|(i, r)| {
                        *i != idx && r.traffic_id == current_traffic_id && r.category == cat
                    })
                    .map(|(_, r)| r)
                {
                    return Err(VulnUpdateError::CategoryConflict {
                        traffic_id: current_traffic_id,
                        category: cat.to_string(),
                        existing_id: existing.id,
                    });
                }
            }
        }

        let record = &mut guard.records[idx];
        if let Some(cat) = category {
            record.category_label = vuln_category_label(&cat).unwrap_or("").to_string();
            record.category = cat;
        }
        if let Some(v) = verdict {
            record.verdict = v;
        }
        if clear("confidence") {
            record.confidence = None;
        } else if let Some(conf) = confidence {
            record.confidence = conf;
        }
        if clear("param") {
            record.param = None;
        } else if let Some(v) = patch.param {
            record.param = clean_opt(Some(v));
        }
        if clear("payload") {
            record.payload = None;
        } else if let Some(v) = patch.payload {
            record.payload = clean_opt(Some(v));
        }
        if clear("poc") {
            record.poc = None;
        } else if let Some(v) = patch.poc {
            record.poc = clean_opt(Some(v));
        }
        if clear("note") {
            record.note = None;
        } else if let Some(v) = patch.note {
            record.note = clean_opt(Some(v));
        }
        if let Some(ids) = patch.related_traffic_ids {
            record.related_traffic_ids = clean_related(ids, record.traffic_id);
        }
        let now = now_unix_ms();
        record.updated_at = if now > record.updated_at {
            now
        } else {
            record.updated_at.saturating_add(1)
        };
        let updated = record.clone();
        self.commit(guard);
        self.emit("update", Some(updated.clone()), Some(updated.id));
        Ok(Some(updated))
    }

    /// Fill missing `poc` values for existing records in a single pass (backfill).
    ///
    /// `build` receives each record whose `poc` is `None`/blank and returns the PoC to store
    /// (or `None` to skip it). Records that already have a PoC are left untouched, and
    /// `updated_at` is not changed so library ordering stays stable. The file is rewritten
    /// once; every updated record is broadcast as an `update` event. Returns the number of
    /// updated records.
    pub fn backfill_poc<F>(&self, mut build: F) -> usize
    where
        F: FnMut(&VulnRecord) -> Option<String>,
    {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut changed: Vec<VulnRecord> = Vec::new();
        for record in guard.records.iter_mut() {
            if record.poc.as_deref().is_some_and(|poc| !poc.trim().is_empty()) {
                continue;
            }
            let Some(poc) = build(record).and_then(|value| clean_opt(Some(value))) else {
                continue;
            };
            record.poc = Some(poc);
            changed.push(record.clone());
        }
        if changed.is_empty() {
            drop(guard);
        } else {
            self.commit(guard);
        }
        for record in &changed {
            self.emit("update", Some(record.clone()), Some(record.id));
        }
        changed.len()
    }

    /// Refresh/upgrade PoCs across the whole library in a single pass.
    ///
    /// `build` receives every record and returns the PoC it should have now (or `None` to leave
    /// it alone). A record is only rewritten when the generated value differs from the stored
    /// one, so repeated calls are idempotent and return `0`. `updated_at` is not changed so
    /// library ordering stays stable. The file is rewritten once; every changed record is
    /// broadcast as an `update` event. Returns the number of updated records.
    pub fn refresh_poc<F>(&self, mut build: F) -> usize
    where
        F: FnMut(&VulnRecord) -> Option<String>,
    {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut changed: Vec<VulnRecord> = Vec::new();
        for record in guard.records.iter_mut() {
            let Some(poc) = build(record).and_then(|value| clean_opt(Some(value))) else {
                continue;
            };
            if record
                .poc
                .as_deref()
                .is_some_and(|existing| existing.trim() == poc.trim())
            {
                continue;
            }
            record.poc = Some(poc);
            changed.push(record.clone());
        }
        if changed.is_empty() {
            drop(guard);
        } else {
            self.commit(guard);
        }
        for record in &changed {
            self.emit("update", Some(record.clone()), Some(record.id));
        }
        changed.len()
    }

    /// Delete one record by id; returns whether a record was removed.
    pub fn delete(&self, id: u64) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(pos) = guard.records.iter().position(|r| r.id == id) else {
            return false;
        };
        guard.records.remove(pos);
        self.commit(guard);
        self.emit("delete", None, Some(id));
        true
    }

    /// Remove all records (persisted file is rewritten empty; `next_id` stays monotonic in
    /// memory). Returns the number of removed records.
    pub fn clear(&self) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let removed = guard.records.len();
        guard.records.clear();
        self.commit(guard);
        self.emit("clear", None, None);
        removed
    }

    /// List records matching `filter`, sorted newest first (`updated_at` desc, `id` desc).
    /// Returns `(items after offset/limit, total matches before pagination, verdict facet counts)`.
    ///
    /// `total` applies every filter field. `counts` is a facet: it drops the `verdict` filter
    /// (keeping all other filters) so selecting a verdict does not zero the other buckets.
    pub fn list(&self, filter: &VulnFilter) -> (Vec<VulnRecord>, usize, VulnCounts) {
        let (items, total, counts, _) = self.list_with_categories(filter);
        (items, total, counts)
    }

    /// Like [`VulnStore::list`] but also returns per-category facet counts.
    ///
    /// Facet semantics:
    /// * `items` and `total` apply the full `filter` (including `category` and `verdict`), with
    ///   `offset`/`limit` applied only to `items`; records sort newest first.
    /// * `counts` (verdict facet) counts records matching `filter` with `verdict` dropped;
    ///   `counts.total` is the size of that set (the sum of the four verdict buckets).
    /// * `categories` (category facet) counts records matching `filter` with `category` dropped,
    ///   with zero entries for all canonical category keys.
    ///
    /// Both facets keep every other filter (`session_id`, `project_id`, `traffic_id`, `q`) and
    /// ignore `offset`/`limit`.
    pub fn list_with_categories(
        &self,
        filter: &VulnFilter,
    ) -> (Vec<VulnRecord>, usize, VulnCounts, BTreeMap<String, usize>) {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let verdict_facet = VulnFilter {
            verdict: None,
            ..filter.clone()
        };
        let category_facet = VulnFilter {
            category: None,
            ..filter.clone()
        };
        let mut matched: Vec<VulnRecord> = Vec::new();
        let mut counts = VulnCounts::default();
        let mut categories: BTreeMap<String, usize> = VULN_CATEGORY_KEYS
            .iter()
            .map(|key| (key.to_string(), 0))
            .collect();
        for record in &guard.records {
            if matches_filter(record, filter) {
                matched.push(record.clone());
            }
            if matches_filter(record, &verdict_facet) {
                counts.total += 1;
                match record.verdict.as_str() {
                    "confirmed" => counts.confirmed += 1,
                    "suspected" => counts.suspected += 1,
                    "not_vulnerable" => counts.not_vulnerable += 1,
                    "skipped" => counts.skipped += 1,
                    _ => {}
                }
            }
            if matches_filter(record, &category_facet) {
                if let Some(slot) = categories.get_mut(&record.category) {
                    *slot += 1;
                }
            }
        }
        let total = matched.len();
        sort_records(&mut matched);
        let items = if filter.limit == 0 {
            Vec::new()
        } else {
            let start = filter.offset.min(matched.len());
            let end = start.saturating_add(filter.limit).min(matched.len());
            matched[start..end].to_vec()
        };
        (items, total, counts, categories)
    }

    /// Counts over all records matching `filter` (ignoring `offset`/`limit`).
    ///
    /// This applies `filter` as given and does not drop `verdict`; pass
    /// `VulnFilter { verdict: None, ..filter.clone() }` for verdict facet counts.
    pub fn counts(&self, filter: &VulnFilter) -> VulnCounts {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut counts = VulnCounts::default();
        for record in guard.records.iter().filter(|r| matches_filter(r, filter)) {
            counts.total += 1;
            match record.verdict.as_str() {
                "confirmed" => counts.confirmed += 1,
                "suspected" => counts.suspected += 1,
                "not_vulnerable" => counts.not_vulnerable += 1,
                "skipped" => counts.skipped += 1,
                _ => {}
            }
        }
        counts
    }

    /// Per-category counts over all records matching `filter` (ignoring pagination), including
    /// zero entries for all canonical categories.
    ///
    /// This applies `filter` as given and does not drop `category`; pass
    /// `VulnFilter { category: None, ..filter.clone() }` for category facet counts.
    pub fn category_counts(&self, filter: &VulnFilter) -> BTreeMap<String, usize> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut categories: BTreeMap<String, usize> = VULN_CATEGORY_KEYS
            .iter()
            .map(|key| (key.to_string(), 0))
            .collect();
        for record in guard.records.iter().filter(|r| matches_filter(r, filter)) {
            if let Some(slot) = categories.get_mut(&record.category) {
                *slot += 1;
            }
        }
        categories
    }

    /// Records attached to `traffic_id` (primary match or listed in `related_traffic_ids`),
    /// newest first.
    pub fn list_for_traffic(&self, traffic_id: u64) -> Vec<VulnRecord> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut list: Vec<VulnRecord> = guard
            .records
            .iter()
            .filter(|r| record_matches_traffic(r, traffic_id))
            .cloned()
            .collect();
        sort_records(&mut list);
        list
    }

    /// Number of records attributed to `project_id`.
    pub fn count_by_project(&self, project_id: &str) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .records
            .iter()
            .filter(|r| r.project_id.as_deref() == Some(project_id))
            .count()
    }

    /// Set `project_id` on every record matching `record_ids` (used by startup migration).
    /// Returns the number of records changed; persists and emits an `update` per record.
    pub fn assign_project<'a, I>(&self, record_ids: I, project_id: Option<&str>) -> usize
    where
        I: IntoIterator<Item = &'a u64>,
    {
        let wanted: HashSet<u64> = record_ids.into_iter().copied().collect();
        if wanted.is_empty() {
            return 0;
        }
        let project = project_id.map(str::to_string);
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut changed: Vec<VulnRecord> = Vec::new();
        for record in guard.records.iter_mut() {
            if wanted.contains(&record.id) && record.project_id != project {
                record.project_id = project.clone();
                changed.push(record.clone());
            }
        }
        if changed.is_empty() {
            return 0;
        }
        self.commit(guard);
        for record in &changed {
            self.emit("update", Some(record.clone()), Some(record.id));
        }
        changed.len()
    }

    /// Reassign a single record's project (`None` = leave unattributed). Returns the updated
    /// record, or `Ok(None)` when the id is unknown.
    pub fn set_project(&self, id: u64, project_id: Option<String>) -> Result<Option<VulnRecord>, String> {
        let project = clean_opt(project_id);
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(record) = guard.records.iter_mut().find(|r| r.id == id) else {
            return Ok(None);
        };
        if record.project_id == project {
            return Ok(Some(record.clone()));
        }
        record.project_id = project;
        let now = now_unix_ms();
        record.updated_at = if now > record.updated_at {
            now
        } else {
            record.updated_at.saturating_add(1)
        };
        let updated = record.clone();
        self.commit(guard);
        self.emit("update", Some(updated.clone()), Some(updated.id));
        Ok(Some(updated))
    }

    /// Detach every record of `project_id` from it (sets `project_id = None`), keeping the
    /// records as "unattributed" evidence. Returns the number of records detached.
    pub fn clear_project(&self, project_id: &str) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut changed: Vec<VulnRecord> = Vec::new();
        for record in guard.records.iter_mut() {
            if record.project_id.as_deref() == Some(project_id) {
                record.project_id = None;
                changed.push(record.clone());
            }
        }
        if changed.is_empty() {
            return 0;
        }
        self.commit(guard);
        for record in &changed {
            self.emit("update", Some(record.clone()), Some(record.id));
        }
        changed.len()
    }

    /// Physically delete records matching both optional filters (`project_id` / `session_id`).
    /// When both are `None` nothing is removed (callers must opt into clearing everything via
    /// [`VulnStore::clear`]). Returns the number of removed records and emits `delete` events.
    pub fn remove_matching(&self, project_id: Option<&str>, session_id: Option<&str>) -> usize {
        let project = project_id.map(str::trim).filter(|p| !p.is_empty());
        let session = session_id.map(str::trim).filter(|s| !s.is_empty());
        if project.is_none() && session.is_none() {
            return 0;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let removed_ids: Vec<u64> = guard
            .records
            .iter()
            .filter(|r| {
                project.is_none_or(|p| r.project_id.as_deref() == Some(p))
                    && session.is_none_or(|s| r.session_id.as_deref() == Some(s))
            })
            .map(|r| r.id)
            .collect();
        if removed_ids.is_empty() {
            return 0;
        }
        let removed_set: HashSet<u64> = removed_ids.iter().copied().collect();
        guard.records.retain(|r| !removed_set.contains(&r.id));
        self.commit(guard);
        for id in &removed_ids {
            self.emit("delete", None, Some(*id));
        }
        removed_ids.len()
    }

    /// Physically delete every record attributed to `session_id`. Returns removed count.
    pub fn remove_by_session(&self, session_id: &str) -> usize {
        self.remove_matching(None, Some(session_id))
    }

    /// Physically delete every record of `project_id` (`purge=true`). Returns removed count.
    pub fn remove_by_project(&self, project_id: &str) -> usize {
        self.remove_matching(Some(project_id), None)
    }

    /// Idempotent startup backfill: assigns a project to every record that has none using
    /// `resolve` (which receives the record's `session_id`). Records `resolve` leaves `None`
    /// stay unattributed. Returns the number of records changed.
    pub fn migrate_projects<F>(&self, resolve: F) -> usize
    where
        F: Fn(&VulnRecord) -> Option<String>,
    {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.records.iter().all(|r| r.project_id.is_some()) {
            return 0;
        }
        let mut changed: Vec<VulnRecord> = Vec::new();
        for record in guard.records.iter_mut() {
            if record.project_id.is_some() {
                continue;
            }
            let Some(project_id) = resolve(record).filter(|p| !p.trim().is_empty()) else {
                continue;
            };
            record.project_id = Some(project_id);
            changed.push(record.clone());
        }
        if changed.is_empty() {
            return 0;
        }
        self.commit(guard);
        for record in &changed {
            self.emit("update", Some(record.clone()), Some(record.id));
        }
        changed.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(url: &str, method: &str, path: &str, session: Option<&str>, owner: Option<&str>) -> TrafficSnapshot {
        TrafficSnapshot {
            url: Some(url.to_string()),
            method: Some(method.to_string()),
            path: Some(path.to_string()),
            session_id: session.map(str::to_string),
            project_id: None,
            owner: owner.map(str::to_string),
        }
    }

    fn new_vuln(traffic_id: u64, category: &str, verdict: &str) -> NewVuln {
        NewVuln {
            traffic_id,
            category: category.to_string(),
            verdict: verdict.to_string(),
            author: Some("main".into()),
            ..Default::default()
        }
    }

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!("oxsy-vulns-{tag}-{}", uuid::Uuid::new_v4()))
            .join("vulns.jsonl")
    }

    #[test]
    fn categories_and_verdicts_validate_and_have_labels() {
        let expected = [
            ("sqli", "SQL 注入"),
            ("xss", "XSS"),
            ("ssrf", "SSRF"),
            ("idor", "越权/IDOR"),
            ("auth_bypass", "认证绕过"),
            ("cmd_injection", "命令注入"),
            ("path_traversal", "路径穿越"),
            ("upload", "文件上传"),
            ("info_leak", "信息泄露"),
            ("csrf", "CSRF"),
            ("other", "其他"),
        ];
        assert_eq!(VULN_CATEGORIES, expected.as_slice());
        assert_eq!(VULN_CATEGORY_KEYS.len(), 11);
        for (key, label) in expected {
            assert_eq!(vuln_category_label(key), Some(label));
            assert_eq!(validate_category(key).unwrap(), key);
        }
        assert_eq!(vuln_category_label("SQLI"), Some("SQL 注入"));
        assert_eq!(vuln_category_label("unknown"), None);
        assert!(validate_category("unknown").is_err());
        assert!(validate_category("").is_err());

        let verdicts = [
            ("confirmed", "已确认"),
            ("suspected", "可疑"),
            ("not_vulnerable", "未发现"),
            ("skipped", "跳过"),
        ];
        assert_eq!(VULN_VERDICTS, verdicts.as_slice());
        for (key, label) in verdicts {
            assert_eq!(vuln_verdict_label(key), Some(label));
            assert_eq!(validate_verdict(key).unwrap(), key);
        }
        assert_eq!(vuln_verdict_label("CONFIRMED"), Some("已确认"));
        assert_eq!(vuln_verdict_label("bogus"), None);
        assert!(validate_verdict("bogus").is_err());

        for level in ["low", "medium", "high"] {
            assert_eq!(validate_confidence(level).unwrap(), level);
        }
        assert!(validate_confidence("extreme").is_err());
    }

    #[test]
    fn add_or_update_upserts_per_traffic_and_category() {
        let store = VulnStore::new(None);
        let mut rx = store.subscribe();
        let snapshot = snap(
            "https://a.test/login",
            "POST",
            "/login",
            Some("sess-1"),
            Some("main"),
        );

        let mut first = new_vuln(1, "sqli", "suspected");
        first.confidence = Some("medium".into());
        first.param = Some("username".into());
        first.payload = Some("' OR 1=1--".into());
        first.note = Some("error based hint".into());
        first.related_traffic_ids = vec![2, 3, 2, 1];
        let (rec1, updated) = store.add_or_update(first, snapshot.clone()).unwrap();
        assert!(!updated);
        assert_eq!(rec1.id, 1);
        assert_eq!(rec1.traffic_id, 1);
        assert_eq!(rec1.category, "sqli");
        assert_eq!(rec1.category_label, "SQL 注入");
        assert_eq!(rec1.verdict, "suspected");
        assert_eq!(rec1.confidence.as_deref(), Some("medium"));
        assert_eq!(rec1.related_traffic_ids, vec![2, 3]);
        assert_eq!(rec1.session_id.as_deref(), Some("sess-1"));
        assert_eq!(rec1.owner.as_deref(), Some("main"));
        assert_eq!(rec1.url.as_deref(), Some("https://a.test/login"));
        assert_eq!(rec1.method.as_deref(), Some("POST"));
        assert_eq!(rec1.path.as_deref(), Some("/login"));
        assert_eq!(rec1.author.as_deref(), Some("main"));
        assert!(rec1.created_at > 0);
        assert_eq!(rec1.created_at, rec1.updated_at);

        let event = rx.try_recv().unwrap();
        assert_eq!(event.event_type, "vulns");
        assert_eq!(event.action, "new");
        assert_eq!(event.item.as_ref().unwrap().id, 1);

        // Same (traffic_id, category) -> update preserves id/created_at, bumps updated_at.
        let mut second = new_vuln(1, "sqli", "confirmed");
        second.confidence = Some("high".into());
        second.note = Some("verified by UNION output".into());
        second.payload = Some("' UNION SELECT 1,2--".into());
        second.related_traffic_ids = vec![4, 3];
        let (rec2, updated) = store.add_or_update(second, snapshot.clone()).unwrap();
        assert!(updated);
        assert_eq!(rec2.id, rec1.id);
        assert_eq!(rec2.created_at, rec1.created_at);
        assert!(rec2.updated_at > rec1.updated_at);
        assert_eq!(rec2.verdict, "confirmed");
        assert_eq!(rec2.confidence.as_deref(), Some("high"));
        assert_eq!(rec2.param.as_deref(), Some("username"), "omitted param preserved");
        assert_eq!(rec2.note.as_deref(), Some("verified by UNION output"));
        assert_eq!(rec2.payload.as_deref(), Some("' UNION SELECT 1,2--"));
        assert_eq!(rec2.related_traffic_ids, vec![2, 3, 4]);
        assert_eq!(store.len(), 1);

        let event = rx.try_recv().unwrap();
        assert_eq!(event.action, "update");
        assert_eq!(event.item.as_ref().unwrap().id, 1);

        // Same traffic, different category -> new record.
        let (rec3, updated) = store.add_or_update(new_vuln(1, "xss", "suspected"), snapshot.clone()).unwrap();
        assert!(!updated);
        assert_eq!(rec3.id, 2);
        assert_eq!(rec3.category_label, "XSS");
        // Same category, different traffic -> new record.
        let (rec4, updated) = store.add_or_update(new_vuln(2, "sqli", "not_vulnerable"), snapshot).unwrap();
        assert!(!updated);
        assert_eq!(rec4.id, 3);
        assert_eq!(store.len(), 3);
    }

    #[test]
    fn add_or_update_rejects_invalid_category_verdict_and_confidence() {
        let snapshot = snap("https://a.test/", "GET", "/", None, None);
        let store = VulnStore::new(None);
        let err = store.add_or_update(new_vuln(1, "bogus", "confirmed"), snapshot.clone()).unwrap_err();
        assert!(err.contains("category"), "{err}");
        let err = store.add_or_update(new_vuln(1, "sqli", "maybe"), snapshot.clone()).unwrap_err();
        assert!(err.contains("verdict"), "{err}");
        let mut bad_conf = new_vuln(1, "sqli", "confirmed");
        bad_conf.confidence = Some("certain".into());
        let err = store.add_or_update(bad_conf, snapshot).unwrap_err();
        assert!(err.contains("confidence"), "{err}");
        assert!(store.is_empty());
    }

    #[test]
    fn list_filters_counts_categories_pagination_and_sorting() {
        let store = VulnStore::new(None);
        let s1 = snap("https://a.test/a", "GET", "/a", Some("sess-1"), Some("main"));
        let s2 = snap("https://b.test/b", "POST", "/b", Some("sess-2"), Some("sub"));
        let s3 = snap("https://c.test/c", "GET", "/c", Some("sess-1"), Some("main"));

        let mut a = new_vuln(1, "sqli", "confirmed");
        a.note = Some("login error leak".into());
        a.related_traffic_ids = vec![10];
        let (r1, _) = store.add_or_update(a, s1.clone()).unwrap();
        let mut b = new_vuln(2, "xss", "suspected");
        b.note = Some("reflected payload".into());
        let (r2, _) = store.add_or_update(b, s2.clone()).unwrap();
        let c = new_vuln(3, "sqli", "not_vulnerable");
        let (r3, _) = store.add_or_update(c, s3.clone()).unwrap();
        let (r4, _) = store.add_or_update(new_vuln(4, "csrf", "skipped"), s1).unwrap();

        // Newest first by updated_at desc, id desc.
        let (all, total, counts) = store.list(&VulnFilter::default());
        assert_eq!(total, 4);
        assert_eq!(all.len(), 4);
        assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), vec![r4.id, r3.id, r2.id, r1.id]);
        assert_eq!(counts.total, 4);
        assert_eq!(counts.confirmed, 1);
        assert_eq!(counts.suspected, 1);
        assert_eq!(counts.not_vulnerable, 1);
        assert_eq!(counts.skipped, 1);

        // Category counts over filtered none-paginated set (all 11 keys present).
        let (_, _, _, cats) = store.list_with_categories(&VulnFilter::default());
        assert_eq!(cats.len(), 11);
        assert_eq!(cats["sqli"], 2);
        assert_eq!(cats["xss"], 1);
        assert_eq!(cats["csrf"], 1);
        assert_eq!(cats["ssrf"], 0);

        // Facets: `total`/`items` honor category, verdict counts keep category (drop only
        // verdict), category counts drop category and show the full distribution.
        let by_cat = VulnFilter { category: Some("sqli".into()), ..Default::default() };
        let (items, total, counts, cats) = store.list_with_categories(&by_cat);
        assert_eq!(total, 2);
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|r| r.category == "sqli"));
        assert_eq!(counts.total, 2);
        assert_eq!(counts.confirmed, 1);
        assert_eq!(counts.not_vulnerable, 1);
        assert_eq!(counts.suspected, 0);
        assert_eq!(cats["sqli"], 2);
        assert_eq!(cats["xss"], 1);
        assert_eq!(cats["csrf"], 1);
        assert_eq!(cats["ssrf"], 0);

        let by_verdict = VulnFilter { verdict: Some("confirmed".into()), ..Default::default() };
        let (items, total, counts) = store.list(&by_verdict);
        assert_eq!(total, 1);
        assert_eq!(items[0].id, r1.id);
        assert_eq!(counts.confirmed, 1);
        // Verdict facet drops `verdict` (all four buckets stay populated); category facet keeps
        // `verdict`, so only confirmed categories are counted.
        let (items, total, counts, cats) = store.list_with_categories(&by_verdict);
        assert_eq!(total, 1);
        assert_eq!(items[0].id, r1.id);
        assert_eq!(counts, store.counts(&VulnFilter::default()));
        assert_eq!(counts.total, 4);
        assert_eq!(counts.confirmed, 1);
        assert_eq!(counts.suspected, 1);
        assert_eq!(counts.not_vulnerable, 1);
        assert_eq!(counts.skipped, 1);
        assert_eq!(cats["sqli"], 1);
        assert_eq!(cats["xss"], 0);
        assert_eq!(cats["csrf"], 0);
        assert_eq!(cats.len(), 11);

        // Combined filters: each facet drops only its own dimension, keeping the other.
        let combined = VulnFilter {
            category: Some("sqli".into()),
            verdict: Some("confirmed".into()),
            ..Default::default()
        };
        let (items, total, counts, cats) = store.list_with_categories(&combined);
        assert_eq!(total, 1);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, r1.id);
        assert_eq!(counts.total, 2);
        assert_eq!(counts.confirmed, 1);
        assert_eq!(counts.not_vulnerable, 1);
        assert_eq!(counts.suspected, 0);
        assert_eq!(counts.skipped, 0);
        assert_eq!(cats["sqli"], 1);
        assert_eq!(cats["xss"], 0);
        assert_eq!(cats["csrf"], 0);

        let by_session = VulnFilter { session_id: Some("sess-2".into()), ..Default::default() };
        let (items, total, _) = store.list(&by_session);
        assert_eq!(total, 1);
        assert_eq!(items[0].id, r2.id);

        let by_q = VulnFilter { q: Some("REFLECTED".into()), ..Default::default() };
        let (items, total, _) = store.list(&by_q);
        assert_eq!(total, 1);
        assert_eq!(items[0].id, r2.id);

        let by_label_q = VulnFilter { q: Some("SQL 注入".into()), ..Default::default() };
        let (_, total, _) = store.list(&by_label_q);
        assert_eq!(total, 2);

        // Related traffic id matches as well as primary traffic id.
        let by_traffic = VulnFilter { traffic_id: Some(10), ..Default::default() };
        let (items, total, _) = store.list(&by_traffic);
        assert_eq!(total, 1);
        assert_eq!(items[0].id, r1.id);
        let (items, total, _) = store.list(&VulnFilter { traffic_id: Some(3), ..Default::default() });
        assert_eq!(total, 1);
        assert_eq!(items[0].id, r3.id);

        // Pagination keeps total/counts over the filtered non-paginated set.
        let page = VulnFilter { offset: 1, limit: 2, ..Default::default() };
        let (items, total, counts, cats) = store.list_with_categories(&page);
        assert_eq!(total, 4);
        assert_eq!(items.len(), 2);
        assert_eq!(counts.total, 4);
        assert_eq!(counts.confirmed, 1);
        assert_eq!(cats["sqli"], 2);
        assert_eq!(items[0].id, r3.id);
        assert_eq!(items[1].id, r2.id);

        let zero = VulnFilter { limit: 0, ..Default::default() };
        let (items, total, _) = store.list(&zero);
        assert!(items.is_empty());
        assert_eq!(total, 4);

        let (_, _, list_counts) = store.list(&VulnFilter::default());
        assert_eq!(store.counts(&VulnFilter::default()), list_counts);
        assert_eq!(store.category_counts(&by_cat)["sqli"], 2);
    }

    #[test]
    fn list_for_traffic_includes_primary_and_related() {
        let store = VulnStore::new(None);
        let snapshot = snap("https://a.test/", "GET", "/", None, None);
        let mut a = new_vuln(1, "sqli", "confirmed");
        a.related_traffic_ids = vec![2, 3];
        store.add_or_update(a, snapshot.clone()).unwrap();
        store.add_or_update(new_vuln(4, "xss", "suspected"), snapshot).unwrap();

        assert_eq!(store.list_for_traffic(1).len(), 1);
        assert_eq!(store.list_for_traffic(2).len(), 1);
        assert_eq!(store.list_for_traffic(2)[0].category, "sqli");
        assert_eq!(store.list_for_traffic(3).len(), 1);
        assert_eq!(store.list_for_traffic(4)[0].category, "xss");
        assert!(store.list_for_traffic(99).is_empty());
    }

    #[test]
    fn update_patch_validates_applies_and_clears() {
        let store = VulnStore::new(None);
        let mut rx = store.subscribe();
        let snapshot = snap("https://a.test/", "GET", "/", None, None);
        let (rec, _) = store.add_or_update(new_vuln(1, "sqli", "suspected"), snapshot).unwrap();
        let _ = rx.try_recv().unwrap();

        let patch = VulnPatch {
            verdict: Some("confirmed".into()),
            confidence: Some("high".into()),
            param: Some("id".into()),
            payload: Some("1 OR 1=1".into()),
            note: Some("verified".into()),
            related_traffic_ids: Some(vec![7, 8, 1]),
            ..Default::default()
        };
        let updated = store.update(rec.id, patch).unwrap().unwrap();
        assert_eq!(updated.verdict, "confirmed");
        assert_eq!(updated.confidence.as_deref(), Some("high"));
        assert_eq!(updated.param.as_deref(), Some("id"));
        assert_eq!(updated.payload.as_deref(), Some("1 OR 1=1"));
        assert_eq!(updated.note.as_deref(), Some("verified"));
        assert_eq!(updated.related_traffic_ids, vec![7, 8]);
        assert_eq!(updated.created_at, rec.created_at);
        assert!(updated.updated_at > rec.updated_at);
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.action, "update");
        assert_eq!(ev.item.unwrap().id, rec.id);

        // Category change updates category + label; clear resets optional fields.
        let patch = VulnPatch {
            category: Some("xss".into()),
            clear: vec!["confidence".into(), "note".into(), "payload".into(), "param".into()],
            ..Default::default()
        };
        let updated = store.update(rec.id, patch).unwrap().unwrap();
        assert_eq!(updated.category, "xss");
        assert_eq!(updated.category_label, "XSS");
        assert_eq!(updated.confidence, None);
        assert_eq!(updated.note, None);
        assert_eq!(updated.payload, None);
        assert_eq!(updated.param, None);
        let ev2 = rx.try_recv().unwrap();
        assert_eq!(ev2.action, "update");
        assert_eq!(ev2.item.unwrap().category, "xss");

        // Invalid patch leaves record untouched and emits no event.
        let err = store
            .update(rec.id, VulnPatch { verdict: Some("nope".into()), ..Default::default() })
            .unwrap_err();
        assert!(matches!(&err, VulnUpdateError::Invalid(msg) if msg.contains("verdict")), "{err}");
        assert_eq!(store.get(rec.id).unwrap().verdict, "confirmed");
        assert!(rx.try_recv().is_err());

        assert!(store.update(999, VulnPatch::default()).unwrap().is_none());
    }

    #[test]
    fn patch_category_guards_uniqueness_and_locks_manual_records() {
        let store = VulnStore::new(None);
        let snapshot = snap("https://a.test/", "GET", "/", None, None);

        // Two categories on the same captured traffic entry.
        let (sqli, _) = store.add_or_update(new_vuln(1, "sqli", "confirmed"), snapshot.clone()).unwrap();
        let (xss, _) = store.add_or_update(new_vuln(1, "xss", "suspected"), snapshot.clone()).unwrap();

        // Changing sqli -> xss would collide with the existing (1, xss) record.
        let err = store
            .update(sqli.id, VulnPatch { category: Some("xss".into()), ..Default::default() })
            .unwrap_err();
        assert_eq!(
            err,
            VulnUpdateError::CategoryConflict {
                traffic_id: 1,
                category: "xss".into(),
                existing_id: xss.id,
            }
        );
        assert_eq!(err.code(), Some("category_conflict"));
        assert!(err.to_string().contains("already has a vulnerability record"));
        assert_eq!(store.get(sqli.id).unwrap().category, "sqli");
        assert_eq!(store.len(), 2, "conflicting patch must not create a duplicate");

        // Same category is a harmless no-op; a free category change succeeds.
        let same = store
            .update(sqli.id, VulnPatch { category: Some("sqli".into()), ..Default::default() })
            .unwrap()
            .unwrap();
        assert_eq!(same.category, "sqli");
        let moved = store
            .update(sqli.id, VulnPatch { category: Some("ssrf".into()), ..Default::default() })
            .unwrap()
            .unwrap();
        assert_eq!(moved.category, "ssrf");
        assert_eq!(moved.category_label, "SSRF");
        assert_eq!(store.len(), 2);

        // Manual record: traffic_id is derived from method/url/category/param, so category is locked.
        let manual_tid = manual_traffic_id("GET", "https://m.test/api/item?id=1", "sqli", Some("id"));
        let mut manual = new_vuln(manual_tid, "sqli", "confirmed");
        manual.url = Some("https://m.test/api/item?id=1".into());
        manual.method = Some("GET".into());
        manual.path = Some("/api/item".into());
        manual.param = Some("id".into());
        let (manual_rec, _) = store
            .add_or_update(manual, TrafficSnapshot::default())
            .unwrap();
        let err = store
            .update(manual_rec.id, VulnPatch { category: Some("xss".into()), ..Default::default() })
            .unwrap_err();
        assert_eq!(err, VulnUpdateError::ManualCategoryLocked);
        assert_eq!(err.code(), Some("manual_category_locked"));
        assert_eq!(store.get(manual_rec.id).unwrap().category, "sqli");
        // Other fields and a same-category patch remain editable.
        let edited = store
            .update(
                manual_rec.id,
                VulnPatch {
                    category: Some("sqli".into()),
                    verdict: Some("suspected".into()),
                    note: Some("re-checked".into()),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(edited.category, "sqli");
        assert_eq!(edited.verdict, "suspected");
        assert_eq!(edited.note.as_deref(), Some("re-checked"));
        assert_eq!(store.len(), 3);
    }

    #[test]
    fn unassigned_filter_selects_records_without_project_and_takes_precedence() {
        let store = VulnStore::new(None);
        let snapshot = snap("https://a.test/", "GET", "/", None, None);
        let mut a = new_vuln(1, "sqli", "confirmed");
        a.project_id = Some("proj-a".into());
        store.add_or_update(a, snapshot.clone()).unwrap();
        let mut b = new_vuln(2, "xss", "suspected");
        b.project_id = Some("proj-b".into());
        store.add_or_update(b, snapshot.clone()).unwrap();
        store.add_or_update(new_vuln(3, "csrf", "skipped"), snapshot).unwrap();

        let unassigned = VulnFilter { unassigned: true, ..Default::default() };
        let (items, total, counts, cats) = store.list_with_categories(&unassigned);
        assert_eq!(total, 1);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].traffic_id, 3);
        assert!(items[0].project_id.is_none());
        assert_eq!(counts.total, 1);
        assert_eq!(counts.skipped, 1);
        assert_eq!(counts.confirmed, 0);
        assert_eq!(cats["csrf"], 1);
        assert_eq!(cats["sqli"], 0);

        // `unassigned=true` wins over a concrete project_id (usage ledger semantics).
        let both = VulnFilter {
            project_id: Some("proj-a".into()),
            unassigned: true,
            ..Default::default()
        };
        let (items, total, _) = store.list(&both);
        assert_eq!(total, 1);
        assert_eq!(items[0].traffic_id, 3);

        // `unassigned=false` keeps the normal project filter.
        let project_only = VulnFilter {
            project_id: Some("proj-a".into()),
            unassigned: false,
            ..Default::default()
        };
        assert_eq!(store.list(&project_only).1, 1);
        assert_eq!(store.list(&VulnFilter::default()).1, 3);
    }

    #[test]
    fn delete_and_clear_emit_events() {
        let store = VulnStore::new(None);
        let mut rx = store.subscribe();
        let snapshot = snap("https://a.test/", "GET", "/", None, None);
        let (a, _) = store.add_or_update(new_vuln(1, "sqli", "confirmed"), snapshot.clone()).unwrap();
        let (b, _) = store.add_or_update(new_vuln(2, "xss", "suspected"), snapshot).unwrap();
        let _ = rx.try_recv().unwrap();
        let _ = rx.try_recv().unwrap();

        assert!(store.delete(a.id));
        assert!(!store.delete(a.id));
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.action, "delete");
        assert_eq!(ev.id, Some(a.id));
        assert!(ev.item.is_none());
        assert!(rx.try_recv().is_err(), "failed delete emits nothing");
        assert_eq!(store.len(), 1);
        assert!(store.get(a.id).is_none());

        assert_eq!(store.clear(), 1);
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.action, "clear");
        assert!(ev.id.is_none() && ev.item.is_none());
        assert!(store.is_empty());
        assert!(store.get(b.id).is_none());
        assert_eq!(store.clear(), 0);
    }

    #[test]
    fn persistence_roundtrip_ignores_corrupt_lines() {
        let path = temp_path("persist");
        let snapshot = snap("https://p.test/x", "POST", "/x", Some("s"), Some("main"));
        let rec1 = {
            let store = VulnStore::new(Some(path.clone()));
            let (r, _) = store.add_or_update(new_vuln(1, "sqli", "confirmed"), snapshot.clone()).unwrap();
            let mut second = new_vuln(2, "ssrf", "suspected");
            second.note = Some("persisted note".into());
            second.related_traffic_ids = vec![5];
            store.add_or_update(second, snapshot.clone()).unwrap();
            r
        };
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        // Append corrupt / empty / invalid-category lines.
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            writeln!(f, "not json at all").unwrap();
            writeln!(f).unwrap();
            writeln!(f, "{{\"id\":99,\"traffic_id\":1,\"category\":\"bogus\",\"verdict\":\"confirmed\"}}").unwrap();
        }

        let reloaded = VulnStore::new(Some(path.clone()));
        assert_eq!(reloaded.len(), 2);
        let r1 = reloaded.get(rec1.id).unwrap();
        assert_eq!(r1.category, "sqli");
        assert_eq!(r1.category_label, "SQL 注入");
        assert_eq!(r1.verdict, "confirmed");
        assert_eq!(r1.url.as_deref(), Some("https://p.test/x"));
        let r2 = reloaded.get(2).unwrap();
        assert_eq!(r2.note.as_deref(), Some("persisted note"));
        assert_eq!(r2.related_traffic_ids, vec![5]);
        assert_eq!(r2.category_label, "SSRF");

        // New mutations continue after the max persisted id.
        let (r3, _) = reloaded.add_or_update(new_vuln(3, "xss", "suspected"), snapshot).unwrap();
        assert_eq!(r3.id, 3);

        // Persisted update and delete survive another reload.
        reloaded.delete(2);
        let again = VulnStore::new(Some(path.clone()));
        assert_eq!(again.len(), 2);
        assert!(again.get(2).is_none());
        assert_eq!(again.get(3).unwrap().category, "xss");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn manual_traffic_id_is_deterministic_bounded_and_distinct() {
        let a = manual_traffic_id("get", " https://a.test/x?id=1 ", "SQLI", Some(" id "));
        let b = manual_traffic_id("GET", "https://a.test/x?id=1", "sqli", Some("id"));
        assert_eq!(a, b, "normalized inputs hash identically");
        assert!(is_manual_traffic_id(a));
        assert!(a >= MANUAL_TRAFFIC_ID_BASE);
        assert!(a < MANUAL_TRAFFIC_ID_BASE + MANUAL_TRAFFIC_ID_SPAN);
        assert!(a < (1u64 << 53), "stays exact in JavaScript");
        assert!(!is_manual_traffic_id(1));
        assert!(!is_manual_traffic_id(MANUAL_TRAFFIC_ID_BASE - 1));

        // P2-22: parameter names keep their case (`userId` and `userid` are distinct params).
        let upper_param = manual_traffic_id("GET", "https://a.test/x?id=1", "sqli", Some("ID"));
        assert_ne!(a, upper_param, "param case must not collapse distinct parameters");
        let mixed = manual_traffic_id("GET", "https://a.test/x?id=1", "sqli", Some("userId"));
        let lower = manual_traffic_id("GET", "https://a.test/x?id=1", "sqli", Some("userid"));
        assert_ne!(mixed, lower);

        let different_url = manual_traffic_id("GET", "https://b.test/x", "sqli", Some("id"));
        let different_cat = manual_traffic_id("GET", "https://a.test/x?id=1", "ssrf", Some("id"));
        let different_param = manual_traffic_id("GET", "https://a.test/x?id=1", "sqli", Some("uid"));
        let no_param = manual_traffic_id("GET", "https://a.test/x?id=1", "sqli", None);
        let different_method = manual_traffic_id("POST", "https://a.test/x?id=1", "sqli", Some("id"));
        for other in [different_url, different_cat, different_param, no_param, different_method] {
            assert_ne!(a, other);
            assert!(is_manual_traffic_id(other));
        }
    }

    #[test]
    fn manual_traffic_id_for_project_isolates_projects_and_probes_cross_project_collisions() {
        let p_a = manual_traffic_id_for_project(Some("proj-a"), "GET", "https://shared.test/api?x=1", "sqli", Some("x"));
        let p_a_again = manual_traffic_id_for_project(Some(" proj-a "), "get", "https://shared.test/api?x=1", "SQLI", Some("x"));
        let p_b = manual_traffic_id_for_project(Some("proj-b"), "GET", "https://shared.test/api?x=1", "sqli", Some("x"));
        assert_eq!(p_a, p_a_again, "normalized project id hashes identically");
        assert_ne!(p_a, p_b, "different projects must get different synthetic ids");
        assert_ne!(p_a, manual_traffic_id("GET", "https://shared.test/api?x=1", "sqli", Some("x")));
        assert_eq!(
            manual_traffic_id_for_project(None, "GET", "https://shared.test/api?x=1", "sqli", Some("x")),
            manual_traffic_id("GET", "https://shared.test/api?x=1", "sqli", Some("x")),
            "None project keeps legacy hash"
        );
        assert!(is_manual_traffic_id(p_a) && is_manual_traffic_id(p_b));

        // Same URL/category/param recorded manually in two different projects creates two
        // independent records and never overwrites the other project's verdict (BUG-44).
        let store = VulnStore::new(None);
        let mk = |project: &str, verdict: &str| NewVuln {
            traffic_id: manual_traffic_id_for_project(Some(project), "GET", "https://shared.test/api?x=1", "sqli", Some("x")),
            related_traffic_ids: Vec::new(),
            session_id: Some(format!("sess-{project}")),
            project_id: Some(project.to_string()),
            owner: Some("main".into()),
            category: "sqli".into(),
            verdict: verdict.to_string(),
            confidence: None,
            param: Some("x".into()),
            payload: None,
            poc: None,
            note: None,
            url: Some("https://shared.test/api?x=1".into()),
            method: Some("GET".into()),
            path: Some("/api".into()),
            author: Some("main".into()),
        };
        let (ra, updated_a) = store.add_or_update(mk("proj-a", "confirmed"), TrafficSnapshot::default()).unwrap();
        assert!(!updated_a);
        let (rb, updated_b) = store.add_or_update(mk("proj-b", "not_vulnerable"), TrafficSnapshot::default()).unwrap();
        assert!(!updated_b, "project B record must not upsert onto project A's record");
        assert_ne!(ra.id, rb.id);
        assert_ne!(ra.traffic_id, rb.traffic_id);
        // Re-annotating project A upserts only A's record.
        let (ra2, updated_a2) = store.add_or_update(mk("proj-a", "suspected"), TrafficSnapshot::default()).unwrap();
        assert!(updated_a2);
        assert_eq!(ra2.id, ra.id);
        assert_eq!(store.get(ra.id).unwrap().verdict, "suspected");
        assert_eq!(store.get(rb.id).unwrap().verdict, "not_vulnerable");
        assert_eq!(store.len(), 2);

        // Even if caller supplies a colliding manual id directly, probing skips a record
        // owned by a different project instead of merging into it.
        let mut forced = mk("proj-b", "confirmed");
        forced.traffic_id = ra.traffic_id;
        forced.url = Some("https://other-proj.test/x".into());
        let (rb2, updated_b2) = store.add_or_update(forced, TrafficSnapshot::default()).unwrap();
        assert!(!updated_b2);
        assert_ne!(rb2.traffic_id, ra.traffic_id);
        assert_eq!(store.get(ra.id).unwrap().project_id.as_deref(), Some("proj-a"));
    }

    #[test]
    fn update_rejects_project_id_change_and_clear() {
        let store = VulnStore::new(None);
        let mut nv = new_vuln(4242, "sqli", "suspected");
        nv.project_id = Some("proj-a".into());
        let (rec, _) = store
            .add_or_update(nv, TrafficSnapshot { project_id: Some("proj-a".into()), ..Default::default() })
            .unwrap();

        for patch in [
            VulnPatch { project_id: Some("proj-b".into()), ..Default::default() },
            VulnPatch { clear_project: true, ..Default::default() },
            VulnPatch { project_id: Some("proj-a".into()), verdict: Some("confirmed".into()), ..Default::default() },
        ] {
            let err = store.update(rec.id, patch).unwrap_err();
            assert_eq!(err, VulnUpdateError::ProjectIdImmutable);
            assert_eq!(err.code(), Some("project_id_immutable"));
        }
        let still = store.get(rec.id).unwrap();
        assert_eq!(still.project_id.as_deref(), Some("proj-a"));
        assert_eq!(still.verdict, "suspected", "rejected patch must not partially apply");

        // Normal field updates still work.
        let updated = store
            .update(rec.id, VulnPatch { verdict: Some("confirmed".into()), ..Default::default() })
            .unwrap()
            .unwrap();
        assert_eq!(updated.verdict, "confirmed");
        assert_eq!(updated.project_id.as_deref(), Some("proj-a"));
    }

    #[test]
    fn manual_traffic_id_hash_collision_linear_probes_instead_of_overwriting() {
        let store = VulnStore::new(None);
        let base_id = manual_traffic_id("GET", "https://collide.test/a", "sqli", Some("id"));
        let snapshot_a = TrafficSnapshot {
            url: Some("https://collide.test/a".into()),
            method: Some("GET".into()),
            path: Some("/a".into()),
            ..Default::default()
        };
        let snapshot_b = TrafficSnapshot {
            url: Some("https://collide.test/b".into()),
            method: Some("GET".into()),
            path: Some("/b".into()),
            ..Default::default()
        };
        // Simulate a hash collision: an existing record occupies the same manual id + category
        // for a different finding identity (different URL/param).
        let mut occupant = new_vuln(base_id, "sqli", "confirmed");
        occupant.url = Some("https://collide.test/other".into());
        occupant.method = Some("GET".into());
        occupant.param = Some("other".into());
        let (occupied, updated) = store.add_or_update(occupant, TrafficSnapshot::default()).unwrap();
        assert!(!updated);
        assert_eq!(occupied.traffic_id, base_id);

        // The new finding hashes to the same base id but must probe to the next free id
        // instead of overwriting the occupant.
        let mut first = new_vuln(base_id, "sqli", "confirmed");
        first.url = Some("https://collide.test/a".into());
        first.method = Some("GET".into());
        first.param = Some("id".into());
        let (record, updated) = store.add_or_update(first, snapshot_a.clone()).unwrap();
        assert!(!updated);
        assert_eq!(record.id, 2);
        let expected_probe = next_manual_traffic_id(base_id);
        assert_eq!(record.traffic_id, expected_probe, "collision must linearly probe");
        assert!(is_manual_traffic_id(record.traffic_id));
        // The occupant is untouched.
        let kept = store.get(1).unwrap();
        assert_eq!(kept.url.as_deref(), Some("https://collide.test/other"));
        assert_eq!(kept.traffic_id, base_id);

        // Re-recording the same finding (same identity) still upserts the probed record.
        let mut again = new_vuln(base_id, "sqli", "suspected");
        again.url = Some("https://collide.test/a".into());
        again.method = Some("GET".into());
        again.param = Some("id".into());
        let (same, updated) = store.add_or_update(again, snapshot_a.clone()).unwrap();
        assert!(updated);
        assert_eq!(same.id, 2);
        assert_eq!(same.traffic_id, expected_probe);
        assert_eq!(store.len(), 2);

        // A different finding hashing to the probed id also moves on (no overwrite).
        let mut third = new_vuln(expected_probe, "sqli", "confirmed");
        third.url = Some("https://collide.test/b".into());
        third.method = Some("GET".into());
        third.param = Some("id".into());
        let (record3, updated) = store.add_or_update(third, snapshot_b).unwrap();
        assert!(!updated);
        assert_eq!(record3.traffic_id, next_manual_traffic_id(expected_probe));
        assert_eq!(store.len(), 3);
    }

    #[test]
    fn upsert_rejects_cross_project_or_unattributed_overwrite_of_owned_record() {
        let store = VulnStore::new(None);
        let snapshot = TrafficSnapshot {
            project_id: Some("proj-a".into()),
            session_id: Some("s1".into()),
            url: Some("https://a.test/".into()),
            method: Some("GET".into()),
            path: Some("/".into()),
            ..Default::default()
        };
        let mut first = new_vuln(42, "sqli", "confirmed");
        first.project_id = Some("proj-a".into());
        first.payload = Some("' OR 1=1--".into());
        first.note = Some("original".into());
        let (orig, updated) = store.add_or_update(first, snapshot.clone()).unwrap();
        assert!(!updated);

        // Different project must be rejected and leave original untouched.
        let mut other = new_vuln(42, "sqli", "not_vulnerable");
        other.project_id = Some("proj-b".into());
        other.payload = Some("evil".into());
        other.poc = Some("evil-poc".into());
        other.note = Some("overwrite attempt".into());
        let err = store
            .add_or_update(other, snapshot.clone())
            .expect_err("cross-project overwrite must fail");
        assert!(err.contains("proj-a") && err.contains("proj-b"), "{err}");

        // Unattributed caller (project_id None on both new and snapshot) must be rejected too.
        let unattributed_snap = TrafficSnapshot {
            project_id: None,
            session_id: Some("s-cli".into()),
            url: snapshot.url.clone(),
            method: snapshot.method.clone(),
            path: snapshot.path.clone(),
            owner: None,
        };
        let mut unattributed = new_vuln(42, "sqli", "not_vulnerable");
        unattributed.poc = Some("evil-poc".into());
        let err2 = store
            .add_or_update(unattributed, unattributed_snap)
            .expect_err("unattributed overwrite of project-owned record must fail");
        assert!(err2.contains("proj-a"), "{err2}");

        let kept = store.get(orig.id).unwrap();
        assert_eq!(kept.project_id.as_deref(), Some("proj-a"));
        assert_eq!(kept.verdict, "confirmed");
        assert_eq!(kept.payload.as_deref(), Some("' OR 1=1--"));
        assert_eq!(kept.note.as_deref(), Some("original"));

        // Same project (including when snapshot carries project and new.project_id omitted) works.
        let mut same_proj = new_vuln(42, "sqli", "suspected");
        same_proj.poc = Some("updated-poc".into());
        let (updated_rec, updated_flag) = store
            .add_or_update(same_proj, snapshot)
            .expect("same project update must succeed");
        assert!(updated_flag);
        assert_eq!(updated_rec.verdict, "suspected");
        assert_eq!(updated_rec.project_id.as_deref(), Some("proj-a"));
        assert_eq!(updated_rec.poc.as_deref(), Some("updated-poc"));
    }

    #[test]
    fn default_persist_path_ends_with_vulns_jsonl() {
        let path = default_vuln_persist_path();
        assert!(path.ends_with(Path::new("vulns").join("vulns.jsonl")), "{}", path.display());
    }

    #[test]
    fn project_id_is_stored_filtered_and_persisted() {
        let path = temp_path("project-filter");
        let store = VulnStore::new(Some(path.clone()));
        let snapshot = snap("https://a.test/", "GET", "/", Some("sess-1"), None);

        let mut a = new_vuln(1, "sqli", "confirmed");
        a.project_id = Some("proj-a".into());
        let (ra, _) = store.add_or_update(a, snapshot.clone()).unwrap();
        assert_eq!(ra.project_id.as_deref(), Some("proj-a"));

        let mut b = new_vuln(2, "xss", "suspected");
        b.project_id = Some("proj-b".into());
        store.add_or_update(b, snapshot.clone()).unwrap();

        // Explicit project_id wins over the snapshot project.
        let (r3, _) = store
            .add_or_update(
                NewVuln {
                    project_id: Some("proj-c".into()),
                    ..new_vuln(3, "csrf", "skipped")
                },
                TrafficSnapshot { project_id: Some("proj-a".into()), ..snapshot.clone() },
            )
            .unwrap();
        assert_eq!(r3.project_id.as_deref(), Some("proj-c"));

        // Snapshot project fills a record without an explicit project.
        let (r4, _) = store
            .add_or_update(
                new_vuln(4, "idor", "confirmed"),
                TrafficSnapshot { project_id: Some("proj-a".into()), ..snapshot.clone() },
            )
            .unwrap();
        assert_eq!(r4.project_id.as_deref(), Some("proj-a"));

        let (items, total, _, cats) = store.list_with_categories(&VulnFilter {
            project_id: Some("proj-a".into()),
            ..Default::default()
        });
        assert_eq!(total, 2);
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|r| r.project_id.as_deref() == Some("proj-a")));
        assert_eq!(cats["sqli"], 1);
        assert_eq!(cats["idor"], 1);
        assert_eq!(store.count_by_project("proj-a"), 2);
        assert_eq!(store.count_by_project("proj-b"), 1);
        assert_eq!(store.count_by_project("proj-c"), 1);

        // Unfiltered keeps all records.
        assert_eq!(store.list(&VulnFilter::default()).1, 4);

        // Records with no project stay null.
        let (r5, _) = store.add_or_update(new_vuln(5, "ssrf", "suspected"), snapshot).unwrap();
        assert!(r5.project_id.is_none());

        // Persistence round-trip keeps project ids.
        let reloaded = VulnStore::new(Some(path.clone()));
        assert_eq!(reloaded.get(ra.id).unwrap().project_id.as_deref(), Some("proj-a"));
        assert!(reloaded.get(r5.id).unwrap().project_id.is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn project_migration_backfills_only_unattributed_and_is_idempotent() {
        let path = temp_path("project-migrate");
        let store = VulnStore::new(Some(path.clone()));
        let snapshot = snap("https://m.test/", "GET", "/", None, None);
        let mut keep = new_vuln(1, "sqli", "confirmed");
        keep.session_id = Some("sess-known".into());
        keep.project_id = Some("proj-keep".into());
        store.add_or_update(keep, snapshot.clone()).unwrap();
        let mut unknown = new_vuln(2, "xss", "suspected");
        unknown.session_id = Some("sess-unknown".into());
        store.add_or_update(unknown, snapshot.clone()).unwrap();
        store.add_or_update(new_vuln(3, "csrf", "skipped"), snapshot).unwrap();

        let default_for = |record: &VulnRecord| match record.session_id.as_deref() {
            Some("sess-known") => Some("proj-from-session".to_string()),
            _ => Some("proj-default".to_string()),
        };
        assert_eq!(store.migrate_projects(default_for), 2);
        assert_eq!(store.get(1).unwrap().project_id.as_deref(), Some("proj-keep"));
        assert_eq!(store.get(2).unwrap().project_id.as_deref(), Some("proj-default"));
        assert_eq!(store.get(3).unwrap().project_id.as_deref(), Some("proj-default"));

        // Idempotent: a second run changes nothing.
        assert_eq!(store.migrate_projects(default_for), 0);

        // Persisted through reload.
        let reloaded = VulnStore::new(Some(path.clone()));
        assert_eq!(reloaded.get(2).unwrap().project_id.as_deref(), Some("proj-default"));

        // Detach vs purge semantics.
        assert_eq!(reloaded.clear_project("proj-default"), 2);
        assert!(reloaded.get(2).unwrap().project_id.is_none());
        assert!(reloaded.get(3).unwrap().project_id.is_none());
        assert_eq!(reloaded.remove_by_project("proj-default"), 0);
        assert_eq!(reloaded.remove_by_project("proj-keep"), 1);
        assert!(reloaded.get(1).is_none());
        assert_eq!(reloaded.len(), 2);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn poc_generation_from_capture_and_patch_roundtrip() {
        use crate::traffic::{BodyEncoding, TrafficBody, TrafficState, TrafficSummary};

        let detail = TrafficDetail {
            summary: TrafficSummary {
                id: 7,
                key: "k7".into(),
                time: 1_700_000_000_123,
                method: "POST".into(),
                url: "http://10.0.0.5/login?next=/".into(),
                host: "app.target.test".into(),
                path: "/login".into(),
                status: Some(200),
                status_text: Some("OK".into()),
                mime: Some("text/plain".into()),
                size: 5,
                body_bytes: 5,
                wire_bytes: 5,
                duration_ms: None,
                ttfb_ms: None,
                resource_type: None,
                state: TrafficState::Complete,
                session_id: None,
                project_id: None,
                instance_key: None,
                source: "browser".into(),
                owner: None,
                tab_id: None,
            },
            request: Some(TrafficBody {
                headers: BTreeMap::from([
                    ("Host".into(), "app.target.test".into()),
                    ("Content-Type".into(), "application/x-www-form-urlencoded".into()),
                    ("Cookie".into(), "sid=abc".into()),
                    ("Content-Length".into(), "17".into()),
                ]),
                body: Some("user=admin'--pass".into()),
                body_encoding: BodyEncoding::Text,
                body_truncated: false,
                body_unavailable: false,
                body_partial: false,
            }),
            response: None,
            error: None,
            frames: Vec::new(),
            frames_truncated: false,
            replayed_from: None,
        };
        let poc = curl_poc_from_detail(&detail);
        assert!(poc.starts_with("curl -X 'POST'"), "{poc}");
        assert!(poc.contains("-H 'Cookie: sid=abc'"), "{poc}");
        assert!(poc.contains("-H 'Host: app.target.test'"), "virtual host kept: {poc}");
        assert!(!poc.contains("Content-Length"), "curl computes content length: {poc}");
        assert!(poc.contains("--data-raw 'user=admin'\\''--pass'"), "{poc}");
        assert!(poc.contains("'http://10.0.0.5/login?next=/'"), "{poc}");

        // Preferred PoC is a raw HTTP/1.1 request packet (Burp Repeater / Yakit pasteable).
        let http = http_request_poc_from_detail(&detail).expect("raw HTTP packet");
        assert!(http.starts_with("POST /login?next=/ HTTP/1.1\r\n"), "{http:?}");
        assert!(http.contains("\r\nHost: app.target.test\r\n"), "{http:?}");
        assert!(http.contains("\r\nContent-Type: application/x-www-form-urlencoded\r\n"), "{http:?}");
        assert!(http.contains("\r\nCookie: sid=abc\r\n"), "{http:?}");
        assert!(http.contains("\r\nContent-Length: 17\r\n"), "{http:?}");
        assert_eq!(http.matches("Content-Length").count(), 1, "length recomputed once: {http:?}");
        assert!(http.ends_with("\r\n\r\nuser=admin'--pass"), "{http:?}");
        assert_eq!(repro_poc_from_detail(&detail), http);

        // Minimal PoC for manual records + explicit PoC is preserved.
        let minimal = minimal_curl_poc("post", "https://target.test/api?id=1");
        assert!(minimal.contains("curl -i -sS -X POST 'https://target.test/api?id=1'"), "{minimal}");
        // Manual records get a minimal pasteable HTTP packet skeleton (request line + Host).
        let minimal_http = minimal_http_poc("post", "https://target.test:8443/api/items?id=1#frag");
        assert_eq!(
            minimal_http,
            "POST /api/items?id=1 HTTP/1.1\r\nHost: target.test:8443\r\n\r\n"
        );
        assert_eq!(
            minimal_http_poc("GET", "http://example.test"),
            "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
        );
        // Non-HTTP schemes keep a minimal curl instead of an invalid HTTP packet.
        assert_eq!(manual_poc_for("GET", "https://target.test/a"), minimal_http_poc("GET", "https://target.test/a"));
        assert_eq!(
            manual_poc_for("LDAP", "ldap://192.168.111.10/CN=AD"),
            minimal_curl_poc("LDAP", "ldap://192.168.111.10/CN=AD")
        );
        assert!(!is_http_url("smb://host/share"));
        assert!(is_http_url("HTTP://host/"));

        let path = temp_path("poc");
        let store = VulnStore::new(Some(path.clone()));
        let mut new = new_vuln(1, "sqli", "confirmed");
        new.poc = Some("curl 'https://target.test/item?id=1%27' ".into());
        let (rec, _) = store.add_or_update(new, snap("https://target.test/item", "GET", "/item", None, None)).unwrap();
        assert_eq!(rec.poc.as_deref(), Some("curl 'https://target.test/item?id=1%27' "));

        let updated = store
            .update(
                rec.id,
                VulnPatch {
                    poc: Some("curl -X POST 'https://target.test/login' --data-raw 'a=1'".into()),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(updated.poc.as_deref(), Some("curl -X POST 'https://target.test/login' --data-raw 'a=1'"));

        let cleared = store
            .update(rec.id, VulnPatch { clear: vec!["poc".into()], ..Default::default() })
            .unwrap()
            .unwrap();
        assert_eq!(cleared.poc, None);

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn http_request_packet_edge_cases_and_curl_fallback() {
        use crate::traffic::{BodyEncoding, TrafficBody, TrafficState, TrafficSummary};

        fn detail_with(
            method: &str,
            url: &str,
            host: &str,
            path: &str,
            headers: BTreeMap<String, String>,
            body: Option<String>,
            encoding: BodyEncoding,
            truncated: bool,
            partial: bool,
            unavailable: bool,
        ) -> TrafficDetail {
            TrafficDetail {
                summary: TrafficSummary {
                    id: 9,
                    key: "k9".into(),
                    time: 1_700_000_000_000,
                    method: method.into(),
                    url: url.into(),
                    host: host.into(),
                    path: path.into(),
                    status: Some(200),
                    status_text: None,
                    mime: None,
                    size: 0,
                    body_bytes: 0,
                    wire_bytes: 0,
                    duration_ms: None,
                    ttfb_ms: None,
                    resource_type: None,
                    state: TrafficState::Complete,
                    session_id: None,
                    project_id: None,
                    instance_key: None,
                    source: "browser".into(),
                    owner: None,
                    tab_id: None,
                },
                request: Some(TrafficBody {
                    headers,
                    body,
                    body_encoding: encoding,
                    body_truncated: truncated,
                    body_unavailable: unavailable,
                    body_partial: partial,
                }),
                response: None,
                error: None,
                frames: Vec::new(),
                frames_truncated: false,
                replayed_from: None,
            }
        }

        // Base64-encoded UTF-8 body is decoded and embedded; pseudo-headers dropped, Host
        // derived from URL when missing, path from URL when empty.
        let b64 = "YT0xJmI9Mg=="; // "a=1&b=2"
        let d = detail_with(
            "post",
            "https://api.target.test:8443/v1/items?id=7#frag",
            "",
            "",
            BTreeMap::from([
                (":authority".into(), "ignored".into()),
                ("X-Test".into(), "1".into()),
                ("Transfer-Encoding".into(), "chunked".into()),
            ]),
            Some(b64.into()),
            BodyEncoding::Base64,
            false,
            false,
            false,
        );
        let http = http_request_poc_from_detail(&d).expect("text base64 body → HTTP packet");
        assert!(http.starts_with("POST /v1/items?id=7 HTTP/1.1\r\n"), "{http:?}");
        assert!(http.contains("\r\nHost: api.target.test:8443\r\n"), "{http:?}");
        assert!(http.contains("\r\nX-Test: 1\r\n"), "{http:?}");
        assert!(!http.contains("authority"), "pseudo headers dropped: {http:?}");
        assert!(!http.contains("Transfer-Encoding"), "replaced by Content-Length: {http:?}");
        assert!(http.contains("\r\nContent-Length: 7\r\n"), "{http:?}");
        assert!(http.ends_with("\r\n\r\na=1&b=2"), "{http:?}");

        // GET without body has no Content-Length and ends with the blank line.
        let get = detail_with(
            "GET",
            "https://target.test/a",
            "target.test",
            "/a",
            BTreeMap::from([("Host".into(), "target.test".into())]),
            None,
            BodyEncoding::Text,
            false,
            false,
            false,
        );
        let http = http_request_poc_from_detail(&get).expect("GET packet");
        assert_eq!(http, "GET /a HTTP/1.1\r\nHost: target.test\r\n\r\n");
        assert!(!http.contains("Content-Length"));

        // Binary / non-UTF-8 / NUL bodies, partial / truncated / unavailable captures cannot be
        // pasted as text → HTTP packet is None and repro falls back to curl with a warning.
        let binary_b64 = "AP8="; // [0x00, 0xff]
        let cases = [
            (Some(binary_b64.into()), BodyEncoding::Base64, false, false, false),
            (Some("a=1\u{0}b=2".into()), BodyEncoding::Text, false, false, false),
            (Some("a=1".into()), BodyEncoding::Text, false, true, false),
            (Some("a=1".into()), BodyEncoding::Text, true, false, false),
            (Some("a=1".into()), BodyEncoding::Text, false, false, true),
        ];
        for (body, encoding, truncated, partial, unavailable) in cases {
            let d = detail_with(
                "POST",
                "https://target.test/up",
                "target.test",
                "/up",
                BTreeMap::from([("Host".into(), "target.test".into())]),
                body,
                encoding,
                truncated,
                partial,
                unavailable,
            );
            assert!(http_request_poc_from_detail(&d).is_none(), "binary/partial body must fall back");
            let repro = repro_poc_from_detail(&d);
            assert!(repro.contains("curl -X 'POST'"), "{repro:?}");
            if partial || unavailable {
                assert!(repro.starts_with("# NOTE:"), "incomplete capture warns: {repro:?}");
            }
            if truncated {
                assert!(
                    repro.starts_with("# NOTE: 抓包请求体已被截断"),
                    "truncated body warns: {repro:?}"
                );
            }
        }

        // No captured request at all → no HTTP packet; curl fallback notes the missing detail.
        let mut no_req = detail_with(
            "GET",
            "https://target.test/x",
            "target.test",
            "/x",
            BTreeMap::new(),
            None,
            BodyEncoding::Text,
            false,
            false,
            false,
        );
        no_req.request = None;
        assert!(http_request_poc_from_detail(&no_req).is_none());
        assert!(repro_poc_from_detail(&no_req).starts_with("# NOTE:"));

        // CRLF / header injection attempts are neutralized in generated packets.
        let injected = detail_with(
            "POST\r\nX-Evil: 1",
            "https://target.test/ignored",
            "target.test",
            "/a b\r\nX-Inj: 1",
            BTreeMap::from([
                ("Host".into(), "evil.test\r\nX-Injected: 1".into()),
                ("Bad Name".into(), "v".into()),
                ("X-Ok".into(), "v\r\nX-Smuggled: 1".into()),
            ]),
            None,
            BodyEncoding::Text,
            false,
            false,
            false,
        );
        let http = http_request_poc_from_detail(&injected).expect("sanitized packet");
        let lines: Vec<&str> = http
            .strip_suffix("\r\n\r\n")
            .expect("packet ends with blank line")
            .split("\r\n")
            .collect();
        assert_eq!(lines.len(), 3, "request line + Host + X-Ok only: {http:?}");
        assert_eq!(lines[0], "GET /a%20b%0D%0AX-Inj:%201 HTTP/1.1", "{http:?}");
        assert!(lines.iter().any(|l| *l == "Host: evil.testX-Injected:1"), "{http:?}");
        assert!(!lines.iter().any(|l| l.starts_with("Bad Name")), "{http:?}");
        assert!(!lines.iter().any(|l| l.starts_with("X-Smuggled")), "{http:?}");
        assert!(lines.iter().any(|l| l.starts_with("X-Ok: v")), "{http:?}");
        assert!(
            lines.iter().all(|l| !l.chars().any(|c| c.is_control())),
            "no control chars inside request/header lines: {http:?}"
        );

        let minimal = minimal_http_poc(
            "POST\r\nX-Evil: 1",
            "https://evil.test\r\nX-Injected: 1/a b?q=1\r\nInj: x",
        );
        assert_eq!(
            minimal,
            "GET /a%20b?q=1%0D%0AInj:%20x HTTP/1.1\r\nHost: evil.testX-Injected:1\r\n\r\n",
            "{minimal:?}"
        );

        // Auto-generated PoC detection: only exact legacy/system formats count as auto-generated.
        assert!(poc_looks_auto_generated("# 手动记录：...\ncurl -i -sS -X GET 'https://x.test'"));
        assert!(poc_looks_auto_generated(
            "# NOTE: 抓包请求体不完整或未捕获，执行前请补全请求体\ncurl -X 'POST' 'https://x.test'"
        ));
        assert!(poc_looks_auto_generated("POST /login HTTP/1.1\r\nHost: x.test\r\n\r\n"));
        assert!(poc_looks_auto_generated("GET / HTTP/1.1\r\n\r\n"));
        // Hand-written curl / HTTP packets are preserved (not treated as auto-generated).
        assert!(!poc_looks_auto_generated("curl -X 'POST' 'https://x.test'"));
        assert!(!poc_looks_auto_generated(
            "curl -X POST 'https://x.test/a' -H 'Cookie: s=1' --data-raw 'a=1'"
        ));
        assert!(!poc_looks_auto_generated(
            "# 手动记录：手写 curl\ncurl -X POST 'https://x.test/a' -H 'X-Test: 1'"
        ));
        assert!(!poc_looks_auto_generated(
            "POST /login HTTP/1.1\r\nHost: x.test\r\nX-Test: 1\r\n\r\n"
        ));
        assert!(!poc_looks_auto_generated(
            "POST /login HTTP/1.1\r\nHost: x.test\r\n\r\nuser=admin"
        ));
        assert!(!poc_looks_auto_generated("#!/usr/bin/env python3\nprint('exploit')"));
        assert!(!poc_looks_auto_generated("import requests\nrequests.get('https://x.test')"));
        assert!(!poc_looks_auto_generated("   "));
    }

    #[test]
    fn websocket_entries_get_readable_note_instead_of_curl_x_ws() {
        use crate::traffic::{TrafficState, TrafficSummary};

        let ws_detail = |method: &str, url: &str| TrafficDetail {
            summary: TrafficSummary {
                id: 11,
                key: "ws:1".into(),
                time: 0,
                method: method.into(),
                url: url.into(),
                host: "ws.target.test".into(),
                path: "/chat".into(),
                status: Some(101),
                status_text: Some("Switching Protocols".into()),
                mime: None,
                size: 4,
                body_bytes: 4,
                wire_bytes: 4,
                duration_ms: None,
                ttfb_ms: None,
                resource_type: Some("WebSocket".into()),
                state: TrafficState::Complete,
                session_id: None,
                project_id: None,
                instance_key: None,
                source: "browser".into(),
                owner: None,
                tab_id: None,
            },
            request: None,
            response: None,
            error: None,
            frames: Vec::new(),
            frames_truncated: false,
            replayed_from: None,
        };

        for (method, url) in [
            ("WS", "wss://ws.target.test/chat"),
            ("GET", "ws://ws.target.test:8080/live"),
        ] {
            let detail = ws_detail(method, url);
            let poc = curl_poc_from_detail(&detail);
            assert_eq!(
                poc,
                format!("# NOTE: WebSocket 条目无 HTTP 请求详情，请使用 websocat/wscat 连接 {url}")
            );
            assert!(!poc.contains("curl -X"), "{poc}");
            assert!(!poc.contains("-X 'WS'"), "{poc}");
            assert_eq!(repro_poc_from_detail(&detail), poc);
        }
    }

    #[test]
    fn auto_poc_does_not_overwrite_existing_poc_on_upsert() {
        let store = VulnStore::new(None);
        let snapshot = snap("https://a.test/a", "GET", "/a", None, None);

        // A new record stores the auto-generated PoC.
        let auto1 = "GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let mut first = new_vuln(1, "sqli", "confirmed");
        first.poc = Some(auto1.into());
        let (rec, updated) = store.add_or_update_auto_poc(first, snapshot.clone()).unwrap();
        assert!(!updated);
        assert_eq!(rec.poc.as_deref(), Some(auto1));

        // Upsert with a different auto PoC keeps the existing (possibly hand-edited) PoC.
        let auto2 = "POST /b HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let mut second = new_vuln(1, "sqli", "suspected");
        second.poc = Some(auto2.into());
        let (rec2, updated2) = store.add_or_update_auto_poc(second, snapshot.clone()).unwrap();
        assert!(updated2);
        assert_eq!(rec2.verdict, "suspected");
        assert_eq!(rec2.poc.as_deref(), Some(auto1), "auto PoC must not overwrite an existing PoC");

        // An explicit PoC passed through `add_or_update` always overwrites.
        let explicit = "curl -X POST 'https://a.test/' -H 'X-Test: 1'";
        let mut third = new_vuln(1, "sqli", "confirmed");
        third.poc = Some(explicit.into());
        let (rec3, _) = store.add_or_update(third, snapshot.clone()).unwrap();
        assert_eq!(rec3.poc.as_deref(), Some(explicit));

        // A missing/blank stored PoC is filled by an auto PoC on upsert.
        let mut blank = new_vuln(2, "xss", "suspected");
        blank.poc = None;
        let (rec_blank, _) = store.add_or_update(blank, snapshot.clone()).unwrap();
        assert_eq!(rec_blank.poc, None);
        let mut filled = new_vuln(2, "xss", "suspected");
        filled.poc = Some(auto1.into());
        let (rec4, _) = store.add_or_update_auto_poc(filled, snapshot).unwrap();
        assert_eq!(rec4.poc.as_deref(), Some(auto1));
    }

    #[test]
    fn refresh_poc_upgrades_changed_values_and_is_idempotent() {
        let path = temp_path("refresh-poc");
        let store = VulnStore::new(Some(path.clone()));
        let snapshot = snap("https://target.test/a", "GET", "/a", None, None);
        let mut legacy = new_vuln(1, "sqli", "confirmed");
        legacy.poc = Some("# 手动记录：旧 curl".into());
        store.add_or_update(legacy, snapshot.clone()).unwrap();
        let mut manual = new_vuln(2, "xss", "confirmed");
        manual.poc = Some("#!/bin/sh\necho custom".into());
        store.add_or_update(manual, snapshot).unwrap();
        let updated_at_before = store.get(1).unwrap().updated_at;

        let upgraded = "GET /a HTTP/1.1\r\nHost: target.test\r\n\r\n";
        let updated = store.refresh_poc(|record| {
            if record.id == 1 {
                Some(upgraded.into())
            } else {
                None
            }
        });
        assert_eq!(updated, 1);
        assert_eq!(store.get(1).unwrap().poc.as_deref(), Some(upgraded));
        assert_eq!(store.get(1).unwrap().updated_at, updated_at_before, "updated_at stays stable");
        assert_eq!(store.get(2).unwrap().poc.as_deref(), Some("#!/bin/sh\necho custom"));

        let reloaded = VulnStore::new(Some(path.clone()));
        assert_eq!(reloaded.get(1).unwrap().poc.as_deref(), Some(upgraded));

        // Same candidate → no rewrite.
        let again = store.refresh_poc(|record| (record.id == 1).then(|| upgraded.to_string()));
        assert_eq!(again, 0);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn backfill_poc_fills_missing_only_persists_and_skips() {
        let path = temp_path("backfill-poc");
        let store = VulnStore::new(Some(path.clone()));
        let snapshot = snap("https://target.test/a", "GET", "/a", None, None);
        // Already has a PoC -> must not be overwritten.
        let mut with_poc = new_vuln(1, "sqli", "confirmed");
        with_poc.poc = Some("curl -X GET 'https://target.test/a'".into());
        store.add_or_update(with_poc, snapshot.clone()).unwrap();
        // Missing PoC -> filled by the closure.
        let mut missing = new_vuln(2, "xss", "suspected");
        missing.url = Some("https://target.test/b".into());
        store.add_or_update(missing, snapshot.clone()).unwrap();
        // Missing PoC and closure returns None -> stays None.
        let mut unfillable = new_vuln(3, "other", "suspected");
        unfillable.url = Some("skip-me".into());
        store.add_or_update(unfillable, snapshot).unwrap();

        let updated_at_before = store.get(2).unwrap().updated_at;
        let updated = store.backfill_poc(|record| {
            if record.url.as_deref() == Some("skip-me") {
                return None;
            }
            Some(format!("curl -X GET '{}'", record.url.clone().unwrap_or_default()))
        });
        assert_eq!(updated, 1);
        assert_eq!(store.get(1).unwrap().poc.as_deref(), Some("curl -X GET 'https://target.test/a'"));
        assert_eq!(store.get(2).unwrap().poc.as_deref(), Some("curl -X GET 'https://target.test/b'"));
        assert_eq!(store.get(2).unwrap().updated_at, updated_at_before, "updated_at stays stable");
        assert_eq!(store.get(3).unwrap().poc, None);

        // Persisted through reload.
        let reloaded = VulnStore::new(Some(path.clone()));
        assert_eq!(reloaded.get(2).unwrap().poc.as_deref(), Some("curl -X GET 'https://target.test/b'"));

        // Idempotent: nothing left to fill for the previously updated record.
        let updated_again = store.backfill_poc(|record| {
            if record.url.as_deref() == Some("skip-me") {
                None
            } else {
                Some("changed".into())
            }
        });
        assert_eq!(updated_again, 0);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn poc_redaction_placeholders_and_content_encoding_are_cleaned() {
        use crate::traffic::{BodyEncoding, TrafficBody, TrafficState, TrafficSummary};
        let detail = TrafficDetail {
            summary: TrafficSummary {
                id: 12,
                key: "k12".into(),
                time: 1,
                method: "POST".into(),
                url: "https://api.target.test/login".into(),
                host: "api.target.test".into(),
                path: "/login".into(),
                status: Some(200),
                status_text: None,
                mime: None,
                size: 8,
                body_bytes: 8,
                wire_bytes: 8,
                duration_ms: None,
                ttfb_ms: None,
                resource_type: None,
                state: TrafficState::Complete,
                session_id: None,
                project_id: None,
                instance_key: None,
                source: "browser".into(),
                owner: None,
                tab_id: None,
            },
            request: Some(TrafficBody {
                headers: BTreeMap::from([
                    ("Host".into(), "api.target.test".into()),
                    ("Content-Encoding".into(), "gzip".into()),
                    ("Cookie".into(), crate::traffic::REDACTED_HEADER_VALUE.into()),
                    ("Authorization".into(), "***".into()),
                    ("X-Test".into(), "1".into()),
                ]),
                body: Some("user=admin".into()),
                body_encoding: BodyEncoding::Text,
                body_truncated: false,
                body_unavailable: false,
                body_partial: false,
            }),
            response: None,
            error: None,
            frames: Vec::new(),
            frames_truncated: false,
            replayed_from: None,
        };
        let http = http_request_poc_from_detail(&detail).expect("raw packet without fake creds");
        assert!(!http.contains(crate::traffic::REDACTED_HEADER_VALUE), "{http:?}");
        assert!(!http.contains("***"), "{http:?}");
        assert!(!http.to_ascii_lowercase().contains("content-encoding"), "{http:?}");
        assert!(!http.contains("Cookie:"), "{http:?}");
        assert!(!http.contains("Authorization:"), "{http:?}");
        assert!(http.starts_with("POST /login HTTP/1.1\r\n"), "{http:?}");
        assert!(http.contains("\r\nHost: api.target.test\r\n"), "{http:?}");
        assert!(http.contains("\r\nX-Test: 1\r\n"), "{http:?}");
        assert!(http.ends_with("\r\n\r\nuser=admin"), "{http:?}");

        // Credential-redacted captures fall back to curl with an explicit note telling the user
        // which headers to fill in (never emitting the placeholder literally).
        let poc = repro_poc_from_detail(&detail);
        assert!(poc.starts_with("# NOTE:"), "{poc}");
        assert!(poc.contains("Cookie") && poc.contains("Authorization"), "{poc}");
        assert!(poc.contains("请补全真实凭据"), "{poc}");
        assert!(!poc.contains(crate::traffic::REDACTED_HEADER_VALUE), "{poc}");
        assert!(!poc.contains("***"), "{poc}");
        assert!(!poc.contains("Content-Encoding: gzip"), "{poc}");
        assert!(poc.contains("curl -X 'POST'"), "{poc}");
        assert!(poc.contains("--data-raw 'user=admin'"), "{poc}");
    }

    #[test]
    fn auto_poc_detection_rejects_foreign_packets_and_unknown_notes() {
        // Unknown hand-written "# NOTE:" scripts are not auto-generated.
        assert!(!poc_looks_auto_generated(
            "# NOTE: my custom note\ncurl -X POST 'https://x.test/a'"
        ));
        assert!(!poc_looks_auto_generated_for(
            "# NOTE: my custom note\ncurl -X POST 'https://x.test/a'",
            None,
            Some("https://x.test/a"),
            Some("POST"),
            Some("/a"),
        ));
        assert!(poc_looks_auto_generated_for(
            "# NOTE: 抓包请求体已被截断，执行前请补全请求体\ncurl -X 'POST' 'https://x.test/a'",
            None,
            Some("https://x.test/a"),
            Some("POST"),
            Some("/a"),
        ));

        let matching = "GET /a HTTP/1.1\r\nHost: target.test\r\n\r\n";
        assert!(poc_looks_auto_generated_for(
            matching,
            None,
            Some("https://target.test/a"),
            Some("GET"),
            Some("/a")
        ));
        // Packet for another path / host / method is treated as hand-written and preserved.
        assert!(!poc_looks_auto_generated_for(
            "GET /other HTTP/1.1\r\nHost: target.test\r\n\r\n",
            None,
            Some("https://target.test/a"),
            Some("GET"),
            Some("/a")
        ));
        assert!(!poc_looks_auto_generated_for(
            "GET /a HTTP/1.1\r\nHost: other.test\r\n\r\n",
            None,
            Some("https://target.test/a"),
            Some("GET"),
            Some("/a")
        ));
        assert!(!poc_looks_auto_generated_for(
            "POST /a HTTP/1.1\r\nHost: target.test\r\n\r\n",
            None,
            Some("https://target.test/a"),
            Some("GET"),
            Some("/a")
        ));
        // Query string must match too.
        assert!(!poc_looks_auto_generated_for(
            "GET /a?x=1 HTTP/1.1\r\nHost: target.test\r\n\r\n",
            None,
            Some("https://target.test/a?x=2"),
            Some("GET"),
            Some("/a")
        ));
    }

    #[test]
    fn persist_records_is_atomic_and_never_truncates_target_on_failure() {
        let dir = std::env::temp_dir().join(format!("oxsy-vulns-atomic-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vulns.jsonl");
        let store = VulnStore::new(None);
        let (r1, _) = store
            .add_or_update(new_vuln(2, "xss", "suspected"), snap("https://x.test/", "GET", "/", None, None))
            .unwrap();
        let (r0, _) = store
            .add_or_update(new_vuln(1, "sqli", "confirmed"), snap("https://x.test/", "GET", "/", None, None))
            .unwrap();
        let records = vec![r1, r0];
        persist_records(&Some(path.clone()), &records).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        let ids: Vec<u64> = content
            .lines()
            .map(|l| serde_json::from_str::<VulnRecord>(l).unwrap().id)
            .collect();
        assert_eq!(ids, vec![1, 2], "persisted sorted by id");
        let has_tmp = |dir: &Path| {
            std::fs::read_dir(dir).ok().and_then(|entries| {
                entries.flatten().find_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.contains(".tmp-").then_some(name)
                })
            })
        };
        assert!(has_tmp(&dir).is_none(), "temp file cleaned up after success");

        // Failure: target path is a directory, so rename cannot replace it. The existing target
        // contents must be untouched (no in-place truncation fallback) and the temp removed.
        let target_dir = dir.join("as-dir");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(target_dir.join("keep.txt"), "old").unwrap();
        let err = persist_records(&Some(target_dir.clone()), &records).unwrap_err();
        assert!(err.contains("atomically replace") || err.contains("rename"), "{err}");
        assert_eq!(std::fs::read_to_string(target_dir.join("keep.txt")).unwrap(), "old");
        assert!(has_tmp(&dir).is_none(), "failed persist cleans its temp file");

        // Mutation methods keep working after a failed persist (in-memory state remains usable)
        // and log the error rather than panicking.
        let bad_target = dir.join("bad-store.jsonl");
        let bad_store = VulnStore::new(Some(bad_target.clone()));
        // Turn the target path into a directory so the atomic rename fails.
        std::fs::create_dir_all(&bad_target).unwrap();
        let (record, _) = bad_store
            .add_or_update(new_vuln(1, "sqli", "confirmed"), snap("https://x.test/", "GET", "/", None, None))
            .unwrap();
        assert_eq!(bad_store.get(record.id).unwrap().id, record.id);
        assert!(has_tmp(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
