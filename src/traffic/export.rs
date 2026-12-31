//! Export helpers: HAR 1.2 documents / entries, cURL command and Python `requests` snippet.

use super::{BodyEncoding, TrafficDetail, base64_decode, base64_encode, decoded_body_len};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Convert Unix epoch milliseconds to an ISO-8601 UTC string `YYYY-MM-DDTHH:MM:SS.mmmZ`
/// (Howard Hinnant's civil-from-days algorithm; no date crate dependency).
pub fn iso8601_from_unix_ms(ms: u64) -> String {
    let total_secs = (ms / 1000) as i64;
    let millis = ms % 1000;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}.{millis:03}Z")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as i64, d as i64)
}

fn har_headers(headers: &BTreeMap<String, String>) -> Vec<Value> {
    headers
        .iter()
        .map(|(k, v)| json!({ "name": k, "value": v }))
        .collect()
}

/// Approximate HAR `headersSize` (`name: value\r\n` per header + trailing CRLF), saturating on
/// very large header blocks; `-1` means unknown (headers were not captured).
fn har_headers_size(headers: &BTreeMap<String, String>) -> i64 {
    if headers.is_empty() {
        return -1;
    }
    let mut total: u64 = 2;
    for (k, v) in headers {
        total = total.saturating_add(
            (k.len() as u64)
                .saturating_add(2)
                .saturating_add(v.len() as u64)
                .saturating_add(2),
        );
    }
    i64::try_from(total).unwrap_or(i64::MAX)
}

fn pct_decode(raw: &str) -> String {
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// HAR `queryString` array parsed from the URL query (without fragment).
fn har_query_string(url: &str) -> Vec<Value> {
    let without_fragment = url.split('#').next().unwrap_or(url);
    let Some((_, query)) = without_fragment.split_once('?') else {
        return Vec::new();
    };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            json!({ "name": pct_decode(name), "value": pct_decode(value) })
        })
        .collect()
}

fn body_mime(headers: &BTreeMap<String, String>, fallback_mime: &str) -> String {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| fallback_mime.to_string())
}

fn header_value_ci<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Build a single HAR 1.2 entry object from a stored traffic detail.
pub fn har_entry(detail: &TrafficDetail) -> Value {
    let s = &detail.summary;
    let req_headers = detail
        .request
        .as_ref()
        .map(|r| r.headers.clone())
        .unwrap_or_default();
    let res_headers = detail
        .response
        .as_ref()
        .map(|r| r.headers.clone())
        .unwrap_or_default();

    let req_body_bytes = detail
        .request
        .as_ref()
        .filter(|r| r.body.is_some())
        .map(decoded_body_len)
        .unwrap_or(0);
    let mut req_obj = json!({
        "method": s.method,
        "url": s.url,
        "httpVersion": "HTTP/1.1",
        "cookies": [],
        "queryString": har_query_string(&s.url),
        "headers": har_headers(&req_headers),
        "headersSize": har_headers_size(&req_headers),
        "bodySize": req_body_bytes,
    });
    if let Some(req) = &detail.request {
        if let Some(body) = &req.body {
            let mut pd = json!({
                "mimeType": body_mime(&req.headers, "application/octet-stream"),
                "text": body,
            });
            if req.body_encoding == BodyEncoding::Base64 {
                pd["encoding"] = json!("base64");
            }
            req_obj["postData"] = pd;
        }
    }

    // HAR `content.size` is the decoded response body length (never the request body fallback).
    // When the stored response body was truncated, the summary's `body_bytes` keeps the full
    // decoded length reported by the capture layer.
    let resp_stored_bytes = detail
        .response
        .as_ref()
        .filter(|r| r.body.is_some())
        .map(decoded_body_len)
        .unwrap_or(0);
    let resp_body_bytes = if resp_stored_bytes > 0 {
        s.body_bytes.max(resp_stored_bytes)
    } else {
        0
    };
    let resp_body_size = if resp_body_bytes > 0 {
        s.wire_bytes.max(resp_body_bytes)
    } else {
        0
    };
    let resp_mime = s
        .mime
        .clone()
        .unwrap_or_else(|| body_mime(&res_headers, ""));
    let redirect_url = header_value_ci(&res_headers, "location")
        .unwrap_or("")
        .to_string();
    let mut content = json!({
        "size": resp_body_bytes,
        "mimeType": resp_mime,
        // Backend extensions kept for compatibility with the traffic panel.
        "body_bytes": s.body_bytes,
        "wire_bytes": s.wire_bytes,
    });
    if resp_body_size > resp_body_bytes && resp_body_bytes > 0 {
        content["compression"] = json!(resp_body_size - resp_body_bytes);
    }
    if let Some(res) = &detail.response {
        if let Some(body) = &res.body {
            content["text"] = json!(body);
            if res.body_encoding == BodyEncoding::Base64 {
                content["encoding"] = json!("base64");
            }
        }
    }

    let ttfb = s.ttfb_ms.unwrap_or(0.0).max(0.0);
    let total = s.duration_ms.unwrap_or(0.0).max(0.0);
    let receive = (total - ttfb).max(0.0);

    json!({
        "startedDateTime": iso8601_from_unix_ms(s.time),
        // HAR 1.2 `_`-prefixed custom fields: traffic source/owner attribution.
        "_source": s.source,
        "_owner": s.owner,
        "time": total,
        "request": req_obj,
        "response": {
            "status": s.status.unwrap_or(0),
            "statusText": s.status_text.clone().unwrap_or_default(),
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": har_headers(&res_headers),
            "headersSize": har_headers_size(&res_headers),
            "bodySize": resp_body_size,
            "redirectURL": redirect_url,
            "content": content,
        },
        "cache": {},
        "timings": {
            "blocked": -1,
            "dns": -1,
            "connect": -1,
            "ssl": -1,
            "send": 0,
            "wait": ttfb,
            "receive": receive,
        }
    })
}

/// Build a full HAR 1.2 document (`log.version` = `"1.2"`, `creator.name` = `"0xSY-Agent"`).
pub fn har_document(entries: Vec<Value>) -> Value {
    json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "0xSY-Agent" },
            "entries": entries,
        }
    })
}

/// POSIX single-quote shell escaping (`'` -> `'\''`, wrapped in single quotes).
pub fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn strip_base64_noise(text: &str) -> String {
    text.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

/// Prefix that decodes a base64 payload from stdin (`printf ... | base64 -d |`) so binary bodies
/// can be piped into `curl --data-binary @-` without embedding NUL/non-UTF-8 bytes in argv.
fn curl_base64_stdin_prelude(base64: &str) -> String {
    format!(
        "printf '%s' {} | base64 -d | ",
        shell_single_quote(&strip_base64_noise(base64))
    )
}

/// Comment lines prepended to curl/python exports describing incomplete captures or an
/// undecodable base64 request body. `#` starts a comment in both POSIX shell and Python, so the
/// resulting export stays directly runnable.
fn export_warning_lines(detail: &TrafficDetail, base64_failed: bool) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    match &detail.request {
        Some(req) => {
            if req.body_partial || req.body_unavailable {
                lines.push(
                    "# WARNING: 抓包请求体不完整或未捕获，执行前请补全请求体".to_string(),
                );
            }
            if req.body_truncated {
                lines.push("# WARNING: 抓包请求体已被截断，执行前请补全请求体".to_string());
            }
            if base64_failed {
                lines.push(
                    "# WARNING: 请求体 base64 解码失败（可能被截断），导出已省略请求体".to_string(),
                );
                lines.push(
                    "# NOTE: 原始 base64 文本仍保存在抓包详情中，未作为请求体发送".to_string(),
                );
            }
        }
        None => {
            if detail.frames.is_empty() {
                lines.push(
                    "# WARNING: 该流量条目没有捕获到请求详情（headers/body），执行前请补全"
                        .to_string(),
                );
            }
        }
    }
    if let Some(resp) = &detail.response {
        if resp.body_partial || resp.body_unavailable {
            lines.push("# WARNING: 抓包响应体不完整或未捕获".to_string());
        }
        if resp.body_truncated {
            lines.push("# WARNING: 抓包响应体已被截断".to_string());
        }
    }
    lines
}

/// `curl -X 'METHOD' -H 'k: v' ... --data-raw/--data-binary '...' 'URL'` (skips redundant Host /
/// Content-Length). Text bodies use `--data-raw`; base64 bodies are decoded (`--data-binary`,
/// piped through `base64 -d` when the decoded bytes are not embeddable text). Incomplete
/// captures get leading `# WARNING:`/`# NOTE:` comment lines; an undecodable base64 body is
/// omitted (with a warning) instead of being sent verbatim as binary data.
pub fn curl_command(detail: &TrafficDetail) -> String {
    let mut out = format!("curl -X {}", shell_single_quote(&detail.summary.method));
    let mut prelude = String::new();
    let mut base64_failed = false;
    if let Some(req) = &detail.request {
        for (k, v) in &req.headers {
            if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length") {
                continue;
            }
            out.push_str(&format!(" -H {}", shell_single_quote(&format!("{k}: {v}"))));
        }
        if let Some(body) = &req.body {
            match req.body_encoding {
                BodyEncoding::Text => {
                    if body.contains('\0') {
                        prelude = curl_base64_stdin_prelude(&base64_encode(body.as_bytes()));
                        out.push_str(" --data-binary @-");
                    } else {
                        out.push_str(&format!(" --data-raw {}", shell_single_quote(body)));
                    }
                }
                BodyEncoding::Base64 => match base64_decode(body) {
                    Ok(bytes) => {
                        let embeddable = std::str::from_utf8(&bytes)
                            .ok()
                            .filter(|text| !text.contains('\0'));
                        if let Some(text) = embeddable {
                            out.push_str(&format!(" --data-binary {}", shell_single_quote(text)));
                        } else {
                            prelude = curl_base64_stdin_prelude(body);
                            out.push_str(" --data-binary @-");
                        }
                    }
                    Err(_) => {
                        // Truncated/invalid base64: never send the base64 text itself as the
                        // binary body (it would silently post the wrong bytes). Omit the body
                        // and prepend a warning telling the user to recover it from the capture.
                        base64_failed = true;
                    }
                },
            }
        }
    }
    out.push(' ');
    out.push_str(&shell_single_quote(&detail.summary.url));
    let mut lines = export_warning_lines(detail, base64_failed);
    lines.push(format!("{prelude}{out}"));
    lines.join("\n")
}

fn json_str_literal(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// Runnable Python `requests` snippet (`import requests\n\nresp = requests.request(...)`).
/// Base64 request bodies are decoded to raw bytes and passed through `base64.b64decode`.
/// Incomplete captures get leading `# WARNING:`/`# NOTE:` comment lines; an undecodable base64
/// body is omitted (with a warning) instead of being sent as literal base64 text.
pub fn python_command(detail: &TrafficDetail) -> String {
    let method = json_str_literal(&detail.summary.method);
    let url = json_str_literal(&detail.summary.url);
    let headers_json = detail
        .request
        .as_ref()
        .map(|r| serde_json::to_string(&r.headers).unwrap_or_else(|_| "{}".into()))
        .unwrap_or_else(|| "{}".into());
    let mut import_extra = String::new();
    let mut base64_failed = false;
    let body_part = match detail.request.as_ref().and_then(|r| {
        r.body.as_ref().map(|b| (r, b))
    }) {
        None => String::new(),
        Some((req, body)) => match req.body_encoding {
            BodyEncoding::Text => format!(", data={}", json_str_literal(body)),
            BodyEncoding::Base64 => match base64_decode(body) {
                Ok(_) => {
                    import_extra = "from base64 import b64decode\n".to_string();
                    format!(
                        ", data=b64decode({})",
                        json_str_literal(&strip_base64_noise(body))
                    )
                }
                Err(_) => {
                    // Omit the body rather than posting the base64 text as the payload.
                    base64_failed = true;
                    String::new()
                }
            },
        },
    };
    let mut lines = export_warning_lines(detail, base64_failed);
    lines.push(format!(
        "import requests\n{import_extra}\nresp = requests.request({method}, {url}, headers={headers_json}{body_part}, timeout=30)\nprint(resp.status_code)\nprint(resp.text)\n"
    ));
    lines.join("\n")
}

/// `content` string for `GET /api/traffic/{id}/export?format=...` (all three formats return
/// `{"format":..., "content":...}`; `har` content is a pretty-printed valid HAR 1.2 document
/// with a single `log.entries` element).
pub fn export_content(detail: &TrafficDetail, format: &str) -> Option<(&'static str, String)> {
    match format.trim().to_ascii_lowercase().as_str() {
        "curl" => Some(("curl", curl_command(detail))),
        "python" => Some(("python", python_command(detail))),
        "har" => Some((
            "har",
            serde_json::to_string_pretty(&har_document(vec![har_entry(detail)])).unwrap_or_default(),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::{TrafficState, TrafficSummary};

    fn sample() -> TrafficDetail {
        TrafficDetail {
            summary: TrafficSummary {
                id: 7,
                key: "k7".into(),
                time: 1_700_000_000_123,
                method: "POST".into(),
                url: "http://example.com/a".into(),
                host: "example.com".into(),
                path: "/a".into(),
                status: Some(200),
                status_text: Some("OK".into()),
                mime: Some("text/plain".into()),
                size: 5,
                body_bytes: 5,
                wire_bytes: 5,
                duration_ms: Some(30.0),
                ttfb_ms: Some(10.0),
                resource_type: None,
                state: TrafficState::Complete,
                session_id: None,
                project_id: None,
                instance_key: None,
                source: "browser".into(),
                owner: None,
                tab_id: None,
            },
            request: Some(crate::traffic::TrafficBody {
                headers: BTreeMap::from([
                    ("Host".into(), "example.com".into()),
                    ("X-Note".into(), "it's ok".into()),
                ]),
                body: Some("hi 'there'".into()),
                body_encoding: BodyEncoding::Text,
                body_truncated: false,
                body_unavailable: false,
                body_partial: false,
            }),
            response: Some(crate::traffic::TrafficBody {
                headers: BTreeMap::new(),
                body: Some("hello".into()),
                body_encoding: BodyEncoding::Text,
                body_truncated: false,
                body_unavailable: false,
                body_partial: false,
            }),
            error: None,
            frames: Vec::new(),
            frames_truncated: false,
            replayed_from: None,
        }
    }

    #[test]
    fn iso_har_curl_python_shapes() {
        assert_eq!(iso8601_from_unix_ms(0), "1970-01-01T00:00:00.000Z");
        let d = sample();
        let h = har_entry(&d);
        assert_eq!(h["startedDateTime"], "2023-11-14T22:13:20.123Z");
        assert_eq!(h["_source"], "browser");
        assert_eq!(h["_owner"], Value::Null);
        // Agent traffic attribution exported as HAR `_`-prefixed extension fields.
        let mut owned = d.clone();
        owned.summary.source = "agent".into();
        owned.summary.owner = Some("main:web-fetch".into());
        let ho = har_entry(&owned);
        assert_eq!(ho["_source"], "agent");
        assert_eq!(ho["_owner"], "main:web-fetch");
        assert_eq!(h["response"]["status"], 200);
        assert_eq!(h["response"]["content"]["size"], 5);
        assert_eq!(h["response"]["content"]["body_bytes"], 5);
        assert_eq!(h["response"]["content"]["wire_bytes"], 5);
        assert_eq!(h["timings"]["wait"], 10.0);
        assert_eq!(h["timings"]["receive"], 20.0);
        let doc = har_document(vec![h]);
        assert_eq!(doc["log"]["version"], "1.2");
        assert_eq!(doc["log"]["creator"]["name"], "0xSY-Agent");

        let curl = curl_command(&d);
        assert!(curl.starts_with("curl -X 'POST'"), "{curl}");
        assert!(!curl.contains("Host:"), "Host skipped: {curl}");
        assert!(curl.contains("--data-raw 'hi '\\''there'\\'''"), "{curl}");
        assert!(curl.contains("X-Note: it'\\''s ok"));

        let py = python_command(&d);
        assert!(py.starts_with("import requests\n\nresp = requests.request("), "{py}");
        assert!(py.contains("timeout=30"));

        for fmt in ["curl", "python", "har"] {
            let (name, content) = export_content(&d, fmt).unwrap();
            assert_eq!(name, fmt);
            assert!(!content.is_empty());
            if fmt == "har" {
                // Single-entry export is a complete HAR 1.2 document (`log.entries`).
                let v: Value = serde_json::from_str(&content).unwrap();
                assert_eq!(v["log"]["version"], "1.2");
                assert_eq!(v["log"]["creator"]["name"], "0xSY-Agent");
                let entries = v["log"]["entries"].as_array().unwrap();
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0]["request"]["method"], "POST");
                assert_eq!(entries[0]["response"]["status"], 200);
            }
        }
        assert!(export_content(&d, "xml").is_none());
    }

    #[test]
    fn har_entry_has_valid_spec_fields_and_empty_body_boundaries() {
        let mut d = sample();
        d.summary.url = "http://example.com/a?x=1&y=hello+world".into();
        d.response.as_mut().unwrap().headers = BTreeMap::from([
            ("Content-Type".into(), "text/plain".into()),
            ("Location".into(), "http://example.com/next".into()),
        ]);
        d.summary.wire_bytes = 20;
        d.summary.size = 20;
        let h = har_entry(&d);
        assert_eq!(h["request"]["httpVersion"], "HTTP/1.1");
        assert_eq!(h["request"]["cookies"], json!([]));
        assert_eq!(
            h["request"]["queryString"],
            json!([{"name": "x", "value": "1"}, {"name": "y", "value": "hello world"}])
        );
        assert!(h["request"]["headersSize"].as_i64().unwrap() > 0);
        assert_eq!(h["request"]["bodySize"], 10, "hi 'there' is 10 bytes");
        assert_eq!(h["response"]["bodySize"], 20);
        assert_eq!(h["response"]["headersSize"].as_i64().unwrap() > 0, true);
        assert_eq!(h["response"]["redirectURL"], "http://example.com/next");
        assert_eq!(h["response"]["content"]["size"], 5, "decoded response body bytes");
        assert_eq!(h["response"]["content"]["compression"], 15);
        assert_eq!(h["cache"], json!({}));
        assert!(h["timings"]["blocked"].is_number());
        assert!(h["timings"]["wait"].is_number());

        // Empty response body (204) with a request body: content.size/bodySize stay 0 while the
        // request body size remains intact, and headersSize is -1 when headers were not captured.
        let mut empty = sample();
        empty.summary.status = Some(204);
        empty.summary.status_text = Some("No Content".into());
        empty.summary.body_bytes = 10;
        empty.summary.wire_bytes = 10;
        empty.summary.size = 10;
        empty.response = Some(crate::traffic::TrafficBody {
            headers: BTreeMap::new(),
            body: Some(String::new()),
            body_encoding: BodyEncoding::Text,
            body_truncated: false,
            body_unavailable: false,
            body_partial: false,
        });
        let he = har_entry(&empty);
        assert_eq!(he["response"]["content"]["size"], 0);
        assert_eq!(he["response"]["bodySize"], 0);
        assert_eq!(he["response"]["headersSize"], -1);
        assert_eq!(he["request"]["bodySize"], 10);
        assert_eq!(he["request"]["postData"]["text"], "hi 'there'");

        // Huge header maps must not overflow headersSize.
        let mut huge = sample();
        huge.response.as_mut().unwrap().headers =
            BTreeMap::from([("X-Big".into(), "a".repeat(10_000))]);
        let hh = har_entry(&huge);
        assert!(hh["response"]["headersSize"].as_i64().unwrap() > 10_000);

        // Truncated stored response body: content.size/bodySize use the full decoded length and
        // wire length reported by the capture layer.
        let mut truncated = sample();
        truncated.summary.body_bytes = 1000;
        truncated.summary.wire_bytes = 1200;
        truncated.summary.size = 1200;
        let resp = truncated.response.as_mut().unwrap();
        resp.body = Some("abc".into());
        resp.body_truncated = true;
        let ht = har_entry(&truncated);
        assert_eq!(ht["response"]["content"]["size"], 1000);
        assert_eq!(ht["response"]["bodySize"], 1200);
        assert_eq!(ht["response"]["content"]["compression"], 200);
    }

    #[test]
    fn base64_request_bodies_decode_for_curl_and_python_exports() {
        // Valid UTF-8 decoded body -> embedded as --data-binary text / b64decode in Python.
        let mut text = sample();
        text.request.as_mut().unwrap().body = Some(base64_encode(b"hello binary world"));
        text.request.as_mut().unwrap().body_encoding = BodyEncoding::Base64;
        let curl = curl_command(&text);
        assert!(curl.contains("--data-binary 'hello binary world'"), "{curl}");
        assert!(!curl.contains("--data-raw"), "{curl}");
        let py = python_command(&text);
        assert!(py.starts_with("import requests\nfrom base64 import b64decode\n\nresp = requests.request("), "{py}");
        assert!(py.contains("data=b64decode(\"aGVsbG8gYmluYXJ5IHdvcmxk\")"), "{py}");

        // Non-UTF-8 binary body -> curl pipes decoded bytes from stdin; Python uses b64decode.
        let raw: Vec<u8> = vec![0x00, 0xff, 0x10, 0x80, b'A', 0x0a];
        let b64 = base64_encode(&raw);
        let mut bin = sample();
        bin.request.as_mut().unwrap().body = Some(b64.clone());
        bin.request.as_mut().unwrap().body_encoding = BodyEncoding::Base64;
        let curl = curl_command(&bin);
        assert!(curl.starts_with(&format!("printf '%s' '{b64}' | base64 -d | curl -X 'POST'")), "{curl}");
        assert!(curl.contains("--data-binary @-"), "{curl}");
        let py = python_command(&bin);
        assert!(py.contains(&format!("data=b64decode(\"{b64}\")")), "{py}");

        // Invalid/truncated base64 is omitted with a warning comment instead of posting the
        // base64 text itself as binary data.
        let mut bad = sample();
        bad.request.as_mut().unwrap().body = Some("QUJDRA".into()); // missing padding
        bad.request.as_mut().unwrap().body_encoding = BodyEncoding::Base64;
        let curl = curl_command(&bad);
        assert!(curl.starts_with("# WARNING: 请求体 base64 解码失败"), "{curl}");
        assert!(curl.contains("# NOTE:"), "{curl}");
        assert!(!curl.contains("--data-binary"), "{curl}");
        assert!(!curl.contains("--data-raw"), "{curl}");
        assert!(!curl.contains("QUJDRA"), "raw base64 must not be sent as a body: {curl}");
        assert!(curl.contains("curl -X 'POST'"), "{curl}");
        assert!(curl.ends_with("'http://example.com/a'"), "{curl}");
        let py = python_command(&bad);
        assert!(py.starts_with("# WARNING: 请求体 base64 解码失败"), "{py}");
        assert!(py.contains("# NOTE:"), "{py}");
        assert!(!py.contains("data="), "undecodable base64 body must be omitted: {py}");
        assert!(!py.contains("b64decode"), "{py}");
        assert!(!py.contains("QUJDRA"), "{py}");
        assert!(py.contains("import requests\n\nresp = requests.request("), "{py}");

        // Text body containing NUL falls back to the base64 stdin pipeline.
        let mut nul = sample();
        nul.request.as_mut().unwrap().body = Some("a\0b".into());
        let curl = curl_command(&nul);
        assert!(curl.starts_with("printf '%s' 'YQBi' | base64 -d | curl -X 'POST'"), "{curl}");
    }

    #[test]
    fn curl_and_python_exports_warn_for_incomplete_truncated_and_missing_captures() {
        // Clean capture: no warning comments.
        let clean = sample();
        assert!(!curl_command(&clean).contains("# WARNING:"), "{}", curl_command(&clean));
        assert!(!curl_command(&clean).contains("# NOTE:"));
        assert!(!python_command(&clean).contains("# WARNING:"));
        assert!(!python_command(&clean).contains("# NOTE:"));

        // Truncated/partial/unavailable request + response bodies -> prefix warnings.
        let mut incomplete = sample();
        {
            let req = incomplete.request.as_mut().unwrap();
            req.body_partial = true;
            req.body_truncated = true;
            req.body_unavailable = true;
        }
        {
            let resp = incomplete.response.as_mut().unwrap();
            resp.body_partial = true;
            resp.body_truncated = true;
            resp.body_unavailable = true;
        }
        let curl = curl_command(&incomplete);
        let py = python_command(&incomplete);
        for out in [&curl, &py] {
            assert!(out.starts_with("# WARNING: 抓包请求体不完整或未捕获，执行前请补全请求体"), "{out}");
            assert!(out.contains("# WARNING: 抓包请求体已被截断，执行前请补全请求体"), "{out}");
            assert!(out.contains("# WARNING: 抓包响应体不完整或未捕获"), "{out}");
            assert!(out.contains("# WARNING: 抓包响应体已被截断"), "{out}");
        }
        assert!(curl.contains("curl -X 'POST'"));
        assert!(py.contains("import requests"));
        // Warnings are comments only: the actual command/script still starts on its own line.
        assert!(curl.lines().any(|l| l.starts_with("curl -X 'POST'")), "{curl}");
        assert!(py.lines().any(|l| l.starts_with("import requests")), "{py}");

        // Missing request details warn only when there are no WebSocket/replay frames.
        let mut missing = sample();
        missing.request = None;
        missing.frames = Vec::new();
        for out in [curl_command(&missing), python_command(&missing)] {
            assert!(
                out.starts_with("# WARNING: 该流量条目没有捕获到请求详情（headers/body），执行前请补全"),
                "{out}"
            );
        }
        missing.frames.push(crate::traffic::WsFrame {
            time: 1,
            direction: "out".into(),
            opcode: 1,
            data: "hi".into(),
            truncated: false,
        });
        assert!(!curl_command(&missing).contains("# WARNING:"));
        assert!(!python_command(&missing).contains("# WARNING:"));
    }
}
