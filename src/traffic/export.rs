//! Export helpers: HAR 1.2 documents / entries, cURL command and Python `requests` snippet.

use super::{BodyEncoding, TrafficDetail};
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

fn body_mime(headers: &BTreeMap<String, String>, fallback_mime: &str) -> String {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| fallback_mime.to_string())
}

/// Build a single HAR 1.2 entry object from a stored traffic detail.
pub fn har_entry(detail: &TrafficDetail) -> Value {
    let s = &detail.summary;
    let req_headers = detail
        .request
        .as_ref()
        .map(|r| r.headers.clone())
        .unwrap_or_default();
    let mut req_obj = json!({
        "method": s.method,
        "url": s.url,
        "headers": har_headers(&req_headers),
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

    let res_headers = detail
        .response
        .as_ref()
        .map(|r| r.headers.clone())
        .unwrap_or_default();
    let mut content = json!({
        "size": s.size,
        "body_bytes": s.body_bytes,
        "wire_bytes": s.wire_bytes,
        "mimeType": s.mime.clone().unwrap_or_else(|| body_mime(&res_headers, "")),
    });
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
        "time": total,
        "request": req_obj,
        "response": {
            "status": s.status.unwrap_or(0),
            "statusText": s.status_text.clone().unwrap_or_default(),
            "headers": har_headers(&res_headers),
            "content": content,
        },
        "timings": {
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

/// `curl -X 'METHOD' -H 'k: v' ... --data-raw '...' 'URL'` (skips redundant Host / Content-Length).
pub fn curl_command(detail: &TrafficDetail) -> String {
    let mut out = format!("curl -X {}", shell_single_quote(&detail.summary.method));
    if let Some(req) = &detail.request {
        for (k, v) in &req.headers {
            if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length") {
                continue;
            }
            out.push_str(&format!(" -H {}", shell_single_quote(&format!("{k}: {v}"))));
        }
        if let Some(body) = &req.body {
            out.push_str(&format!(" --data-raw {}", shell_single_quote(body)));
        }
    }
    out.push(' ');
    out.push_str(&shell_single_quote(&detail.summary.url));
    out
}

fn json_str_literal(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// Runnable Python `requests` snippet (`import requests\n\nresp = requests.request(...)`).
pub fn python_command(detail: &TrafficDetail) -> String {
    let method = json_str_literal(&detail.summary.method);
    let url = json_str_literal(&detail.summary.url);
    let headers_json = detail
        .request
        .as_ref()
        .map(|r| serde_json::to_string(&r.headers).unwrap_or_else(|_| "{}".into()))
        .unwrap_or_else(|| "{}".into());
    let body_part = detail
        .request
        .as_ref()
        .and_then(|r| r.body.as_ref())
        .map(|b| format!(", data={}", json_str_literal(b)))
        .unwrap_or_default();
    format!(
        "import requests\n\nresp = requests.request({method}, {url}, headers={headers_json}{body_part}, timeout=30)\nprint(resp.status_code)\nprint(resp.text)\n"
    )
}

/// `content` string for `GET /api/traffic/{id}/export?format=...` (all three formats return
/// `{"format":..., "content":...}`; `har` content is the pretty-printed single HAR entry JSON).
pub fn export_content(detail: &TrafficDetail, format: &str) -> Option<(&'static str, String)> {
    match format.trim().to_ascii_lowercase().as_str() {
        "curl" => Some(("curl", curl_command(detail))),
        "python" => Some(("python", python_command(detail))),
        "har" => Some(("har", serde_json::to_string_pretty(&har_entry(detail)).unwrap_or_default())),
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
            replayed_from: None,
        }
    }

    #[test]
    fn iso_har_curl_python_shapes() {
        assert_eq!(iso8601_from_unix_ms(0), "1970-01-01T00:00:00.000Z");
        let d = sample();
        let h = har_entry(&d);
        assert_eq!(h["startedDateTime"], "2023-11-14T22:13:20.123Z");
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
                let v: Value = serde_json::from_str(&content).unwrap();
                assert_eq!(v["request"]["method"], "POST");
            }
        }
        assert!(export_content(&d, "xml").is_none());
    }
}
