//! HTTP download helpers with browser-like headers, 5 MiB body cap and charset decoding (§4.3.1).

use encoding_rs::{Encoding, GB18030};
use regex::Regex;
use reqwest::header::{ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use std::sync::OnceLock;
use std::time::Duration;

pub const CHROME_UA: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
pub const MAX_PAGE_BYTES: usize = 5 * 1024 * 1024;

pub fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(CHROME_UA)
        .timeout(Duration::from_secs(25))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::limited(10))
        .gzip(true)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

#[derive(Debug, Clone)]
pub struct DownloadedPage {
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub mime_type: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub body: Vec<u8>,
    pub text: String,
    pub truncated: bool,
}

impl DownloadedPage {
    pub fn is_html(&self) -> bool {
        if self.mime_type == "text/html" || self.mime_type == "application/xhtml+xml" {
            return true;
        }
        if self.mime_type.is_empty() {
            let head = &self.body[..self.body.len().min(512)];
            let s = String::from_utf8_lossy(head).to_ascii_lowercase();
            return s.contains("<html") || s.contains("<!doctype html") || s.contains("<body");
        }
        false
    }

    pub fn is_textual(&self) -> bool {
        if self.is_html() {
            return true;
        }
        let m = self.mime_type.as_str();
        m.starts_with("text/")
            || m == "application/json"
            || m == "application/xml"
            || m == "application/javascript"
            || m == "application/x-javascript"
            || m == "application/rss+xml"
            || m == "application/atom+xml"
            || m == "application/yaml"
            || m == "application/x-yaml"
            || m == "application/markdown"
            || m.ends_with("+json")
            || m.ends_with("+xml")
    }
}

/// Strip query and fragment (and any userinfo) so sensitive tokens never appear in errors/logs.
pub fn redact_url(raw: &str) -> String {
    if let Ok(u) = url::Url::parse(raw) {
        let host = u.host_str().unwrap_or("");
        let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
        return format!("{}://{host}{port}{}", u.scheme(), u.path());
    }
    raw.split(['?', '#']).next().unwrap_or(raw).to_string()
}

fn charset_from_content_type(ct: &str) -> Option<String> {
    for part in ct.split(';').skip(1) {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=')
            && k.trim().eq_ignore_ascii_case("charset")
        {
            let label = v.trim().trim_matches(['"', '\'']).trim().to_string();
            if !label.is_empty() {
                return Some(label);
            }
        }
    }
    None
}

fn meta_charset_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)<meta\b[^>]*?\bcharset\s*=\s*["']?\s*([a-zA-Z0-9_:-]+)"#).unwrap()
    })
}

fn charset_from_meta(bytes: &[u8]) -> Option<String> {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).to_string();
    meta_charset_regex()
        .captures(&head)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

fn decode_utf8_then_gbk(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    let (cow, _, had_errors) = GB18030.decode(bytes);
    if !had_errors {
        return cow.into_owned();
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Decode body bytes: strip UTF-8 BOM, honor Content-Type charset then HTML meta charset,
/// special-case GBK/GB2312/GB18030 -> GB18030, and fall back for invalid UTF-8 without charset.
pub fn decode_text(bytes: &[u8], content_type: &str) -> String {
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let label = charset_from_content_type(content_type).or_else(|| charset_from_meta(body));
    match label {
        Some(l) => {
            let clean = l.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
            if clean.is_empty() || clean == "utf-8" || clean == "utf8" {
                return decode_utf8_then_gbk(body);
            }
            if clean.contains("gbk") || clean.contains("gb2312") || clean.contains("gb18030") {
                return GB18030.decode(body).0.into_owned();
            }
            if let Some(enc) = Encoding::for_label(clean.as_bytes()) {
                return enc.decode(body).0.into_owned();
            }
            decode_utf8_then_gbk(body)
        }
        None => decode_utf8_then_gbk(body),
    }
}

fn header_string(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

pub async fn download(
    client: &reqwest::Client,
    url: &str,
    extra_headers: &[(String, String)],
) -> Result<DownloadedPage, String> {
    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_static(
            "text/html,application/xhtml+xml,application/xml;q=0.9,text/markdown;q=0.8,text/plain;q=0.7,*/*;q=0.5",
        ),
    );
    headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7"));
    headers.insert(USER_AGENT, HeaderValue::from_static(CHROME_UA));
    for (k, v) in extra_headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(name, val);
        }
    }

    let mut resp = client
        .get(url)
        .headers(headers)
        .send()
        .await
        .map_err(|e| format!("request failed for {}: {}", redact_url(url), e.without_url()))?;

    let status = resp.status();
    let final_url = resp.url().to_string();
    let content_type = header_string(resp.headers(), CONTENT_TYPE.as_str()).unwrap_or_default();
    let mime_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let etag = header_string(resp.headers(), "etag");
    let last_modified = header_string(resp.headers(), "last-modified");

    if status.as_u16() == 304 {
        return Ok(DownloadedPage {
            final_url,
            status: 304,
            content_type,
            mime_type,
            etag,
            last_modified,
            body: Vec::new(),
            text: String::new(),
            truncated: false,
        });
    }

    if !status.is_success() {
        return Err(format!("HTTP {} for {}", status.as_u16(), redact_url(&final_url)));
    }

    let mut body: Vec<u8> = Vec::new();
    let mut truncated = false;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len().saturating_add(chunk.len()) > MAX_PAGE_BYTES {
                    let remain = MAX_PAGE_BYTES.saturating_sub(body.len());
                    body.extend_from_slice(&chunk[..remain]);
                    truncated = true;
                    break;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                return Err(format!(
                    "read body failed for {}: {}",
                    redact_url(&final_url),
                    e.without_url()
                ));
            }
        }
    }

    let text = decode_text(&body, &content_type);
    Ok(DownloadedPage {
        final_url,
        status: status.as_u16(),
        content_type,
        mime_type,
        etag,
        last_modified,
        body,
        text,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_gbk_bytes_without_charset_and_with_header() {
        let sample = "中文测试正文：网络安全与渗透测试基础知识讲解，重复字符保证样本充足。";
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode(sample);
        // No charset in Content-Type and invalid UTF-8 -> must fall back to GB18030.
        let decoded = decode_text(&gbk_bytes, "text/html");
        assert_eq!(decoded, sample);

        // Explicit Content-Type charset=gbk.
        let decoded_hdr = decode_text(&gbk_bytes, "text/html; charset=gbk");
        assert_eq!(decoded_hdr, sample);

        // Meta charset inside HTML head.
        let mut with_meta = b"<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=gb2312\"></head><body>".to_vec();
        with_meta.extend_from_slice(&gbk_bytes);
        with_meta.extend_from_slice(b"</body></html>");
        let decoded_meta = decode_text(&with_meta, "text/html");
        assert!(decoded_meta.contains(sample), "meta charset decode failed: {decoded_meta}");
    }

    #[test]
    fn decode_strips_utf8_bom_and_handles_latin1() {
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice("你好 world".as_bytes());
        assert_eq!(decode_text(&with_bom, "text/plain"), "你好 world");
        let latin1_hello = [0x68u8, 0xE9, 0x6c, 0x6c, 0x6f];
        assert_eq!(decode_text(&latin1_hello, "text/plain; charset=iso-8859-1"), "héllo");
        let latin1 = [0x63u8, 0x61, 0x66, 0xE9]; // "café" in ISO-8859-1
        assert_eq!(decode_text(&latin1, "text/plain; charset=windows-1252"), "café");
    }

    #[tokio::test]
    async fn download_reads_body_and_redacts_query_on_http_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let req = String::from_utf8_lossy(&buf).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    if path.starts_with("/fail") {
                        let resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nforbidden";
                        stream.write_all(resp.as_bytes()).await.unwrap();
                    } else if path.starts_with("/nm") {
                        let resp = "HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\nConnection: close\r\n\r\n";
                        stream.write_all(resp.as_bytes()).await.unwrap();
                    } else {
                        let body = "hello world".as_bytes();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        stream.write_all(head.as_bytes()).await.unwrap();
                        stream.write_all(body).await.unwrap();
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });

        let client = build_http_client();
        let base = format!("http://{addr}");
        let ok = download(&client, &format!("{base}/ok"), &[("If-None-Match".into(), "\"old\"".into())])
            .await
            .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.text, "hello world");
        assert_eq!(ok.etag.as_deref(), Some("\"v1\""));
        assert!(ok.is_textual());
        assert!(!ok.truncated);

        let nm = download(&client, &format!("{base}/nm"), &[]).await.unwrap();
        assert_eq!(nm.status, 304);
        assert!(nm.body.is_empty());

        let err = download(&client, &format!("{base}/fail?token=supersecret123"), &[])
            .await
            .unwrap_err();
        assert!(err.contains("HTTP 403"), "{err}");
        assert!(err.contains("/fail"), "{err}");
        assert!(!err.contains("supersecret123"), "query token leaked: {err}");
        server.abort();
    }
}
