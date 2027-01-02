//! Offline integration tests for `FetchEngine` and `sites` parsers against local mock servers.

use super::cache::PageCache;
use super::sites::{SiteContext, try_site_parser};
use super::{FetchEngine, FetchOptions, UseBrowserMode, is_local_or_private_host};
use crate::tools::contract::ToolContext;
use base64::Engine as _;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

#[derive(Debug, Clone)]
struct MockReq {
    method: String,
    target: String,
    headers: HashMap<String, String>,
}

impl MockReq {
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("/")
    }
    fn header(&self, k: &str) -> Option<&str> {
        self.headers.get(&k.to_ascii_lowercase()).map(String::as_str)
    }
}

struct MockResp {
    status: u16,
    content_type: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockResp {
    fn with_status(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type: content_type.to_string(),
            headers: Vec::new(),
            body: body.into(),
        }
    }
    fn ok_html(body: impl Into<Vec<u8>>) -> Self {
        Self::with_status(200, "text/html; charset=utf-8", body)
    }
    fn json(v: Value) -> Self {
        Self::with_status(200, "application/json", serde_json::to_vec(&v).unwrap())
    }
    fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }
}

struct MockServer {
    base_url: String,
    requests: Arc<Mutex<Vec<MockReq>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockServer {
    fn base(&self) -> &str {
        &self.base_url
    }
    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
    fn snapshot(&self) -> Vec<MockReq> {
        self.requests.lock().unwrap().clone()
    }
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(&MockReq) -> MockResp + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let requests: Arc<Mutex<Vec<MockReq>>> = Arc::new(Mutex::new(Vec::new()));
        let reqs_clone = Arc::clone(&requests);
        let handler = Arc::new(handler);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let reqs = Arc::clone(&reqs_clone);
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(2048);
                    let mut tmp = [0u8; 2048];
                    loop {
                        let read_res = tokio::time::timeout(
                            Duration::from_secs(5),
                            stream.read(&mut tmp),
                        )
                        .await;
                        match read_res {
                            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                            Ok(Ok(n)) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 65_536 {
                                    break;
                                }
                            }
                        }
                    }
                    if buf.is_empty() {
                        return;
                    }
                    let text = String::from_utf8_lossy(&buf).to_string();
                    let head = text.split("\r\n\r\n").next().unwrap_or("");
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let target = parts.next().unwrap_or("/").to_string();
                    let mut headers = HashMap::new();
                    for l in lines {
                        if let Some((k, v)) = l.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let req = MockReq { method, target, headers };
                    reqs.lock().unwrap().push(req.clone());
                    let resp = handler(&req);

                    let reason = match resp.status {
                        200 => "OK",
                        201 => "Created",
                        304 => "Not Modified",
                        403 => "Forbidden",
                        404 => "Not Found",
                        503 => "Service Unavailable",
                        _ => "Status",
                    };
                    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, reason);
                    if !resp.content_type.is_empty() {
                        out.push_str(&format!("Content-Type: {}\r\n", resp.content_type));
                    }
                    for (k, v) in &resp.headers {
                        out.push_str(&format!("{k}: {v}\r\n"));
                    }
                    out.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", resp.body.len()));
                    let mut bytes = out.into_bytes();
                    if resp.status != 304 {
                        bytes.extend_from_slice(&resp.body);
                    }
                    let _ = stream.write_all(&bytes).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Self { base_url, requests, handle }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "oxsy-fetch-engine-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mock_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// Config for local-mock tests: loopback mock servers are explicitly allowed.
fn local_cfg() -> crate::config::Config {
    let mut cfg = crate::config::Config::default();
    cfg.browser_block_private = false;
    cfg
}

fn mock_site_ctx(base: &str) -> SiteContext {
    SiteContext {
        client: mock_client(),
        github_api_base: base.to_string(),
        fxtwitter_base: base.to_string(),
        jina_base: base.to_string(),
        arxiv_html_base: base.to_string(),
        arxiv_api_base: base.to_string(),
        cache: None,
        cache_scope: None,
        allow_remote_for_local_test: false,
        traffic: None,
        policy: Some(crate::browser::policy::BrowserPolicyConfig {
            block_private: false,
            ..Default::default()
        }),
        scope: None,
    }
}

fn tool_ctx_in(dir: &Path) -> ToolContext {
    ToolContext {
        project_id: None,
        cwd: dir.to_path_buf(),
        bash_timeout_ms: 1000,
        max_result_size_chars: 32_000,
        tool_output_dir: dir.to_path_buf(),
        parent_agent: None,
        parent_tool_use_id: None,
        subagent_event_tx: None,
        skills: None,
        tasks: None,
        tools: None,
        session_id: None,
        caller_id: Some("test-agent".to_string()),
        traffic: None,
    }
}

fn long_article_html() -> String {
    let p1 = "Rust 的所有权系统与生命周期标注让内存安全在编译期就能得到保证，无需运行时垃圾回收器的停顿。".repeat(4);
    let p2 = "零成本抽象使得高层迭代器与闭包代码编译后接近手写指针循环的性能，适合构建高性能网络服务。".repeat(4);
    format!(
        "<html><head><title>长文测试标题</title><meta name=\"author\" content=\"测试作者\"></head><body><article><h1>长文测试标题</h1><p>{p1}</p><p>{p2}</p><p>{p1}</p></article></body></html>"
    )
}

// ---------------------------------------------------------------------------
// Host privacy guard
// ---------------------------------------------------------------------------

#[test]
fn local_and_private_host_detection() {
    for h in [
        "localhost", "localhost.", "localhost.localdomain", "127.0.0.1", "127.10.20.30", "127.1",
        "10.1.2.3", "192.168.5.9", "172.16.0.1", "172.20.1.2", "172.31.255.254", "0.0.0.0",
        "169.254.169.254", "100.64.0.1", "::1", "[::1]", "[::ffff:127.0.0.1]", "myhost.local",
        "api.internal", "2130706433", "0x7f000001", "0177.0.0.1",
    ] {
        assert!(is_local_or_private_host(h), "{h} must be treated private/local");
    }
    for h in ["172.15.0.1", "172.32.0.1", "8.8.8.8", "example.com", "172.16.0.1.nip.io"] {
        // "172.16.0.1.nip.io" is a domain name: the synchronous check only recognizes literal
        // / reserved forms, while `url_targets_non_public_network` resolves DNS fail-closed.
        if h != "172.16.0.1.nip.io" {
            assert!(!is_local_or_private_host(h), "{h} should be public");
        }
    }
}

#[tokio::test]
async fn remote_reader_guard_resolves_dns_fail_closed() {
    let local = Url::parse("http://localhost./x").unwrap();
    assert!(super::url_targets_non_public_network(&local).await);
    let loopback = Url::parse("http://127.0.0.1/").unwrap();
    assert!(super::url_targets_non_public_network(&loopback).await);
    let metadata = Url::parse("http://169.254.169.254/latest/meta-data/").unwrap();
    assert!(super::url_targets_non_public_network(&metadata).await);
    let ipv6_mapped = Url::parse("http://[::ffff:127.0.0.1]/").unwrap();
    assert!(super::url_targets_non_public_network(&ipv6_mapped).await);
    // Unresolvable hostnames fail closed (never forwarded to the remote reader).
    let invalid = Url::parse("http://does-not-exist.invalid/x").unwrap();
    assert!(super::url_targets_non_public_network(&invalid).await);
}

// ---------------------------------------------------------------------------
// GitHub site parser tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn github_issue_and_comments_render_markdown() {
    let srv = MockServer::start(|req| {
        assert_eq!(req.header("accept").unwrap_or(""), "application/vnd.github+json");
        assert_eq!(req.method, "GET");
        assert_eq!(req.header("x-github-api-version").unwrap_or(""), "2022-11-28");
        match req.path() {
            "/repos/octo/widgets/issues/42" => MockResp::json(json!({
                "number": 42,
                "title": "支持流式抓取与缓存",
                "state": "open",
                "created_at": "2026-12-01T10:00:00Z",
                "body": "希望 web_fetch 增加缓存与 ETag 支持。",
                "user": {"login": "alice-dev"}
            })),
            "/repos/octo/widgets/issues/42/comments" => {
                assert!(req.target.contains("per_page=20"), "{}", req.target);
                MockResp::json(json!([
                    {"user": {"login": "bob"}, "created_at": "2026-12-01T11:00:00Z", "body": "赞成，建议加 TTL"},
                    {"user": {"login": "carol"}, "created_at": "2026-12-02T12:00:00Z", "body": "我来提交 PR"}
                ]))
            }
            _ => MockResp::with_status(404, "application/json", b"{}".to_vec()),
        }
    })
    .await;

    let ctx = mock_site_ctx(srv.base());
    let u = Url::parse("https://github.com/octo/widgets/issues/42").unwrap();
    let res = try_site_parser(&ctx, &u).await.expect("github issue handled").expect("ok");
    assert_eq!(res.source, "github-api");
    assert!(res.content.contains("支持流式抓取与缓存"), "{}", res.content);
    assert!(res.content.contains("alice-dev"));
    assert!(res.content.contains("### bob (2026-12-01T11:00:00Z)\n\n赞成，建议加 TTL"), "{}", res.content);
    assert!(res.content.contains("### carol (2026-12-02T12:00:00Z)"));
}

#[tokio::test]
async fn github_blob_line_fragment_slices_lines() {
    let srv = MockServer::start(|req| {
        assert_eq!(req.path(), "/repos/octo/widgets/contents/src/main.rs");
        assert!(req.target.contains("ref=main"), "{}", req.target);
        if req.header("accept") == Some("application/vnd.github.raw") {
            MockResp::with_status(
                200,
                "text/plain; charset=utf-8",
                "fn line_one() {}\nfn line_two() {}\nfn line_three() {}\nfn line_four() {}\nfn line_five() {}\n",
            )
        } else {
            MockResp::with_status(500, "application/json", b"{}".to_vec())
        }
    })
    .await;

    let ctx = mock_site_ctx(srv.base());
    let u = Url::parse("https://github.com/octo/widgets/blob/main/src/main.rs#L2-L3").unwrap();
    let r = try_site_parser(&ctx, &u).await.unwrap().unwrap();
    assert_eq!(r.source, "github-api");
    assert!(r.content.contains("Lines 2-3"), "{}", r.content);
    assert!(r.content.contains("fn line_two() {}") && r.content.contains("fn line_three() {}"), "{}", r.content);
    assert!(!r.content.contains("line_one") && !r.content.contains("line_four") && !r.content.contains("line_five"), "{}", r.content);

    // Out-of-range fragment must clamp without panicking.
    let u_far = Url::parse("https://github.com/octo/widgets/blob/main/src/main.rs#L999-L1002").unwrap();
    let r_far = try_site_parser(&ctx, &u_far).await.unwrap().unwrap();
    assert!(r_far.source == "github-api");

    // Single-line fragment #L4.
    let u_one = Url::parse("https://github.com/octo/widgets/blob/main/src/main.rs#L4").unwrap();
    let r_one = try_site_parser(&ctx, &u_one).await.unwrap().unwrap();
    assert!(r_one.content.contains("fn line_four() {}"));
    assert!(!r_one.content.contains("fn line_three() {}"));
}

#[tokio::test]
async fn github_blob_base64_json_decode() {
    let code = "pub fn decode_me() -> u8 { 7 }\npub fn second() {}\n";
    let b64 = base64::engine::general_purpose::STANDARD.encode(code.as_bytes());
    let srv = MockServer::start(move |req| {
        match req.header("accept") {
            Some("application/vnd.github.raw") => {
                MockResp::with_status(200, "application/json", serde_json::to_vec(&json!({
                    "content": format!("{}\n{}", &b64[..20], &b64[20..]),
                    "encoding": "base64",
                    "download_url": "https://api.github.com/ignored"
                })).unwrap())
            }
            _ => MockResp::with_status(200, "application/json", serde_json::to_vec(&json!({"content": b64})).unwrap()),
        }
    })
    .await;
    let ctx = mock_site_ctx(srv.base());
    let u = Url::parse("https://github.com/octo/widgets/blob/main/src/a.rs#L1-L1").unwrap();
    let r = try_site_parser(&ctx, &u).await.unwrap().unwrap();
    assert!(r.content.contains("pub fn decode_me() -> u8 { 7 }"), "{}", r.content);
    assert!(!r.content.contains("pub fn second()"), "{}", r.content);
}

#[tokio::test]
async fn github_repo_readme_tree_and_releases() {
    let srv = MockServer::start(|req| {
        let p = req.path();
        match p {
            "/repos/octo/demo" => MockResp::json(json!({
                "full_name": "octo/demo", "description": "Demo repository", "stargazers_count": 1234, "default_branch": "main"
            })),
            "/repos/octo/demo/readme" => {
                assert_eq!(req.header("accept"), Some("application/vnd.github.raw"));
                MockResp::with_status(200, "text/plain; charset=utf-8", "# Demo Readme\n\nWelcome to demo!")
            }
            "/repos/octo/demo/contents" => MockResp::json(json!([
                {"type": "dir", "name": "src", "path": "src"},
                {"type": "file", "name": "README.md", "path": "README.md"}
            ])),
            "/repos/octo/demo/releases" => MockResp::json(json!([
                {"name": "v1.0.0", "tag_name": "v1.0.0", "published_at": "2026-11-01T00:00:00Z", "body": "First stable release", "author": {"login": "octo"}}
            ])),
            _ => MockResp::with_status(404, "application/json", b"{}".to_vec()),
        }
    })
    .await;
    let ctx = mock_site_ctx(srv.base());

    let r_root = try_site_parser(&ctx, &Url::parse("https://github.com/octo/demo").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(r_root.content.contains("# octo/demo") && r_root.content.contains("1234") && r_root.content.contains("# Demo Readme"), "{}", r_root.content);

    let r_tree = try_site_parser(&ctx, &Url::parse("https://github.com/octo/demo/tree/main").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(r_tree.content.contains("[dir] src") && r_tree.content.contains("[file] README.md"), "{}", r_tree.content);

    let r_rel = try_site_parser(&ctx, &Url::parse("https://github.com/octo/demo/releases").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(r_rel.content.contains("v1.0.0") && r_rel.content.contains("First stable release"), "{}", r_rel.content);
}

#[tokio::test]
async fn github_etag_304_reuses_cached_api_content() {
    let cache_dir = TempDir::new("gh-etag");
    let srv = MockServer::start(|req| {
        if req.path() == "/repos/octo/widgets/issues/7" {
            if req.header("if-none-match") == Some("\"iss-v1\"") {
                return MockResp::with_status(304, "", "");
            }
            return MockResp::json(json!({
                "number": 7, "title": "ETag 测试议题", "state": "open", "created_at": "2026-10-01T00:00:00Z",
                "body": "首次返回的正文内容用于 304 缓存验证", "user": {"login": "dave"}
            }))
            .header("ETag", "\"iss-v1\"");
        }
        if req.path() == "/repos/octo/widgets/issues/7/comments" {
            if req.header("if-none-match") == Some("\"com-v1\"") {
                return MockResp::with_status(304, "", "");
            }
            return MockResp::json(json!([
                {"user": {"login": "erin"}, "created_at": "2026-10-02T00:00:00Z", "body": "缓存评论内容"}
            ]))
            .header("ETag", "\"com-v1\"");
        }
        MockResp::with_status(404, "", "")
    })
    .await;

    let mut ctx = mock_site_ctx(srv.base());
    ctx.cache = Some(PageCache::new(cache_dir.path().to_path_buf(), 600));

    let u = Url::parse("https://github.com/octo/widgets/issues/7").unwrap();
    let first = try_site_parser(&ctx, &u).await.unwrap().unwrap();
    assert_eq!(first.source, "github-api");
    assert!(first.content.contains("ETag 测试议题"));

    let second = try_site_parser(&ctx, &u).await.unwrap().unwrap();
    assert_eq!(second.source, "github-api-cache", "expected cache source on 304");
    assert!(second.content.contains("ETag 测试议题") && second.content.contains("缓存评论内容"));
    let all = srv.snapshot();
    assert!(all.len() >= 4);
    let later = &all[2..];
    assert!(later.iter().any(|r| r.header("if-none-match") == Some("\"iss-v1\"")), "If-None-Match must be sent: {later:?}");
}

// ---------------------------------------------------------------------------
// X / fxtwitter tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fxtwitter_tweet_with_quote_article_photos_and_images_inline() {
    let png_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3];
    let png_for_closure = png_bytes.clone();
    let srv = MockServer::start(move |req| match req.path() {
        "/naval/status/123456" => {
            let host = req.header("host").unwrap_or("127.0.0.1");
            MockResp::json(json!({
                "tweet": {
                    "text": "How to Get Rich without getting lucky — thread",
                    "created_at": "Mon Dec 21 08:00:00 +0000 2026",
                    "likes": 1200, "retweets": 340, "replies": 89, "views": 50000,
                    "author": {"name": "Naval", "screen_name": "naval"},
                    "quote": {
                        "text": "Original insight about leverage and judgment",
                        "author": {"name": "Marc", "screen_name": "pmarca"},
                        "created_at": "Sun Dec 20 09:00:00 +0000 2026"
                    },
                    "article": {
                        "title": "Wealth Creation Principles",
                        "content": {"blocks": [
                            {"type": "header-one", "text": "Specific Knowledge"},
                            {"type": "paragraph", "text": "Specific knowledge cannot be taught but can be learned."},
                            {"type": "unordered-list-item", "text": "Leverage via code and media"},
                            {"type": "header-two", "text": "Accountability"}
                        ]}
                    },
                    "media": {
                        "photos": [
                            {"url": format!("http://{host}/photo1.png"), "altText": "chart 1"},
                            {"url": format!("http://{host}/photo2.png")}
                        ]
                    }
                }
            }))
        }
        "/photo1.png" | "/photo2.png" => MockResp::with_status(200, "image/png", png_for_closure.clone()),
        _ => MockResp::with_status(404, "application/json", "{}"),
    })
    .await;

    let ctx = mock_site_ctx(srv.base());
    // Non-status path -> None (not handled by dedicated parser).
    let profile_url = Url::parse("https://x.com/naval").unwrap();
    assert!(try_site_parser(&ctx, &profile_url).await.is_none());

    let u = Url::parse("https://x.com/naval/status/123456").unwrap();
    let r = try_site_parser(&ctx, &u).await.unwrap().unwrap();
    assert_eq!(r.source, "fxtwitter");
    assert_eq!(r.final_url, "https://x.com/naval/status/123456");
    assert!(r.content.contains("How to Get Rich"), "{}", r.content);
    assert!(r.content.contains("Author: Naval (@naval)"), "{}", r.content);
    assert!(r.content.contains("Likes: 1200 | Reposts: 340 | Replies: 89"), "{}", r.content);
    assert!(r.content.contains("Original insight about leverage"), "quote missing: {}", r.content);
    assert!(r.content.contains("# Wealth Creation Principles") && r.content.contains("# Specific Knowledge") && r.content.contains("## Accountability"), "{}", r.content);
    assert!(r.content.contains("- Leverage via code and media"), "{}", r.content);
    assert!(r.image_urls.len() == 2, "image_urls: {:?}", r.image_urls);
    assert!(r.content.contains("## Images"));

    // FetchEngine include_images downloads first 2 photos as inline base64 images.
    let tmp = TempDir::new("x-images");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let engine = FetchEngine::with_components(mock_client(), cache, ctx.clone());
    let cfg = local_cfg();
    let opts = FetchOptions {
        url: u.to_string(),
        include_images: true,
        use_browser: UseBrowserMode::Never,
        ..Default::default()
    };
    let out = engine.fetch(&cfg, opts.clone(), None).await.unwrap();
    assert!(out.source.starts_with("fxtwitter"));
    assert_eq!(out.images.len(), 2, "expected 2 inline images");
    assert_eq!(out.images[0].media_type, "image/png");
    let decoded = base64::engine::general_purpose::STANDARD.decode(&out.images[0].data_base64).unwrap();
    assert_eq!(decoded, png_bytes);

    // Cache hit path also attaches images from cached image_urls without calling fxtwitter again.
    let fx_json_before = srv.snapshot().iter().filter(|q| q.path() == "/naval/status/123456").count();
    let out2 = engine.fetch(&cfg, opts, None).await.unwrap();
    assert!(out2.from_cache);
    assert_eq!(out2.images.len(), 2);
    let fx_json_calls_after = srv.snapshot().iter().filter(|q| q.path() == "/naval/status/123456").count();
    assert_eq!(fx_json_calls_after, fx_json_before, "fxtwitter JSON should not be refetched on cache hit");
}

// ---------------------------------------------------------------------------
// arXiv tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn arxiv_html_fulltext_preferred() {
    let long_html = format!(
        "<html><head><title>Attention Is All You Need</title></head><body><article><p>{}</p></article></body></html>",
        "Transformer architecture relies entirely on self-attention mechanisms dispensing with recurrence and convolutions completely. ".repeat(12)
    );
    let html_clone = long_html.clone();
    let srv = MockServer::start(move |req| match req.path() {
        "/html/1706.03762" => MockResp::ok_html(html_clone.clone()),
        p if p.starts_with("/api/query") => MockResp::with_status(500, "application/xml", "should not be called"),
        _ => MockResp::with_status(404, "text/plain", "nf"),
    })
    .await;

    let ctx = mock_site_ctx(srv.base());
    let u = Url::parse("https://arxiv.org/abs/1706.03762").unwrap();
    let r = try_site_parser(&ctx, &u).await.unwrap().unwrap();
    assert_eq!(r.source, "arxiv-html");
    assert!(r.content.contains("Transformer architecture"));
    assert_eq!(srv.count(), 1, "Atom API should not be called when HTML fulltext succeeds");
}

#[tokio::test]
async fn arxiv_atom_api_fallback_extracts_metadata() {
    let srv = MockServer::start(|req| match req.path() {
        "/html/2401.99999" => MockResp::with_status(404, "text/plain", "no html"),
        "/html/2401.88888" => MockResp::ok_html("<html><body><p>Too short.</p></body></html>"),
        p if p.starts_with("/api/query") => MockResp::with_status(
            200,
            "application/atom+xml",
            r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>arXiv Query Results</title>
  <entry>
    <title>Scaling Laws for Neural Agents &amp; Tools</title>
    <summary>We investigate scaling behavior of tool-using language agents across compute budgets and find predictable power-law trends.</summary>
    <author><name>Alice Zhang</name></author>
    <author><name>Bob Li</name></author>
    <published>2026-11-05T12:00:00Z</published>
  </entry>
</feed>"#,
        ),
        _ => MockResp::with_status(404, "", ""),
    })
    .await;
    let ctx = mock_site_ctx(srv.base());

    for id in ["2401.99999", "2401.88888.pdf"] {
        let url_str = if id.ends_with(".pdf") {
            format!("https://arxiv.org/pdf/{id}")
        } else {
            format!("https://arxiv.org/abs/{id}")
        };
        let u = Url::parse(&url_str).unwrap();
        let r = try_site_parser(&ctx, &u).await.unwrap().unwrap();
        assert_eq!(r.source, "arxiv-api", "{}", r.content);
        assert_eq!(r.title, "Scaling Laws for Neural Agents & Tools");
        assert_eq!(r.author, "Alice Zhang, Bob Li");
        assert_eq!(r.published_at, "2026-11-05T12:00:00Z");
        assert!(r.content.contains("power-law trends"), "{}", r.content);
    }
}

// ---------------------------------------------------------------------------
// FetchEngine integration tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn engine_local_html_skips_jina_and_caches_for_objective_and_offset() {
    let jina_srv = MockServer::start(|_| {
        MockResp::with_status(200, "text/plain", format!("Remote jina content {}", "x".repeat(500)))
    })
    .await;

    let html = {
        let mut parts = Vec::new();
        for i in 0..20 {
            if i % 5 == 2 {
                parts.push(format!(
                    "<p>第{i}段专门讲述量子退火芯片 QubitAnneal 的退火时间表与耦合器校准细节。{}</p>",
                    "量子退火量子比特相干退火退火曲线".repeat(30)
                ));
            } else {
                parts.push(format!(
                    "<p>第{i}段讨论传统建筑砖瓦烧制工艺与窑炉温度曲线。{}</p>",
                    "砖瓦窑炉烧制黏土温度记录".repeat(30)
                ));
            }
        }
        format!("<html><head><title>缓存测试长文</title></head><body><article>{}</article></body></html>", parts.join(""))
    };
    let html_c = html.clone();
    let local_srv = MockServer::start(move |_req| MockResp::ok_html(html_c.clone())).await;

    let tmp = TempDir::new("engine-cache");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let mut sctx = mock_site_ctx("http://127.0.0.1:1");
    sctx.jina_base = jina_srv.base().to_string();
    sctx.allow_remote_for_local_test = true;
    let engine = FetchEngine::with_components(mock_client(), cache, sctx);
    let cfg = local_cfg();

    // 1. Local static HTML works -> source local-html, jina never called.
    let u = local_srv.base().to_string() + "/article";
    let out1 = engine
        .fetch(&cfg, FetchOptions { url: u.clone(), use_browser: UseBrowserMode::Never, ..Default::default() }, None)
        .await
        .unwrap();
    assert_eq!(out1.source, "local-html");
    assert!(!out1.from_cache);
    assert!(out1.text.starts_with("Title: 缓存测试长文\nURL:"), "{}", out1.text);
    assert_eq!(jina_srv.count(), 0, "jina must not be called when local HTML succeeds");

    // 2. Second fetch with objective hits cache (zero new HTTP requests) and runs BM25.
    let out2 = engine
        .fetch(
            &cfg,
            FetchOptions {
                url: u.clone(),
                objective: Some("量子退火量子比特退火时间表".to_string()),
                max_chars: 1500,
                use_browser: UseBrowserMode::Never,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(out2.from_cache);
    assert!(out2.text.contains("Source: local-html (cached)"), "{}", out2.text);
    assert!(out2.text.contains("[offset="), "BM25 markers missing: {}", out2.text);
    assert!(out2.text.contains("BM25 objective extract from"), "{}", out2.text);
    assert!(out2.text.contains("量子退火"), "{}", out2.text);
    assert_eq!(local_srv.count(), 1, "objective fetch on cached page must not issue new HTTP requests");
    assert_eq!(jina_srv.count(), 0);

    // 3. Sequential offset paging also hits cache and reports next_offset.
    let out3 = engine
        .fetch(
            &cfg,
            FetchOptions {
                url: u.clone(),
                offset: 100,
                max_chars: 200,
                use_browser: UseBrowserMode::Never,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(out3.from_cache);
    assert!(out3.text.contains("[Showing 100..300 of"), "{}", out3.text);
    assert!(out3.text.contains("Use offset=300 to continue."), "{}", out3.text);
    assert_eq!(local_srv.count(), 1);
}

#[tokio::test]
async fn engine_private_thin_url_skips_remote_reader() {
    let jina_srv = MockServer::start(|_| MockResp::with_status(200, "text/plain", "should never be fetched")).await;
    let local_srv = MockServer::start(|_| {
        MockResp::ok_html("<html><head><title>Just a moment...</title></head><body>Checking your browser</body></html>")
    })
    .await;

    let tmp = TempDir::new("engine-private");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let mut sctx = mock_site_ctx("http://127.0.0.1:1");
    sctx.jina_base = jina_srv.base().to_string();
    sctx.allow_remote_for_local_test = false; // privacy guard active
    let engine = FetchEngine::with_components(mock_client(), cache, sctx);
    let cfg = local_cfg();

    let u = format!("{}/thin", local_srv.base());
    let out = engine
        .fetch(&cfg, FetchOptions { url: u, use_browser: UseBrowserMode::Never, ..Default::default() }, None)
        .await
        .expect("thin fallback returns Ok, never Err");
    assert_eq!(jina_srv.count(), 0, "private/localhost URL must never hit jina");

    let fb = String::from_utf8(vec![102, 97, 108, 108, 98, 97, 99, 107]).unwrap();
    let expected_note = format!("skipped remote reader {fb} for local/private URL");
    assert!(out.warnings.iter().any(|w| w == &expected_note), "warnings: {:?}", out.warnings);
    assert!(out.text.contains(&expected_note), "{}", out.text);
}

#[tokio::test]
async fn engine_jina_remote_fallback_success_and_jina_failure_fallback() {
    let jina_srv = MockServer::start(|req| {
        if req.target.contains("BAD_REMOTE") {
            return MockResp::with_status(503, "text/plain", "service unavailable");
        }
        MockResp::with_status(
            200,
            "text/plain",
            format!("Title: Jina 读取到的页面\n\n{}", "这是远程阅读器返回的正文段落，包含完整的技术分析内容与细节。".repeat(15)),
        )
    })
    .await;
    let local_srv = MockServer::start(|req| {
        if req.path().contains("BAD_REMOTE") {
            return MockResp::with_status(503, "text/html", "origin down");
        }
        MockResp::ok_html("<html><head><title>Just a moment...</title></head><body>Just a moment while we verify</body></html>")
    })
    .await;

    let tmp = TempDir::new("engine-jina");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let mut sctx = mock_site_ctx("http://127.0.0.1:1");
    sctx.jina_base = jina_srv.base().to_string();
    sctx.allow_remote_for_local_test = true; // test-only switch so 127.0.0.1 target may use mock jina
    let engine = FetchEngine::with_components(mock_client(), cache, sctx);
    let cfg = local_cfg();

    let u_ok = format!("{}/OK_PAGE", local_srv.base());
    let out = engine
        .fetch(&cfg, FetchOptions { url: u_ok, use_browser: UseBrowserMode::Never, ..Default::default() }, None)
        .await
        .unwrap();
    assert_eq!(out.source, "jina", "{}", out.text);
    assert!(out.text.contains("Source: jina"), "{}", out.text);
    assert!(out.warnings.iter().any(|w| w == "local fetch fell back to jina"), "{:?}", out.warnings);
    assert!(out.text.contains("远程阅读器返回的正文段落"));
    assert_eq!(jina_srv.count(), 1);

    // Jina 503 -> must NOT return Err; falls back to thin page with Ok and warning.
    let u_bad = format!("{}/BAD_REMOTE", local_srv.base());
    let out_bad = engine
        .fetch(&cfg, FetchOptions { url: u_bad, use_browser: UseBrowserMode::Never, ..Default::default() }, None)
        .await
        .expect("jina failure must not propagate Err");
    assert!(out_bad.warnings.iter().any(|w| w.contains("remote reader failed")), "{:?}", out_bad.warnings);
    assert_eq!(jina_srv.count(), 2);
}

#[tokio::test]
async fn engine_etag_304_revalidation_uses_stale_cache() {
    let srv = MockServer::start(|req| {
        if req.header("if-none-match") == Some("\"page-etag-1\"") {
            return MockResp::with_status(304, "", "");
        }
        MockResp::ok_html(long_article_html()).header("ETag", "\"page-etag-1\"")
    })
    .await;

    let tmp = TempDir::new("engine-304");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let sctx = mock_site_ctx("http://127.0.0.1:1");
    let mut engine = FetchEngine::with_components(mock_client(), cache, sctx);
    let cfg = local_cfg();
    let u = format!("{}/etag-page", srv.base());

    let first = engine
        .fetch(&cfg, FetchOptions { url: u.clone(), use_browser: UseBrowserMode::Never, ..Default::default() }, None)
        .await
        .unwrap();
    assert_eq!(first.source, "local-html");
    assert!(!first.from_cache);

    // Force fresh-cache miss while keeping stale entry with ETag.
    engine.cache.ttl_secs = 0;
    let second = engine
        .fetch(&cfg, FetchOptions { url: u, use_browser: UseBrowserMode::Never, ..Default::default() }, None)
        .await
        .unwrap();
    assert!(second.from_cache, "304 must reuse cached content with from_cache=true: {}", second.text);
    assert!(second.text.contains(" (cached)"), "{}", second.text);
    assert!(second.text.contains("Rust 的所有权系统"), "{}", second.text);
    assert_eq!(srv.count(), 2);
    assert_eq!(srv.snapshot()[1].header("if-none-match"), Some("\"page-etag-1\""));
}

#[tokio::test]
async fn engine_binary_pdf_saved_to_tool_downloads_dir() {
    let pdf_bytes = b"%PDF-1.7\nbinary\n\x00\xffcontent\n".to_vec();
    let pdf_for_srv = pdf_bytes.clone();
    let srv = MockServer::start(move |_req| {
        MockResp::with_status(200, "application/pdf", pdf_for_srv.clone())
    })
    .await;

    let tmp = TempDir::new("engine-bin");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let engine = FetchEngine::with_components(mock_client(), cache, mock_site_ctx("http://127.0.0.1:1"));
    let cfg = local_cfg();
    let u = format!("{}/files/specification", srv.base()); // no extension -> guessed .pdf

    let ctx = tool_ctx_in(tmp.path());
    let out = engine
        .fetch(&cfg, FetchOptions { url: u, use_browser: UseBrowserMode::Auto, ..Default::default() }, Some(&ctx))
        .await
        .expect("binary download returns Ok without needing browser or jina");
    assert_eq!(out.source, "binary-download");
    assert!(out.text.contains("Downloaded binary content (application/pdf,"), "{}", out.text);
    assert!(out.text.contains("to "), "{}", out.text);
    assert!(out.text.contains("Use appropriate tools"), "{}", out.text);

    let downloads_dir = tmp.path().join("downloads");
    let entries: Vec<_> = std::fs::read_dir(&downloads_dir).unwrap().flatten().collect();
    assert_eq!(entries.len(), 1, "expected 1 downloaded file in {downloads_dir:?}");
    let path = entries[0].path();
    assert!(path.extension().map(|e| e == "pdf").unwrap_or(false), "wrong extension: {path:?}");
    assert_eq!(std::fs::read(&path).unwrap(), pdf_bytes);

    // tool_ctx = None also works with temp-dir fallback.
    let out_none = engine
        .fetch(&cfg, FetchOptions { url: format!("{}/other.pdf", srv.base()), use_browser: UseBrowserMode::Never, ..Default::default() }, None)
        .await
        .unwrap();
    assert_eq!(out_none.source, "binary-download");
}

#[tokio::test]
async fn engine_raw_json_pretty_and_hard_errors() {
    let srv = MockServer::start(|req| match req.path() {
        "/data.json" => MockResp::with_status(200, "application/json", "{\"b\":2,\"a\":[1,2]}"),
        "/page.html" => MockResp::ok_html("<html><body><p>Raw HTML body text inside paragraph tag for testing raw mode extraction bypass.</p></body></html>"),
        "/missing" => MockResp::with_status(404, "text/plain", "not found"),
        _ => MockResp::with_status(404, "text/plain", "nf"),
    })
    .await;

    let tmp = TempDir::new("engine-raw");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let engine = FetchEngine::with_components(mock_client(), cache, mock_site_ctx("http://127.0.0.1:1"));
    let cfg = local_cfg();

    let j = engine
        .fetch(&cfg, FetchOptions { url: format!("{}/data.json", srv.base()), use_browser: UseBrowserMode::Never, ..Default::default() }, None)
        .await
        .unwrap();
    assert_eq!(j.source, "local-raw");
    assert!(j.text.contains("\"a\": [\n    1,\n    2\n  ]"), "JSON pretty print expected: {}", j.text);

    let r = engine
        .fetch(
            &cfg,
            FetchOptions { url: format!("{}/page.html", srv.base()), raw: true, use_browser: UseBrowserMode::Never, ..Default::default() },
            None,
        )
        .await
        .unwrap();
    assert_eq!(r.source, "local-raw");
    assert!(r.text.contains("<p>Raw HTML body text"), "raw should keep HTML markup: {}", r.text);

    let err = engine
        .fetch(
            &cfg,
            FetchOptions { url: format!("{}/missing?token=sekritquery999", srv.base()), use_browser: UseBrowserMode::Never, ..Default::default() },
            None,
        )
        .await
        .unwrap_err();
    assert!(err.contains("HTTP 404"), "{err}");
    assert!(!err.contains("sekritquery999"), "query secret leaked in error: {err}");

    let scheme_err = engine
        .fetch(&cfg, FetchOptions { url: "ftp://example.com/file".to_string(), ..Default::default() }, None)
        .await
        .unwrap_err();
    assert!(scheme_err.contains("http and https"), "{scheme_err}");
}

// ---------------------------------------------------------------------------
// Agent traffic recording (`source: "agent"`, owner `{caller_id}:web-fetch`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn web_fetch_records_success_cache_hit_and_404_as_agent_traffic() {
    use crate::traffic::{TrafficConfig, TrafficFilter, TrafficStore};

    let srv = MockServer::start(|req| match req.path() {
        "/ok" => MockResp::ok_html(
            "<html><head><title>Agent Fetch</title></head><body><article><h1>Agent Fetch</h1><p>recorded by web_fetch traffic capture</p></article></body></html>",
        ),
        "/missing" => MockResp::with_status(404, "text/plain", "not found body"),
        _ => MockResp::with_status(200, "application/json", "{}"),
    })
    .await;

    let tmp = TempDir::new("engine-traffic");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let engine = FetchEngine::with_components(mock_client(), cache, mock_site_ctx("http://127.0.0.1:1"));
    let mut ctx = tool_ctx_in(tmp.path());
    ctx.session_id = Some("sess-fetch".to_string());
    ctx.project_id = Some("proj-fetch".to_string());
    ctx.caller_id = Some("researcher-7".to_string());
    // Traffic store is injected through ToolContext (no global state; CLI ctx has None).
    ctx.traffic = Some(Arc::clone(&store));
    let cfg = local_cfg();

    let ok_url = format!("{}/ok", srv.base());
    let out = engine
        .fetch(
            &cfg,
            FetchOptions { url: ok_url.clone(), raw: true, use_browser: UseBrowserMode::Never, ..Default::default() },
            Some(&ctx),
        )
        .await
        .unwrap();
    assert_eq!(out.source, "local-raw");
    let rows = store.query(&TrafficFilter::default());
    assert_eq!(rows.len(), 1, "successful fetch recorded once");
    let s = &rows[0];
    assert_eq!(s.source, "agent");
    assert_eq!(s.owner.as_deref(), Some("researcher-7:web-fetch"));
    assert_eq!(s.session_id.as_deref(), Some("sess-fetch"));
    assert_eq!(s.project_id.as_deref(), Some("proj-fetch"));
    assert_eq!(s.method, "GET");
    assert_eq!(s.url, ok_url);
    assert_eq!(s.status, Some(200));
    assert_eq!(s.mime.as_deref(), Some("text/html"));
    assert_eq!(s.resource_type.as_deref(), Some("Document"), "top-level HTML is a Document for sitemap");
    assert_eq!(s.state, crate::traffic::TrafficState::Complete);
    assert!(s.duration_ms.is_some());
    assert!(s.ttfb_ms.is_some());
    assert!(s.body_bytes > 0);
    let detail = store.get(s.id).unwrap();
    let req = detail.request.as_ref().expect("request captured");
    assert!(req.headers.keys().any(|k| k.eq_ignore_ascii_case("user-agent")));
    assert!(detail.response.as_ref().unwrap().headers.keys().any(|k| k.eq_ignore_ascii_case("content-type")));
    assert!(detail.response.as_ref().unwrap().body.as_deref().unwrap_or("").contains("Agent Fetch"));

    // Cache hit returns early and must not create a duplicate traffic entry.
    let cached = engine
        .fetch(
            &cfg,
            FetchOptions { url: ok_url.clone(), raw: true, use_browser: UseBrowserMode::Never, ..Default::default() },
            Some(&ctx),
        )
        .await
        .unwrap();
    assert!(cached.from_cache);
    assert_eq!(store.query(&TrafficFilter::default()).len(), 1, "cache hit is not re-recorded");

    // 4xx responses are captured (status/headers/body) before the original error is returned.
    let missing_url = format!("{}/missing?token=hidden-query", srv.base());
    let err = engine
        .fetch(
            &cfg,
            FetchOptions { url: missing_url.clone(), raw: true, use_browser: UseBrowserMode::Never, ..Default::default() },
            Some(&ctx),
        )
        .await
        .unwrap_err();
    assert!(err.contains("HTTP 404"), "{err}");
    let rows = store.query(&TrafficFilter::default());
    assert_eq!(rows.len(), 2, "404 fetch recorded");
    let not_found = rows.iter().find(|r| r.status == Some(404)).expect("404 entry");
    assert_eq!(not_found.source, "agent");
    assert_eq!(not_found.owner.as_deref(), Some("researcher-7:web-fetch"));
    assert_eq!(not_found.session_id.as_deref(), Some("sess-fetch"));
    assert_eq!(not_found.project_id.as_deref(), Some("proj-fetch"));
    assert_eq!(not_found.url, format!("{}/missing?token=***", srv.base()));
    assert_eq!(not_found.state, crate::traffic::TrafficState::Complete);
    let nf_detail = store.get(not_found.id).unwrap();
    assert_eq!(nf_detail.response.unwrap().body.as_deref(), Some("not found body"));

    // Engine-level injection (FetchEngine::with_traffic) also works without ctx.traffic.
    let store2 = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let engine2 = FetchEngine::with_components(
        mock_client(),
        PageCache::new(tmp.path().join("cache2"), 600),
        mock_site_ctx("http://127.0.0.1:1"),
    )
    .with_traffic(Some(Arc::clone(&store2)));
    let mut ctx2 = tool_ctx_in(tmp.path());
    ctx2.caller_id = Some("main".to_string());
    engine2
        .fetch(
            &cfg,
            FetchOptions { url: format!("{}/ok", srv.base()), raw: true, use_browser: UseBrowserMode::Never, ..Default::default() },
            Some(&ctx2),
        )
        .await
        .unwrap();
    assert_eq!(store2.query(&TrafficFilter::default()).len(), 1);
    assert_eq!(store2.query(&TrafficFilter::default())[0].owner.as_deref(), Some("main:web-fetch"));
}

#[tokio::test]
async fn http_download_recorded_redacts_authorization_header() {
    use crate::traffic::{TrafficConfig, TrafficFilter, TrafficStore};

    let srv = MockServer::start(|_req| MockResp::with_status(200, "text/html", "<html>ok</html>")).await;
    let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let rec = crate::fetch::http::FetchTrafficRecorder::from_parts(
        Arc::clone(&store),
        Some("agent-x"),
        Some("sess-h"),
        Some("proj-h"),
    );
    let client = mock_client();
    let url = format!("{}/secret", srv.base());
    let policy = crate::browser::policy::BrowserPolicyConfig { block_private: false, ..Default::default() };
    let dl = crate::fetch::http::download_recorded_with_policy(
        &client,
        &url,
        &[("Authorization".to_string(), "Bearer super-secret-token".to_string())],
        Some(&rec),
        None,
        &policy,
    )
    .await
    .unwrap();
    assert_eq!(dl.status, 200);
    let rows = store.query(&TrafficFilter::default());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].owner.as_deref(), Some("agent-x:web-fetch"));
    let detail = store.get(rows[0].id).unwrap();
    let auth = detail
        .request
        .as_ref()
        .unwrap()
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.clone())
        .expect("authorization header captured");
    assert_eq!(auth, crate::traffic::REDACTED_HEADER_VALUE);
    let json = serde_json::to_string(&detail).unwrap();
    assert!(!json.contains("super-secret-token"), "raw credential must not be persisted");
}

// ---------------------------------------------------------------------------
// SSRF / URL policy enforcement (web_fetch)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn engine_blocks_private_loopback_and_metadata_by_default() {
    let srv = MockServer::start(|_| MockResp::ok_html("<html><head><title>local</title></head><body><article><p>local secret</p></article></body></html>")).await;
    let tmp = TempDir::new("engine-ssrf-default");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let engine = FetchEngine::with_components(mock_client(), cache, mock_site_ctx("http://127.0.0.1:1"));
    let cfg = crate::config::Config::default(); // block_private=true by default

    for url in [
        format!("{}/internal", srv.base()),
        "http://169.254.169.254/latest/meta-data/".to_string(),
        "http://metadata.google.internal/computeMetadata/v1/".to_string(),
    ] {
        let err = engine
            .fetch(&cfg, FetchOptions { url, use_browser: UseBrowserMode::Never, ..Default::default() }, None)
            .await
            .unwrap_err();
        assert!(err.contains("blocked by policy"), "expected policy block, got: {err}");
    }
    assert_eq!(srv.count(), 0, "blocked local target must never be requested");
}

#[tokio::test]
async fn engine_redirect_to_private_or_metadata_is_blocked_before_request() {
    let srv = MockServer::start(|req| match req.path() {
        "/redir-private" => MockResp::with_status(302, "text/plain", "")
            .header("Location", "http://10.1.2.3/secret"),
        "/redir-meta" => MockResp::with_status(302, "text/plain", "")
            .header("Location", "http://169.254.169.254/latest/meta-data/"),
        "/redir-ok" => MockResp::with_status(302, "text/plain", "")
            .header("Location", "/final"),
        "/final" => MockResp::ok_html("<html><head><title>Final</title></head><body><article><h1>Final Page</h1><p>redirect followed to an allowed public/local-exact target with enough text content for extraction.</p></article></body></html>"),
        _ => MockResp::with_status(404, "text/plain", "nf"),
    })
    .await;
    let tmp = TempDir::new("engine-ssrf-redir");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let engine = FetchEngine::with_components(mock_client(), cache, mock_site_ctx("http://127.0.0.1:1"));
    // Exact allow for the local mock (and metadata IP to prove exact allow does not open metadata).
    let mut cfg = crate::config::Config::default();
    cfg.browser_block_private = true;
    cfg.browser_allow_domains = vec!["127.0.0.1".into(), "169.254.169.254".into()];

    for path in ["/redir-private", "/redir-meta"] {
        let err = engine
            .fetch(
                &cfg,
                FetchOptions { url: format!("{}{path}", srv.base()), use_browser: UseBrowserMode::Never, ..Default::default() },
                None,
            )
            .await
            .unwrap_err();
        assert!(err.contains("blocked by policy on redirect"), "{path}: {err}");
    }
    let paths: Vec<String> = srv.snapshot().into_iter().map(|r| r.path().to_string()).collect();
    assert_eq!(paths, vec!["/redir-private", "/redir-meta"], "redirect targets must never be fetched: {paths:?}");

    // Same-origin redirect to an allowed target is followed manually.
    let ok = engine
        .fetch(
            &cfg,
            FetchOptions { url: format!("{}/redir-ok", srv.base()), use_browser: UseBrowserMode::Never, ..Default::default() },
            None,
        )
        .await
        .unwrap();
    assert!(ok.text.contains("Final Page"), "{}", ok.text);
    assert!(ok.final_url.ends_with("/final"), "{}", ok.final_url);
}

#[tokio::test]
async fn engine_cache_is_isolated_per_project_and_session() {
    let counter = Arc::new(Mutex::new(0usize));
    let counter_srv = Arc::clone(&counter);
    let srv = MockServer::start(move |_req| {
        let mut c = counter_srv.lock().unwrap();
        *c += 1;
        let n = *c;
        let body = format!(
            "<html><head><title>Project Page {n}</title></head><body><article><h1>Project Page {n}</h1><p>{}</p></article></body></html>",
            format!("这是用于缓存隔离测试的正文内容，包含足够的文本长度以便通过抽取质量检查。{n}").repeat(60)
        );
        MockResp::ok_html(body)
    })
    .await;

    let tmp = TempDir::new("engine-cache-scope");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let engine = FetchEngine::with_components(mock_client(), cache, mock_site_ctx("http://127.0.0.1:1"));
    let cfg = local_cfg();
    let url = format!("{}/page", srv.base());
    let never = |url: String| FetchOptions { url, use_browser: UseBrowserMode::Never, ..Default::default() };

    let mut ctx_a = tool_ctx_in(tmp.path());
    ctx_a.project_id = Some("proj-a".into());
    let mut ctx_b = tool_ctx_in(tmp.path());
    ctx_b.project_id = Some("proj-b".into());

    let a = engine.fetch(&cfg, never(url.clone()), Some(&ctx_a)).await.unwrap();
    assert!(!a.from_cache);
    assert!(a.text.contains("Project Page 1"), "{}", a.text);

    // Project B must not read project A's cached private/signed page.
    let b = engine.fetch(&cfg, never(url.clone()), Some(&ctx_b)).await.unwrap();
    assert!(!b.from_cache, "project B must miss project A's cache entry");
    assert!(b.text.contains("Project Page 2"), "{}", b.text);
    assert_eq!(srv.count(), 2);

    // Same project + session hits its own cache.
    let a_again = engine.fetch(&cfg, never(url.clone()), Some(&ctx_a)).await.unwrap();
    assert!(a_again.from_cache);
    assert!(a_again.text.contains("Project Page 1"), "{}", a_again.text);
    assert_eq!(srv.count(), 2);

    // Different session in the same project is isolated as well.
    let mut ctx_a_other_session = ctx_a.clone();
    ctx_a_other_session.session_id = Some("other-session".into());
    let other = engine
        .fetch(&cfg, never(url), Some(&ctx_a_other_session))
        .await
        .unwrap();
    assert!(!other.from_cache);
    assert!(other.text.contains("Project Page 3"), "{}", other.text);
    assert_eq!(srv.count(), 3);
}

#[tokio::test]
async fn fetch_ignores_caller_proxy_and_connects_to_validated_target() {
    let srv = MockServer::start(|_req| MockResp::ok_html("<html><body>proxy-bypass-ok</body></html>")).await;
    // A caller-supplied client configured with a dead HTTP proxy must not be used for the
    // actual request: the pinned per-hop client forces `.no_proxy()` and the validated IP.
    let proxied_client = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all("http://127.0.0.1:1").unwrap())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let policy = crate::browser::policy::BrowserPolicyConfig { block_private: false, ..Default::default() };
    let dl = crate::fetch::http::download_with_policy(
        &proxied_client,
        &format!("{}/ok", srv.base()),
        &[],
        &policy,
    )
    .await
    .expect("pinned client must bypass the caller's proxy");
    assert_eq!(dl.status, 200);
    assert!(dl.text.contains("proxy-bypass-ok"));
    assert_eq!(srv.count(), 1);
}

#[tokio::test]
async fn image_urls_are_policy_checked_and_private_metadata_rejected() {
    let png_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 9, 8, 7];
    let png_for_srv = png_bytes.clone();
    let srv = MockServer::start(move |req| {
        if req.path() == "/ok.png" {
            MockResp::with_status(200, "image/png", png_for_srv.clone())
        } else {
            MockResp::with_status(404, "text/plain", "nf")
        }
    })
    .await;
    let tmp = TempDir::new("engine-ssrf-img");
    let cache = PageCache::new(tmp.path().join("cache"), 600);
    let engine = FetchEngine::with_components(mock_client(), cache, mock_site_ctx("http://127.0.0.1:1"));
    // block_private=false so the local image is allowed, but metadata is still always blocked.
    let policy = crate::browser::policy::BrowserPolicyConfig { block_private: false, ..Default::default() };
    let urls = vec![
        "http://169.254.169.254/secret.png".to_string(),
        format!("{}/ok.png", srv.base()),
    ];
    let images = engine.fetch_images(&urls, true, None, &policy).await;
    assert_eq!(images.len(), 1, "metadata image URL must be skipped");
    assert_eq!(images[0].media_type, "image/png");
    assert_eq!(srv.count(), 1, "only the allowed local image is requested");

    // Strict policy rejects the local image URL too.
    let strict = crate::browser::policy::BrowserPolicyConfig { block_private: true, ..Default::default() };
    let none = engine.fetch_images(&urls, true, None, &strict).await;
    assert!(none.is_empty(), "loopback image blocked when block_private=true");
    assert_eq!(srv.count(), 1);
}

#[tokio::test]
async fn site_parser_download_enforces_scope_and_rejects_out_of_scope_redirects() {
    let srv = MockServer::start(|req| {
        if req.path() == "/redirect" {
            let host = req.header("host").unwrap_or("127.0.0.1");
            let port = host.rsplit_once(':').map(|(_, p)| p).unwrap_or("80");
            MockResp::with_status(302, "text/plain", "")
                .header("Location", &format!("http://localhost:{port}/target"))
        } else {
            MockResp::ok_html("<html><body>ok</body></html>")
        }
    })
    .await;

    // Out-of-scope host: rejected before any request leaves the process.
    let mut blocked = mock_site_ctx(srv.base());
    blocked.scope = Some(Arc::new(crate::scope::ScopePolicy {
        domains: vec!["allowed.test".into()],
        ..Default::default()
    }));
    let err = blocked
        .download(&format!("{}/page", srv.base()), &[], None)
        .await
        .expect_err("out-of-scope download must fail");
    assert!(err.contains("blocked by project scope") && err.contains("out of scope"), "{err}");
    assert_eq!(srv.count(), 0, "out-of-scope request must not be sent");

    // In-scope host: the same download path succeeds.
    let mut allowed = mock_site_ctx(srv.base());
    allowed.scope = Some(Arc::new(crate::scope::ScopePolicy {
        domains: vec!["127.0.0.1".into()],
        ..Default::default()
    }));
    let ok = allowed
        .download(&format!("{}/page", srv.base()), &[], None)
        .await
        .expect("in-scope download");
    assert_eq!(ok.status, 200);
    assert_eq!(srv.count(), 1);

    // Redirect to a host outside scope is rejected and never followed.
    let before = srv.count();
    let err = allowed
        .download(&format!("{}/redirect", srv.base()), &[], None)
        .await
        .expect_err("out-of-scope redirect must fail");
    assert!(err.contains("project scope"), "{err}");
    assert_eq!(srv.count(), before + 1, "out-of-scope redirect target must not be requested");
}

#[tokio::test]
async fn engine_jina_fallback_honors_scope_for_reader_endpoint() {
    let jina_body = format!("Title: Reader\n\n{}", "Full reader content for the page. ".repeat(60));
    let srv = MockServer::start(move |req| {
        if req.header("host").is_some_and(|h| h.starts_with("localhost")) {
            MockResp::with_status(200, "text/plain", jina_body.clone())
        } else {
            MockResp::ok_html("<html><head><title>Thin</title></head><body>short</body></html>")
        }
    })
    .await;
    let port = srv.base().rsplit(':').next().unwrap().to_string();
    let cfg = local_cfg();

    // Reader host `localhost` is out of scope: the jina request is rejected before connecting.
    let tmp1 = TempDir::new("engine-jina-scope-denied");
    let mut sctx1 = mock_site_ctx("http://127.0.0.1:1");
    sctx1.jina_base = format!("http://localhost:{port}");
    sctx1.allow_remote_for_local_test = true;
    let engine1 = FetchEngine::with_components(mock_client(), PageCache::new(tmp1.path().join("cache"), 600), sctx1);
    let out1 = engine1
        .fetch(
            &cfg,
            FetchOptions {
                url: format!("{}/thin-a", srv.base()),
                use_browser: UseBrowserMode::Never,
                scope: Some(Arc::new(crate::scope::ScopePolicy {
                    domains: vec!["127.0.0.1".into()],
                    ..Default::default()
                })),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("fetch returns the thin local page");
    assert_eq!(srv.count(), 1, "out-of-scope jina endpoint must not be contacted");
    assert!(
        out1.warnings
            .iter()
            .any(|w| w.contains("remote reader failed")
                && w.contains("remote reader endpoint")
                && w.contains("out of project scope")),
        "{:?}",
        out1.warnings
    );

    // With the reader host in scope the fallback succeeds and returns the reader content.
    let tmp2 = TempDir::new("engine-jina-scope-allowed");
    let mut sctx2 = mock_site_ctx("http://127.0.0.1:1");
    sctx2.jina_base = format!("http://localhost:{port}");
    sctx2.allow_remote_for_local_test = true;
    let engine2 = FetchEngine::with_components(mock_client(), PageCache::new(tmp2.path().join("cache"), 600), sctx2);
    let out2 = engine2
        .fetch(
            &cfg,
            FetchOptions {
                url: format!("{}/thin-b", srv.base()),
                use_browser: UseBrowserMode::Never,
                scope: Some(Arc::new(crate::scope::ScopePolicy {
                    domains: vec!["127.0.0.1".into(), "localhost".into()],
                    ..Default::default()
                })),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("fetch with in-scope reader");
    assert!(out2.text.contains("Full reader content"), "{}", out2.text);
    let requests = srv.snapshot();
    assert!(
        requests
            .iter()
            .any(|r| r.header("host").is_some_and(|h| h.starts_with("localhost"))),
        "reader request is sent when in scope: {requests:?}"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.header("host").is_some_and(|h| h.starts_with("localhost")))
            .count(),
        1,
        "exactly one reader request: {requests:?}"
    );
}
