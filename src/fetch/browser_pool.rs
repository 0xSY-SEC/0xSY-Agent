//! Browser-pool rendering fallback for `web_fetch` (spec §5.1).
//! Module name kept clean (`browser_pool`) to avoid transport placeholder corruption.

use crate::scope::ScopePolicy;
use crate::tools::contract::ToolContext;
use serde_json::{Value, json};
use std::time::Duration;

/// Exact extraction script from spec §5.1: clones `#js_content` / `article` / `main` / `body`,
/// removes non-content tags, and returns `{title, url, text}`.
pub const EXTRACT_TEXT_JS: &str = r#"(() => {
  const pick = document.querySelector('#js_content') || document.querySelector('article') || document.querySelector('main') || document.body;
  if (!pick) return JSON.stringify({title: document.title, url: location.href, text: ''});
  const clone = pick.cloneNode(true);
  clone.querySelectorAll('script,style,noscript,svg,nav,footer,aside,form,button,iframe').forEach(e => e.remove());
  const text = (clone.innerText || clone.textContent || '').replace(/\n{3,}/g, '\n\n').trim();
  return JSON.stringify({title: document.title, url: location.href, text});
})()"#;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserExtract {
    pub title: String,
    pub url: String,
    pub text: String,
}

fn extract_from_value(v: &Value, depth: usize) -> Option<BrowserExtract> {
    if depth > 8 {
        return None;
    }
    if let Some(obj) = v.as_object() {
        if let Some(text) = obj.get("text").and_then(Value::as_str) {
            return Some(BrowserExtract {
                title: obj.get("title").and_then(Value::as_str).unwrap_or("").to_string(),
                url: obj.get("url").and_then(Value::as_str).unwrap_or("").to_string(),
                text: text.to_string(),
            });
        }
        for key in ["result", "data", "value", "message"] {
            if let Some(inner) = obj.get(key)
                && let Some(found) = extract_from_value(inner, depth + 1)
            {
                return Some(found);
            }
        }
        None
    } else if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"') {
            if let Ok(inner) = serde_json::from_str::<Value>(trimmed) {
                return extract_from_value(&inner, depth + 1);
            }
        }
        None
    } else {
        None
    }
}

/// Parse the sidecar `evaluate_js` response: `res["message"]` may be a JSON string, a JSON-encoded
/// JSON string (two layers), or an object; `result` / `message` nesting is handled recursively.
pub fn parse_browser_extract_response(res: &Value) -> Option<BrowserExtract> {
    extract_from_value(res, 0)
}

fn scope_blocked_message(err: impl std::fmt::Display) -> String {
    format!("blocked by project scope: {err}")
}

fn navigate_error_message(err: &crate::browser::BrowserError) -> String {
    let msg = err.to_string();
    match msg.find("out of scope:") {
        Some(idx) => scope_blocked_message(&msg[idx..]),
        None => format!("browser navigate failed: {msg}"),
    }
}

/// Navigate a dedicated owner tab in the shared session browser pool and extract page text.
/// Returns `None` if there is no session/tool context to bind a browser to, `Some(Err(_))` on
/// browser unavailable / human takeover / navigation failure / project-scope violation
/// (caller falls back gracefully).
///
/// BUG-43: `scope` is enforced before navigation, on the navigate result (redirect / final
/// URL), on every `evaluate_js` result and on the extracted `location.href`; the owner tab is
/// unique per call (`<caller>:web-fetch-<uuid>`) so concurrent `web_fetch` calls never share
/// or clobber one tab.
pub async fn fetch_via_browser(
    url: &str,
    tool_ctx: &ToolContext,
    scope: Option<&ScopePolicy>,
) -> Option<Result<BrowserExtract, String>> {
    if let Some(scope) = scope
        && let Err(err) = scope.check_url(url)
    {
        return Some(Err(scope_blocked_message(err)));
    }
    let pool = match crate::browser::resolve_pool_for_tool_scoped(
        None,
        tool_ctx.tools.as_ref(),
        &tool_ctx.cwd,
        &tool_ctx.tool_output_dir,
        tool_ctx.session_id.as_deref(),
        tool_ctx.project_id.as_deref(),
        tool_ctx.traffic.is_some(),
    ) {
        Ok(pool) => pool,
        Err(err) => return Some(Err(format!("browser rendering skipped: {err}"))),
    };
    let inst = match pool
        .get_or_create_checked_with_project(
            tool_ctx.session_id.as_deref(),
            None,
            tool_ctx.project_id.as_deref(),
        )
        .await
    {
        Ok(inst) => inst,
        Err(err) => {
            return Some(Err(format!(
                "browser rendering skipped: {err} (browser_max_instances limit)"
            )));
        }
    };
    // Keep the sidecar policy in sync with the project scope (defense in depth: the sidecar
    // also blocks out-of-scope redirects/subresources at the CDP Fetch layer).
    inst.manager
        .set_scope(scope.filter(|policy| policy.is_enforced()).cloned());

    if inst.manager.control_mode() == "human" {
        return Some(Err(
            "browser is currently under manual human control; skipped auto browser rendering (user is interacting in 浏览器画面)"
                .to_string(),
        ));
    }

    let owner = format!(
        "{}:web-fetch-{}",
        tool_ctx.caller_id.as_deref().unwrap_or("main"),
        uuid::Uuid::new_v4()
    );
    let (result, tab_touched) = fetch_with_owner(&inst, &owner, url, scope).await;
    if tab_touched {
        // Best-effort: drop this call's dedicated owner tab/binding so repeated or concurrent
        // `web_fetch` calls do not exhaust `max_tabs` on the shared session browser.
        let _ = tokio::time::timeout(
            Duration::from_secs(6),
            inst.manager.request(
                "act",
                json!({"action": "close_tab", "owner": owner}),
                Some(Duration::from_secs(5)),
            ),
        )
        .await;
    }
    Some(result)
}

async fn fetch_with_owner(
    inst: &crate::browser::BrowserInstance,
    owner: &str,
    url: &str,
    scope: Option<&ScopePolicy>,
) -> (Result<BrowserExtract, String>, bool) {
    let nav_fut = inst.manager.request(
        "act",
        json!({"action": "navigate", "url": url, "owner": owner}),
        Some(Duration::from_secs(45)),
    );
    let nav_res = match tokio::time::timeout(Duration::from_secs(45), nav_fut).await {
        Err(_) => return (Err("browser navigate timed out after 45s".to_string()), true),
        Ok(Err(e)) => return (Err(navigate_error_message(&e)), true),
        Ok(Ok(v)) => v,
    };
    if let Some(scope) = scope
        && let Err(err) = scope.check_reported_urls(&nav_res)
    {
        return (Err(scope_blocked_message(err)), true);
    }

    // Extract page text on the same owner tab. SPA pages and JS challenge pages often render
    // asynchronously shortly after navigation: if the first extraction looks thin/blocked, wait
    // and re-extract (never re-navigate, so page timers and requests keep running). Non-thin pages
    // return on attempt 0 with zero extra delay.
    let mut last_extract: Option<BrowserExtract> = None;
    let mut last_err: Option<String> = None;
    for delay_ms in [0u64, 1000, 1500, 2000] {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            if inst.manager.control_mode() == "human" {
                return (
                    Err(
                        "browser switched to manual human control during rendering; stopped auto extraction"
                            .to_string(),
                    ),
                    true,
                );
            }
        }
        let eval_fut = inst.manager.request(
            "act",
            json!({"action": "evaluate_js", "script": EXTRACT_TEXT_JS, "owner": owner}),
            Some(Duration::from_secs(20)),
        );
        let res = match tokio::time::timeout(Duration::from_secs(20), eval_fut).await {
            Err(_) => {
                last_err = Some("browser evaluate_js timed out after 20s".to_string());
                continue;
            }
            Ok(Err(e)) => {
                let msg = e.to_string();
                if let Some(idx) = msg.find("out of scope:") {
                    return (Err(scope_blocked_message(&msg[idx..])), true);
                }
                last_err = Some(format!("browser evaluate_js failed: {msg}"));
                continue;
            }
            Ok(Ok(v)) => v,
        };
        if let Some(scope) = scope
            && let Err(err) = scope.check_reported_urls(&res)
        {
            return (Err(scope_blocked_message(err)), true);
        }
        if let Some(ex) = parse_browser_extract_response(&res) {
            if let Some(scope) = scope
                && let Err(err) = scope.check_reported_url(&ex.url)
            {
                return (Err(scope_blocked_message(err)), true);
            }
            let thin = crate::fetch::extract::looks_blocked_or_thin(&ex.title, &ex.text);
            last_extract = Some(ex);
            if !thin {
                break;
            }
        } else {
            last_err = Some("could not parse JSON text payload from browser evaluate_js".to_string());
        }
    }

    if let Some(ex) = last_extract {
        return (Ok(ex), true);
    }
    (
        Err(last_err.unwrap_or_else(|| "browser extraction returned no content".to_string())),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::fake::FakeSidecar;
    use crate::browser::{bind_pool_to_tools, BrowserPool};
    use crate::tools::contract::tool_ctx_with_test_scope;
    use crate::tools::registry::ToolRegistry;
    use crate::tools::util::test_support::TempDir;
    use std::sync::Arc;

    #[test]
    fn extract_js_constant_is_sane() {
        assert!(EXTRACT_TEXT_JS.contains("#js_content"));
        assert!(EXTRACT_TEXT_JS.contains("querySelectorAll('script,style,noscript"));
        assert!(EXTRACT_TEXT_JS.contains("JSON.stringify"));
    }

    #[test]
    fn parses_message_json_string_shape() {
        let payload = json!({"title": "标题A", "url": "https://example.com/a", "text": "正文内容A"}).to_string();
        let res = json!({"message": payload});
        let ex = parse_browser_extract_response(&res).expect("should parse string message");
        assert_eq!(ex.title, "标题A");
        assert_eq!(ex.url, "https://example.com/a");
        assert_eq!(ex.text, "正文内容A");
    }

    #[test]
    fn parses_double_encoded_json_string_and_nested_result() {
        let inner = json!({"title": "T2", "url": "https://a.test/2", "text": "long body text here"}).to_string();
        let double = serde_json::to_string(&inner).unwrap();
        let res = json!({"message": double});
        let ex = parse_browser_extract_response(&res).expect("double-encoded string");
        assert_eq!(ex.text, "long body text here");
        assert_eq!(ex.title, "T2");

        let res2 = json!({"result": inner});
        let ex2 = parse_browser_extract_response(&res2).expect("result wrapper string");
        assert_eq!(ex2.text, "long body text here");
    }

    #[test]
    fn parses_direct_object_shape() {
        let res = json!({"message": {"title": "Obj", "url": "u", "text": "direct object text"}});
        let ex = parse_browser_extract_response(&res).expect("direct object");
        assert_eq!(ex.title, "Obj");
        assert_eq!(ex.text, "direct object text");

        assert!(parse_browser_extract_response(&json!({"message": "not json"})).is_none());
    }

    fn fetch_test_ctx(
        tag: &str,
        scope: ScopePolicy,
    ) -> (
        FakeSidecar,
        Arc<BrowserPool>,
        ToolContext,
        crate::tools::util::test_support::TempDir,
    ) {
        let fake = FakeSidecar::new(tag);
        let dir = TempDir::new(tag);
        let pool = Arc::new(BrowserPool::new(
            fake.config(),
            Arc::new(crate::traffic::TrafficStore::new(crate::traffic::TrafficConfig::default())),
            dir.path().join("profiles"),
            dir.path().join("shots"),
        ));
        let mut tools = ToolRegistry::new();
        let tool: Arc<dyn crate::tools::contract::Tool> = Arc::new(crate::tools::browser::BrowserTool::new());
        tools.register(tool);
        let tools = Arc::new(tools);
        bind_pool_to_tools(&tools, &pool);
        let mut ctx = dir.ctx();
        ctx.session_id = Some("fetch-sess".to_string());
        ctx.caller_id = Some("main".to_string());
        ctx.project_id = Some("proj".to_string());
        ctx.tools = Some(Arc::clone(&tools));
        let ctx = tool_ctx_with_test_scope(ctx, scope);
        (fake, pool, ctx, dir)
    }

    #[tokio::test]
    async fn browser_fallback_enforces_scope_before_after_and_on_final_url() {
        let scope = ScopePolicy {
            domains: vec!["allowed.test".into()],
            ..ScopePolicy::default()
        };
        let (_fake, pool, ctx, dir) =
            fetch_test_ctx("fetch-scope", scope.clone());

        // Out-of-scope initial URL is rejected before any sidecar navigation.
        let err = fetch_via_browser("https://evil.test/start", &ctx, Some(&scope))
            .await
            .expect("returns Some")
            .expect_err("must be rejected");
        assert!(err.contains("blocked by project scope: out of scope: host `evil.test`"), "{err}");
        assert_eq!(pool.len(), 0, "out-of-scope URL must not start a browser instance");

        // In-scope URL whose navigation lands on an out-of-scope origin (302/redirect) is
        // rejected after navigate / on the extracted location.href.
        let err = fetch_via_browser("http://allowed.test/redirect-out", &ctx, Some(&scope))
            .await
            .expect("returns Some")
            .expect_err("redirect to evil must be rejected");
        assert!(err.contains("blocked by project scope: out of scope: host `evil.example`"), "{err}");

        // Normal in-scope page renders and returns extracted text.
        let ok = fetch_via_browser("http://allowed.test/page", &ctx, Some(&scope))
            .await
            .expect("returns Some")
            .expect("in-scope fetch succeeds");
        assert_eq!(ok.url, "http://allowed.test/page");
        assert!(ok.text.contains("Extracted content for http://allowed.test/page"), "{}", ok.text);

        // Cleanup.
        for inst in pool.all_instances() {
            inst.manager.shutdown().await;
        }
        drop(dir);
    }

    #[tokio::test]
    async fn browser_fallback_owner_is_unique_and_scope_is_forwarded_to_sidecar() {
        let scope = ScopePolicy {
            domains: vec!["allowed.test".into()],
            ports: vec![80],
            ..ScopePolicy::default()
        };
        let (fake, pool, ctx, dir) = fetch_test_ctx("fetch-owner", scope.clone());
        let _ = fake;

        // Concurrent calls (BUG-43: previously shared one `{caller}:web-fetch` owner tab).
        let (r1, r2) = tokio::join!(
            fetch_via_browser("http://allowed.test/a", &ctx, Some(&scope)),
            fetch_via_browser("http://allowed.test/b", &ctx, Some(&scope)),
        );
        let first = r1.expect("Some").expect("first fetch ok");
        let second = r2.expect("Some").expect("second fetch ok");
        assert_eq!(first.url, "http://allowed.test/a");
        assert_eq!(second.url, "http://allowed.test/b");
        assert!(first.text.contains("http://allowed.test/a"), "{}", first.text);
        assert!(second.text.contains("http://allowed.test/b"), "{}", second.text);

        let inst = pool.most_recent_instance().expect("pool instance");
        let log = std::fs::read_to_string(inst.manager.screenshot_dir().join("rpc_log.jsonl"))
            .expect("rpc log");
        let owners: Vec<String> = log
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|v| v["params"]["action"] == "navigate")
            .filter_map(|v| v["params"]["owner"].as_str().map(str::to_string))
            .collect();
        assert_eq!(owners.len(), 2, "two navigate RPCs");
        assert!(owners.iter().all(|o| o.starts_with("main:web-fetch-")), "{owners:?}");
        assert_ne!(owners[0], owners[1], "each web_fetch call gets a unique owner/tab");

        // ScopePolicy was serialized into sidecar start params.
        let start_params: Value = serde_json::from_str(
            &std::fs::read_to_string(inst.manager.screenshot_dir().join("start_params.json"))
                .expect("start params"),
        )
        .expect("valid json");
        assert_eq!(start_params["scope"]["domains"], json!(["allowed.test"]));
        assert_eq!(start_params["scope"]["ports"], json!([80]));

        for inst in pool.all_instances() {
            inst.manager.shutdown().await;
        }
        drop(dir);
    }

    #[tokio::test]
    async fn fetch_engine_browser_fallback_does_not_return_or_cache_out_of_scope_redirect() {
        let scope = ScopePolicy {
            domains: vec!["allowed.test".into()],
            ..ScopePolicy::default()
        };
        let (_fake, pool, ctx, dir) = fetch_test_ctx("fetch-engine-scope", scope.clone());
        let mut cfg = crate::config::Config::default();
        cfg.browser_block_private = false;
        cfg.fetch_browser_fallback = true;
        cfg.fetch_remote_fallback = false;
        let mut engine = crate::fetch::FetchEngine::new();
        engine.cache = crate::fetch::cache::PageCache::new(dir.path().join("cache"), 600);

        // In-scope URL redirecting out of scope: the browser fallback rejects the final URL,
        // so no external content is returned or cached.
        let out = engine
            .fetch(
                &cfg,
                crate::fetch::FetchOptions {
                    url: "http://allowed.test/redirect-out".into(),
                    use_browser: crate::fetch::UseBrowserMode::Always,
                    scope: Some(Arc::new(scope.clone())),
                    ..Default::default()
                },
                Some(&ctx),
            )
            .await;
        match out {
            Ok(output) => {
                assert_ne!(output.source, "browser-render");
                assert!(!output.text.contains("Extracted content"), "{}", output.text);
                assert!(output.text.contains("out of scope"), "error surfaced in notes: {}", output.text);
            }
            Err(err) => assert!(err.contains("out of scope"), "{err}"),
        }

        // Control: an in-scope page still renders via the browser fallback.
        let ok = engine
            .fetch(
                &cfg,
                crate::fetch::FetchOptions {
                    url: "http://allowed.test/page".into(),
                    use_browser: crate::fetch::UseBrowserMode::Always,
                    scope: Some(Arc::new(scope)),
                    ..Default::default()
                },
                Some(&ctx),
            )
            .await
            .expect("in-scope browser render succeeds");
        assert_eq!(ok.source, "browser-render");
        assert!(ok.text.contains("Extracted content for http://allowed.test/page"), "{}", ok.text);

        for inst in pool.all_instances() {
            inst.manager.shutdown().await;
        }
        drop(dir);
    }
}
