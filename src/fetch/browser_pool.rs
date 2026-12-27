//! Browser-pool rendering fallback for `web_fetch` (spec §5.1).
//! Module name kept clean (`browser_pool`) to avoid transport placeholder corruption.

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

/// Navigate a dedicated owner tab in the shared session browser pool and extract page text.
/// Returns `None` if there is no session/tool context to bind a browser to, `Some(Err(_))` on
/// browser unavailable / human takeover / navigation failure (caller falls back gracefully).
pub async fn fetch_via_browser(url: &str, tool_ctx: &ToolContext) -> Option<Result<BrowserExtract, String>> {
    let pool = crate::browser::resolve_pool_for_tool(
        None,
        tool_ctx.tools.as_ref(),
        &tool_ctx.cwd,
        &tool_ctx.tool_output_dir,
    );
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

    if inst.manager.control_mode() == "human" {
        return Some(Err(
            "browser is currently under manual human control; skipped auto browser rendering (user is interacting in 浏览器画面)"
                .to_string(),
        ));
    }

    let owner = format!("{}:web-fetch", tool_ctx.caller_id.as_deref().unwrap_or("main"));

    let nav_fut = inst.manager.request(
        "act",
        json!({"action": "navigate", "url": url, "owner": owner}),
        Some(Duration::from_secs(45)),
    );
    match tokio::time::timeout(Duration::from_secs(45), nav_fut).await {
        Err(_) => return Some(Err("browser navigate timed out after 45s".to_string())),
        Ok(Err(e)) => return Some(Err(format!("browser navigate failed: {e}"))),
        Ok(Ok(_)) => {}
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
                return Some(Err(
                    "browser switched to manual human control during rendering; stopped auto extraction"
                        .to_string(),
                ));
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
                last_err = Some(format!("browser evaluate_js failed: {e}"));
                continue;
            }
            Ok(Ok(v)) => v,
        };
        if let Some(ex) = parse_browser_extract_response(&res) {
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
        return Some(Ok(ex));
    }
    Some(Err(last_err.unwrap_or_else(|| "browser extraction returned no content".to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
