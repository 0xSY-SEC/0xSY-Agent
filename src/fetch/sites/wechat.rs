//! WeChat Official Account article parser (mp.weixin.qq.com) (§4.3.5.4).

use super::{SiteContext, SiteResult};
use crate::fetch::extract;
use regex::Regex;
use url::Url;

fn js_var(html: &str, name: &str) -> Option<String> {
    let pattern = format!(r#"var\s+{name}\s*=\s*['"]([^'"]+)['"]"#);
    let re = Regex::new(&pattern).ok()?;
    let raw = re.captures(html)?.get(1)?.as_str();
    let cleaned = raw
        .replace("\\'", "'")
        .replace("\\\"", "\"")
        .replace("\\/", "/");
    let decoded = extract::decode_entities(&cleaned).trim().to_string();
    if decoded.is_empty() { None } else { Some(decoded) }
}

/// Convert Unix seconds (UTC) to `YYYY-MM-DD` using Howard Hinnant's civil-from-days algorithm.
fn unix_secs_to_date(secs: i64) -> Option<String> {
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 }.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(format!("{year:04}-{m:02}-{d:02}"))
}

pub async fn fetch(ctx: &SiteContext, url: &Url) -> Result<SiteResult, String> {
    let dl = ctx
        .download(url.as_str(), &[], Some("Document"))
        .await
        .map_err(|e| format!("wechat download failed: {e}"))?;
    let mut res = parse_wechat_html(&dl.text, &dl.final_url)?;
    res.etag = dl.etag;
    Ok(res)
}

pub fn parse_wechat_html(html: &str, final_url: &str) -> Result<SiteResult, String> {
    let doc = extract::extract_html(html, final_url);

    let title = if !doc.title.trim().is_empty() {
        doc.title
    } else {
        js_var(html, "msg_title").unwrap_or_default()
    };
    let author = if !doc.author.trim().is_empty() {
        doc.author
    } else {
        js_var(html, "nickname").unwrap_or_default()
    };
    let published_at = if !doc.published_at.trim().is_empty() {
        doc.published_at
    } else {
        js_var(html, "ct")
            .and_then(|s| s.trim().parse::<i64>().ok())
            .and_then(unix_secs_to_date)
            .unwrap_or_default()
    };

    if extract::looks_blocked_or_thin(&title, &doc.markdown) {
        return Err("wechat content thin/blocked".to_string());
    }

    Ok(SiteResult {
        title,
        author,
        published_at,
        final_url: final_url.to_string(),
        content: doc.markdown,
        source: "wechat".to_string(),
        etag: None,
        image_urls: Vec::new(),
        from_cache: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_to_date_known_values() {
        assert_eq!(unix_secs_to_date(0).as_deref(), Some("1970-01-01"));
        assert_eq!(unix_secs_to_date(1_704_067_200).as_deref(), Some("2024-01-01"));
        assert_eq!(unix_secs_to_date(1_767_225_600).as_deref(), Some("2026-01-01"));
    }

    #[test]
    fn wechat_html_with_js_vars_and_js_content() {
        let body = "这是一篇关于人工智能安全治理与对齐技术的长篇公众号文章，探讨前沿模型的可解释性、红队测试以及安全评估基准体系建设。".repeat(8);
        let html = format!(
            r#"<html><head><script>
            var msg_title = '测试标题 &amp; 副标题';
            var nickname = '作者';
            var ct = '1704067200';
            </script></head><body>
            <div class="rich_media_content" id="js_content"><p>{body}</p></div>
            </body></html>"#
        );
        let r = parse_wechat_html(&html, "https://mp.weixin.qq.com/s/test").unwrap();
        assert_eq!(r.title, "测试标题 & 副标题");
        assert_eq!(r.author, "作者");
        assert_eq!(r.published_at, "2024-01-01");
        assert_eq!(r.source, "wechat");
        assert!(r.content.contains("人工智能安全治理"));
    }

    #[test]
    fn wechat_thin_content_is_rejected() {
        let html = r#"<html><body><div id="js_content"><p>环境异常，请稍后再试</p></div></body></html>"#;
        assert!(parse_wechat_html(html, "https://mp.weixin.qq.com/s/x").is_err());
    }
}
