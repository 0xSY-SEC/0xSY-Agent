//! X / Twitter single-post parser via fxtwitter API (§4.3.5.2).

use super::{SiteContext, SiteResult, non_empty_segments};
use crate::fetch::{extract, http};
use serde_json::Value;
use std::time::Duration;
use url::Url;

pub fn matches(url: &Url) -> bool {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    if !matches!(
        host.as_str(),
        "x.com" | "www.x.com" | "twitter.com" | "www.twitter.com" | "mobile.twitter.com"
    ) {
        return false;
    }
    let segs = non_empty_segments(url);
    segs.len() >= 3
        && segs[1] == "status"
        && !segs[2].is_empty()
        && segs[2].chars().all(|c| c.is_ascii_digit())
}

fn render_article(article: &Value) -> String {
    let mut out = Vec::new();
    let title = article.get("title").and_then(Value::as_str).unwrap_or("").trim();
    if !title.is_empty() {
        out.push(format!("# {title}"));
    }
    if let Some(blocks) = article.pointer("/content/blocks").and_then(Value::as_array) {
        for b in blocks {
            let text = b.get("text").and_then(Value::as_str).unwrap_or("").trim();
            if text.is_empty() {
                continue;
            }
            let kind = b.get("type").and_then(Value::as_str).unwrap_or("unstyled");
            let line = match kind {
                "header-one" => format!("# {text}"),
                "header-two" => format!("## {text}"),
                "header-three" => format!("### {text}"),
                "unordered-list-item" => format!("- {text}"),
                "ordered-list-item" => format!("1. {text}"),
                "blockquote" => format!("> {text}"),
                _ => text.to_string(),
            };
            out.push(line);
        }
    }
    out.join("\n\n")
}

fn render_tweet_core(tweet: &Value, include_article: bool) -> String {
    let text = tweet.get("text").and_then(Value::as_str).unwrap_or("").trim();
    let created_at = tweet.get("created_at").and_then(Value::as_str).unwrap_or("");
    let author_obj = tweet.get("author");
    let name = author_obj.and_then(|a| a.get("name")).and_then(Value::as_str).unwrap_or("");
    let screen = author_obj
        .and_then(|a| a.get("screen_name"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let handle_line = match (name.is_empty(), screen.is_empty()) {
        (false, false) => format!("{name} (@{screen})"),
        (false, true) => name.to_string(),
        (true, false) => format!("@{screen}"),
        (true, true) => String::new(),
    };
    let mut meta = Vec::new();
    if !handle_line.is_empty() {
        meta.push(format!("Author: {handle_line}"));
    }
    if !created_at.is_empty() {
        meta.push(format!("Date: {created_at}"));
    }
    let metric = |k: &str| tweet.get(k).and_then(Value::as_u64);
    let likes = metric("likes").unwrap_or(0);
    let reposts = metric("retweets").unwrap_or(0);
    let replies = metric("replies").unwrap_or(0);
    let mut mline = format!("Likes: {likes} | Reposts: {reposts} | Replies: {replies}");
    if let Some(v) = metric("views") {
        mline.push_str(&format!(" | Views: {v}"));
    }
    meta.push(mline);

    let mut sections = vec![meta.join("\n")];
    if !text.is_empty() {
        sections.push(text.to_string());
    }
    if include_article
        && let Some(article) = tweet.get("article").filter(|a| a.is_object())
    {
        let art_md = render_article(article);
        if !art_md.trim().is_empty() {
            sections.push(art_md);
        }
    }
    sections.join("\n\n")
}

pub async fn fetch(ctx: &SiteContext, url: &Url) -> Result<SiteResult, String> {
    let segs = non_empty_segments(url);
    if segs.len() < 3 {
        return Err("not a single status URL".to_string());
    }
    let handle = segs[0];
    let id = segs[2];
    let endpoint = format!(
        "{}/{}/status/{}",
        ctx.fxtwitter_base.trim_end_matches('/'),
        handle,
        id
    );

    let headers = [("Accept".to_string(), "application/json".to_string())];
    let fut = http::download(&ctx.client, &endpoint, &headers);
    let dl = match tokio::time::timeout(Duration::from_secs(12), fut).await {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => return Err(format!("fxtwitter request failed: {e}")),
        Err(_) => return Err("fxtwitter request timed out after 12s".to_string()),
    };

    let v: Value = serde_json::from_str(&dl.text)
        .map_err(|e| format!("fxtwitter returned invalid JSON: {e}"))?;
    if let Some(msg) = v.get("message").and_then(Value::as_str)
        && v.get("code").and_then(Value::as_i64).is_some_and(|c| c != 200)
    {
        return Err(format!("fxtwitter error: {msg}"));
    }
    let tweet = v.get("tweet").filter(|t| t.is_object()).unwrap_or(&v);

    let mut body_parts = Vec::new();
    body_parts.push(render_tweet_core(tweet, true));

    let mut image_urls: Vec<String> = Vec::new();
    let mut collect_photos = |media_owner: &Value| {
        if let Some(photos) = media_owner.pointer("/media/photos").and_then(Value::as_array) {
            for p in photos {
                if let Some(u) = p.get("url").and_then(Value::as_str).filter(|u| !u.is_empty())
                    && !image_urls.iter().any(|x| x == u)
                {
                    image_urls.push(u.to_string());
                }
            }
        }
    };
    collect_photos(tweet);

    if let Some(quote) = tweet.get("quote").filter(|q| q.is_object()) {
        let q_core = render_tweet_core(quote, true);
        let quoted: String = q_core
            .lines()
            .map(|l| if l.is_empty() { ">".to_string() } else { format!("> {l}") })
            .collect::<Vec<_>>()
            .join("\n");
        body_parts.push(format!("> **Quoted post:**\n>\n{quoted}"));
    }

    let mut videos = Vec::new();
    if let Some(vids) = tweet.pointer("/media/videos").and_then(Value::as_array) {
        for vid in vids {
            if let Some(u) = vid.get("url").and_then(Value::as_str).filter(|u| !u.is_empty()) {
                videos.push(u.to_string());
            }
        }
    }

    let mut content = body_parts.join("\n\n");
    if !image_urls.is_empty() {
        let list = image_urls.iter().map(|u| format!("- {u}")).collect::<Vec<_>>().join("\n");
        content.push_str(&format!("\n\n## Images\n\n{list}"));
    }
    if !videos.is_empty() {
        let list = videos.iter().map(|u| format!("- {u}")).collect::<Vec<_>>().join("\n");
        content.push_str(&format!("\n\n## Videos\n\n{list}"));
    }
    content = extract::clean_markdown(&content);

    let author_name = tweet
        .get("author")
        .and_then(|a| a.get("name").or_else(|| a.get("screen_name")))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let author_screen = tweet
        .get("author")
        .and_then(|a| a.get("screen_name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let title = if !author_screen.is_empty() {
        format!("{author_name} (@{author_screen}) on X")
    } else {
        format!("{handle} on X")
    };
    let published_at = tweet
        .get("created_at")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    Ok(SiteResult {
        title,
        author: author_name,
        published_at,
        final_url: format!("https://x.com/{handle}/status/{id}"),
        content,
        source: "fxtwitter".to_string(),
        etag: None,
        image_urls,
        from_cache: false,
    })
}
