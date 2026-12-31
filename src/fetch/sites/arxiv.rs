//! arXiv parser: HTML full text first, Atom export API summary fallback (§4.3.5.3).

use super::{SiteContext, SiteResult, encode_component, non_empty_segments};
use crate::fetch::extract;
use url::Url;

pub fn matches(url: &Url) -> bool {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    if !matches!(host.as_str(), "arxiv.org" | "www.arxiv.org" | "ar5iv.labs.arxiv.org") {
        return false;
    }
    extract_arxiv_id(url).is_some()
}

pub fn extract_arxiv_id(url: &Url) -> Option<String> {
    let segs = non_empty_segments(url);
    if segs.len() < 2 || !matches!(segs[0], "abs" | "pdf" | "html") {
        return None;
    }
    let raw = segs[1..].join("/");
    let id = raw.strip_suffix(".pdf").unwrap_or(&raw).trim_end_matches('/').to_string();
    if id.is_empty() { None } else { Some(id) }
}

fn clean_tag_text(raw: &str) -> String {
    let decoded = extract::decode_entities(raw);
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn first_tag_text<'a>(xml: &'a str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(clean_tag_text(&xml[start..end]))
}

fn all_tag_texts(xml: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut rest = xml;
    while let Some(pos) = rest.find(&open) {
        let after = &rest[pos + open.len()..];
        let Some(end) = after.find(&close) else { break };
        let val = clean_tag_text(&after[..end]);
        if !val.is_empty() {
            out.push(val);
        }
        rest = &after[end + close.len()..];
    }
    out
}

pub async fn fetch(ctx: &SiteContext, url: &Url) -> Result<SiteResult, String> {
    let id = extract_arxiv_id(url).ok_or_else(|| "could not extract arXiv paper id".to_string())?;

    let html_url = format!("{}/html/{}", ctx.arxiv_html_base.trim_end_matches('/'), id);
    if let Ok(dl) = ctx.download(&html_url, &[], Some("Document")).await
        && dl.status == 200
        && dl.is_html()
    {
        let doc = extract::extract_html(&dl.text, &dl.final_url);
        if !extract::looks_blocked_or_thin(&doc.title, &doc.markdown) {
            let title = if doc.title.trim().is_empty() {
                format!("arXiv:{id}")
            } else {
                doc.title
            };
            return Ok(SiteResult {
                title,
                author: doc.author,
                published_at: doc.published_at,
                final_url: dl.final_url,
                content: doc.markdown,
                source: "arxiv-html".to_string(),
                etag: dl.etag,
                image_urls: Vec::new(),
                from_cache: false,
            });
        }
    }

    let api_url = format!(
        "{}/api/query?id_list={}",
        ctx.arxiv_api_base.trim_end_matches('/'),
        encode_component(&id)
    );
    let dl = ctx
        .download(
            &api_url,
            &[("Accept".to_string(), "application/atom+xml".to_string())],
            Some("XHR"),
        )
        .await
        .map_err(|e| format!("arXiv HTML and Atom API failed ({e})"))?;

    let entry = match (dl.text.find("<entry>"), dl.text.rfind("</entry>")) {
        (Some(s), Some(e)) if e > s => &dl.text[s..e],
        _ => &dl.text[..],
    };
    let title = first_tag_text(entry, "title").unwrap_or_else(|| format!("arXiv:{id}"));
    let summary = first_tag_text(entry, "summary").unwrap_or_default();
    let authors = all_tag_texts(entry, "name");
    let published = first_tag_text(entry, "published").unwrap_or_default();

    if summary.is_empty() && authors.is_empty() {
        return Err(format!("arXiv Atom API returned no usable entry for {id}"));
    }

    let content = format!(
        "# {title}\n\n- **Authors:** {}\n- **Published:** {published}\n- **arXiv ID:** {id}\n\n## Abstract\n\n{summary}",
        authors.join(", ")
    );

    Ok(SiteResult {
        title,
        author: authors.join(", "),
        published_at: published,
        final_url: url.to_string(),
        content,
        source: "arxiv-api".to_string(),
        etag: None,
        image_urls: Vec::new(),
        from_cache: false,
    })
}
