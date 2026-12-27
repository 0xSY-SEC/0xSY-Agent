//! GitHub dedicated parser backed by `api.github.com` with ETag revalidation (§4.3.5.1).

use super::{
    SiteContext, SiteResult, encode_component, encode_path_keep_slash, non_empty_segments,
};
use crate::fetch::cache::{CachedPage, now_unix};
use crate::fetch::http;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

struct GhHttpResp {
    text: String,
    content_type: String,
    etag: Option<String>,
    from_cache: bool,
}

fn api_headers(accept: &str) -> Vec<(String, String)> {
    let mut headers = vec![
        ("Accept".to_string(), accept.to_string()),
        ("X-GitHub-Api-Version".to_string(), "2022-11-28".to_string()),
        ("User-Agent".to_string(), http::CHROME_UA.to_string()),
    ];
    for key in ["GITHUB_TOKEN", "GH_TOKEN"] {
        if let Ok(tok) = std::env::var(key) {
            let tok = tok.trim();
            if !tok.is_empty() {
                headers.push(("Authorization".to_string(), format!("Bearer {tok}")));
                break;
            }
        }
    }
    headers
}

async fn gh_get(ctx: &SiteContext, api_url: &str, accept: &str) -> Result<GhHttpResp, String> {
    let mut headers = api_headers(accept);
    // Scope GitHub API cache entries by project/session and the Authorization credential so
    // private-repo responses with a token are never served to another project.
    let cache_key = match ctx.cache_scope.as_deref() {
        Some(scope) => format!(
            "gh:v2:{scope}:{}:{api_url}",
            crate::fetch::cache::header_fingerprint(&headers)
        ),
        None => format!("gh:{api_url}"),
    };
    let cached = ctx.cache.as_ref().and_then(|c| c.get_stale(&cache_key));
    if let Some(c) = &cached
        && let Some(etag) = c.etag.as_deref().filter(|e| !e.is_empty())
    {
        headers.push(("If-None-Match".to_string(), etag.to_string()));
    }

    let dl = ctx.download(api_url, &headers, Some("XHR")).await?;
    if dl.status == 304 {
        if let Some(c) = cached {
            return Ok(GhHttpResp {
                text: c.content,
                content_type: c.content_type,
                etag: c.etag,
                from_cache: true,
            });
        }
        return Err(format!(
            "GitHub API returned 304 but no cached entry exists for {}",
            http::redact_url(api_url)
        ));
    }

    if let Some(cache) = &ctx.cache {
        let page = CachedPage {
            url: api_url.to_string(),
            final_url: dl.final_url.clone(),
            title: String::new(),
            author: String::new(),
            published_at: String::new(),
            source: "github-http".to_string(),
            content: dl.text.clone(),
            etag: dl.etag.clone(),
            last_modified: dl.last_modified.clone(),
            cached_at_unix: now_unix(),
            image_urls: Vec::new(),
            content_type: dl.content_type.clone(),
        };
        cache.put(&cache_key, &page);
    }

    Ok(GhHttpResp {
        text: dl.text,
        content_type: dl.content_type,
        etag: dl.etag,
        from_cache: false,
    })
}

async fn gh_get_json(
    ctx: &SiteContext,
    api_url: &str,
) -> Result<(Value, bool, Option<String>), String> {
    let r = gh_get(ctx, api_url, "application/vnd.github+json").await?;
    let v: Value = serde_json::from_str(&r.text)
        .map_err(|e| format!("invalid JSON from GitHub API {}: {e}", http::redact_url(api_url)))?;
    Ok((v, r.from_cache, r.etag))
}

fn val_str<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn str_source(any_from_cache: bool) -> String {
    if any_from_cache { "github-api-cache" } else { "github-api" }.to_string()
}

pub async fn try_fetch(ctx: &SiteContext, url: &url::Url) -> Option<Result<SiteResult, String>> {
    let segs = non_empty_segments(url);
    if segs.len() < 2 {
        return None;
    }
    let third = segs.get(2).copied().unwrap_or("");
    let api_base = ctx.github_api_base.trim_end_matches('/').to_string();

    if segs.len() == 2 {
        return Some(fetch_repo_root(ctx, url, &api_base, segs[0], segs[1]).await);
    }
    if (third == "issues" || third == "pull") && segs.len() >= 4 {
        let num = segs[3];
        if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        return Some(fetch_issue(ctx, url, &api_base, segs[0], segs[1], num, third == "pull").await);
    }
    if third == "blob" && segs.len() >= 5 {
        let path = segs[4..].join("/");
        return Some(fetch_blob(ctx, url, &api_base, segs[0], segs[1], segs[3], &path).await);
    }
    if third == "tree" && segs.len() >= 4 {
        let path = segs[4..].join("/");
        return Some(fetch_tree(ctx, url, &api_base, segs[0], segs[1], segs[3], &path).await);
    }
    if third == "releases" {
        if segs.get(3).copied() == Some("tag") && segs.len() >= 5 {
            return Some(
                fetch_release_tag(ctx, url, &api_base, segs[0], segs[1], segs[4]).await,
            );
        }
        if segs.len() == 3 {
            return Some(fetch_releases(ctx, url, &api_base, segs[0], segs[1]).await);
        }
    }
    None
}

async fn fetch_repo_root(
    ctx: &SiteContext,
    url: &url::Url,
    api_base: &str,
    owner: &str,
    repo: &str,
) -> Result<SiteResult, String> {
    let repo_api = format!("{api_base}/repos/{owner}/{repo}");
    let (meta, meta_cached, _) = gh_get_json(ctx, &repo_api).await?;
    let full_name = {
        let f = val_str(&meta, "full_name");
        if f.is_empty() { format!("{owner}/{repo}") } else { f.to_string() }
    };
    let desc = val_str(&meta, "description").trim().to_string();
    let stars = meta.get("stargazers_count").and_then(Value::as_u64).unwrap_or(0);
    let default_branch = {
        let b = val_str(&meta, "default_branch");
        if b.is_empty() { "main" } else { b }
    };

    let mut any_cached = meta_cached;
    let mut last_etag = None;

    // Preferred: raw README via /readme with Accept: application/vnd.github.raw.
    let readme_raw_url = format!("{api_base}/repos/{owner}/{repo}/readme");
    let mut readme: Option<String> = None;
    match gh_get(ctx, &readme_raw_url, "application/vnd.github.raw").await {
        Ok(r) => {
            any_cached |= r.from_cache;
            last_etag = r.etag;
            readme = Some(r.text);
        }
        Err(_) => {
            // fallback: branch-specific raw contents requests (default_branch, main, master).
            let mut branches = vec![default_branch.to_string()];
            for b in ["main", "master"] {
                if !branches.iter().any(|x| x == b) {
                    branches.push(b.to_string());
                }
            }
            for br in branches {
                let u = format!(
                    "{api_base}/repos/{owner}/{repo}/readme?ref={}",
                    encode_component(&br)
                );
                if let Ok(r) = gh_get(ctx, &u, "application/vnd.github.raw").await {
                    any_cached |= r.from_cache;
                    last_etag = r.etag;
                    readme = Some(r.text);
                    break;
                }
                // JSON contents fallback if raw was rejected.
                if let Ok((v, c, etag)) = gh_get_json(ctx, &u).await
                    && let Some(dec) = decode_contents_base64(&v)
                {
                    any_cached |= c;
                    last_etag = etag;
                    readme = Some(dec);
                    break;
                }
            }
        }
    }

    let readme_section = match readme {
        Some(text) if !text.trim().is_empty() => text,
        _ => "_README not available via GitHub API._".to_string(),
    };
    let content = format!(
        "# {full_name}\n\n{desc}\n\n- **Stars:** {stars}\n- **Default branch:** {default_branch}\n- **URL:** {}\n\n## README\n\n{readme_section}",
        url.as_str()
    );

    Ok(SiteResult {
        title: full_name,
        author: owner.to_string(),
        published_at: String::new(),
        final_url: url.to_string(),
        content,
        source: str_source(any_cached),
        etag: last_etag,
        image_urls: Vec::new(),
        from_cache: any_cached,
    })
}

async fn fetch_issue(
    ctx: &SiteContext,
    url: &url::Url,
    api_base: &str,
    owner: &str,
    repo: &str,
    num: &str,
    path_is_pull: bool,
) -> Result<SiteResult, String> {
    let issue_api = format!("{api_base}/repos/{owner}/{repo}/issues/{num}");
    let (issue, c1, issue_etag) = gh_get_json(ctx, &issue_api).await?;
    let mut any_cached = c1;

    let is_pr = path_is_pull || issue.get("pull_request").map(|v| v.is_object()).unwrap_or(false);
    let kind = if is_pr { "PR" } else { "Issue" };

    let title_text = val_str(&issue, "title").to_string();
    let author = issue.get("user").map(|u| val_str(u, "login")).unwrap_or("").to_string();
    let state = val_str(&issue, "state").to_string();
    let created_at = val_str(&issue, "created_at").to_string();
    let body = val_str(&issue, "body").to_string();

    let mut extra_meta = String::new();
    if is_pr {
        let pr_api = format!("{api_base}/repos/{owner}/{repo}/pulls/{num}");
        if let Ok((pr, c_pr, _)) = gh_get_json(ctx, &pr_api).await {
            any_cached |= c_pr;
            let merged = pr.get("merged").and_then(Value::as_bool).unwrap_or(false);
            let st = val_str(&pr, "state");
            extra_meta = format!("- **Merged:** {merged}");
            if !st.is_empty() {
                extra_meta.push_str(&format!("\n- **PR state:** {st}"));
            }
        }
    }

    let comments_api = format!("{api_base}/repos/{owner}/{repo}/issues/{num}/comments?per_page=20");
    let mut comments_md = String::new();
    if let Ok((comments_v, c_cm, _)) = gh_get_json(ctx, &comments_api).await {
        any_cached |= c_cm;
        if let Some(arr) = comments_v.as_array() {
            let mut rendered = Vec::new();
            for c in arr.iter().take(20) {
                let login = c.get("user").map(|u| val_str(u, "login")).unwrap_or("unknown");
                let at = val_str(c, "created_at");
                let cb = val_str(c, "body");
                rendered.push(format!("### {login} ({at})\n\n{cb}"));
            }
            if !rendered.is_empty() {
                comments_md = format!("\n\n## Comments ({})\n\n{}", rendered.len(), rendered.join("\n\n"));
            }
        }
    }

    let content = format!(
        "# {kind} #{num}: {title_text}\n\n- **Author:** {author}\n- **State:** {state}\n- **Created:** {created_at}\n- **URL:** {}{extra_meta}\n\n{body}{comments_md}",
        url.as_str()
    );

    Ok(SiteResult {
        title: format!("{owner}/{repo} {kind} #{num}: {title_text}"),
        author,
        published_at: created_at,
        final_url: url.to_string(),
        content,
        source: str_source(any_cached),
        etag: issue_etag,
        image_urls: Vec::new(),
        from_cache: any_cached,
    })
}

fn decode_contents_base64(v: &Value) -> Option<String> {
    let content = v.get("content").and_then(Value::as_str)?;
    let clean: String = content.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = STANDARD.decode(clean.as_bytes()).ok()?;
    Some(http::decode_text(&bytes, "text/plain; charset=utf-8"))
}

fn parse_line_range(fragment: &str) -> Option<(usize, usize)> {
    let f = fragment
        .strip_prefix('L')
        .or_else(|| fragment.strip_prefix('l'))
        .unwrap_or(fragment);
    if let Some((a, b)) = f.split_once('-') {
        let b_clean = b.trim_start_matches('L').trim_start_matches('l');
        Some((a.parse().ok()?, b_clean.parse().ok()?))
    } else {
        let n: usize = f.parse().ok()?;
        Some((n, n))
    }
}

fn apply_line_fragment(text: &str, fragment: Option<&str>) -> (String, Option<(usize, usize, usize)>) {
    let Some(frag) = fragment else {
        return (text.to_string(), None);
    };
    let Some((req_s, req_e)) = parse_line_range(frag) else {
        return (text.to_string(), None);
    };
    let normalized = text.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let total = lines.len();
    let start_idx = req_s.max(1).saturating_sub(1).min(total);
    let end_idx = req_e.max(req_s.max(1)).min(total).max(start_idx);
    let sliced = lines[start_idx..end_idx].join("\n");
    let shown_start = if end_idx > start_idx { start_idx + 1 } else { start_idx.max(1).min(total.max(1)) };
    let shown_end = if end_idx > start_idx { end_idx } else { shown_start };
    (sliced, Some((shown_start, shown_end, total)))
}

fn lang_for_path(path: &str) -> &str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "rs" => "rust",
        "py" => "python",
        "js" | "mjs" | "cjs" => "javascript",
        "ts" | "tsx" => "typescript",
        "jsx" => "jsx",
        "go" => "go",
        "java" => "java",
        "c" | "h" => "c",
        "cpp" | "cc" | "cxx" | "hpp" => "cpp",
        "cs" => "csharp",
        "rb" => "ruby",
        "php" => "php",
        "swift" => "swift",
        "kt" => "kotlin",
        "toml" => "toml",
        "json" => "json",
        "yaml" | "yml" => "yaml",
        "sh" | "bash" => "bash",
        "md" => "markdown",
        "html" | "htm" => "html",
        "css" => "css",
        "sql" => "sql",
        _ => "",
    }
}

async fn fetch_blob(
    ctx: &SiteContext,
    url: &url::Url,
    api_base: &str,
    owner: &str,
    repo: &str,
    git_ref: &str,
    path: &str,
) -> Result<SiteResult, String> {
    let contents_base = format!(
        "{api_base}/repos/{owner}/{repo}/contents/{}",
        encode_path_keep_slash(path)
    );
    let raw_url = format!("{contents_base}?ref={}", encode_component(git_ref));

    let mut any_cached = false;
    let mut etag = None;
    let mut code_text: Option<String> = None;

    // 1. Preferred: raw contents response in one request.
    match gh_get(ctx, &raw_url, "application/vnd.github.raw").await {
        Ok(r) => {
            any_cached |= r.from_cache;
            etag = r.etag.clone();
            let looks_json = r.content_type.contains("application/json")
                && serde_json::from_str::<Value>(&r.text)
                    .ok()
                    .and_then(|v| v.get("content").cloned())
                    .is_some();
            if looks_json {
                if let Ok(v) = serde_json::from_str::<Value>(&r.text) {
                    code_text = decode_contents_base64(&v);
                }
            } else {
                code_text = Some(r.text);
            }
        }
        Err(_) => {}
    }

    // 2. JSON contents field fallback, then download_url fallback.
    if code_text.is_none() {
        if let Ok((v, c, et)) = gh_get_json(ctx, &raw_url).await {
            any_cached |= c;
            etag = etag.or(et);
            if let Some(dec) = decode_contents_base64(&v) {
                code_text = Some(dec);
            } else if let Some(dl_url) = v.get("download_url").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                if let Ok(dl) = ctx.download(dl_url, &[], None).await {
                    code_text = Some(dl.text);
                }
            }
        }
    }

    let full_code = code_text.ok_or_else(|| {
        format!(
            "GitHub file not found or unavailable via contents API: {owner}/{repo}/{path} (ref {git_ref})"
        )
    })?;

    let (body_text, range) = apply_line_fragment(&full_code, url.fragment());
    let lang = lang_for_path(path);
    let fence = if body_text.contains("```") { "````" } else { "```" };

    let mut header = format!("# {owner}/{repo}/{path} (ref: {git_ref})\n");
    if let Some((s, e, total)) = range {
        header.push_str(&format!("Lines {s}-{e} (of {total} lines)\n"));
    }
    let content = format!("{header}\n{fence}{lang}\n{body_text}\n{fence}\n");

    Ok(SiteResult {
        title: format!("{path} ({git_ref})"),
        author: String::new(),
        published_at: String::new(),
        final_url: url.to_string(),
        content,
        source: str_source(any_cached),
        etag,
        image_urls: Vec::new(),
        from_cache: any_cached,
    })
}

async fn fetch_tree(
    ctx: &SiteContext,
    url: &url::Url,
    api_base: &str,
    owner: &str,
    repo: &str,
    git_ref: &str,
    path: &str,
) -> Result<SiteResult, String> {
    let api = if path.is_empty() {
        format!("{api_base}/repos/{owner}/{repo}/contents?ref={}", encode_component(git_ref))
    } else {
        format!(
            "{api_base}/repos/{owner}/{repo}/contents/{}?ref={}",
            encode_path_keep_slash(path),
            encode_component(git_ref)
        )
    };
    let (v, cached, etag) = gh_get_json(ctx, &api).await?;
    let mut lines = Vec::new();
    if let Some(arr) = v.as_array() {
        for item in arr {
            let kind = val_str(item, "type");
            let name = val_str(item, "name");
            let p = val_str(item, "path");
            let label = if kind == "dir" { "dir" } else { "file" };
            lines.push(format!("- [{label}] {name} — {p}"));
        }
    } else if v.is_object() {
        lines.push(format!(
            "- [{}] {} — {}",
            val_str(&v, "type"),
            val_str(&v, "name"),
            val_str(&v, "path")
        ));
    }
    let display_path = if path.is_empty() { "/" } else { path };
    let content = format!(
        "# Directory listing: {owner}/{repo}/{display_path} (ref: {git_ref})\n\n{} entries\n\n{}",
        lines.len(),
        lines.join("\n")
    );
    Ok(SiteResult {
        title: format!("{owner}/{repo} tree {display_path}"),
        author: String::new(),
        published_at: String::new(),
        final_url: url.to_string(),
        content,
        source: str_source(cached),
        etag,
        image_urls: Vec::new(),
        from_cache: cached,
    })
}

fn format_release(rel: &Value, heading_prefix: &str) -> String {
    let name = val_str(rel, "name");
    let tag = val_str(rel, "tag_name");
    let title = if name.is_empty() { tag } else { name };
    let published = val_str(rel, "published_at");
    let author = rel.get("author").map(|a| val_str(a, "login")).unwrap_or("");
    let body = val_str(rel, "body");
    format!(
        "{heading_prefix} {title}\n\n- **Tag:** {tag}\n- **Published:** {published}\n- **Author:** {author}\n\n{body}"
    )
}

async fn fetch_release_tag(
    ctx: &SiteContext,
    url: &url::Url,
    api_base: &str,
    owner: &str,
    repo: &str,
    tag: &str,
) -> Result<SiteResult, String> {
    let api = format!("{api_base}/repos/{owner}/{repo}/releases/tags/{}", encode_component(tag));
    let (v, cached, etag) = gh_get_json(ctx, &api).await?;
    let published = val_str(&v, "published_at").to_string();
    let title = val_str(&v, "name");
    let title = if title.is_empty() { tag.to_string() } else { title.to_string() };
    let content = format_release(&v, "#");
    Ok(SiteResult {
        title: format!("{owner}/{repo}: {title}"),
        author: String::new(),
        published_at: published,
        final_url: url.to_string(),
        content,
        source: str_source(cached),
        etag,
        image_urls: Vec::new(),
        from_cache: cached,
    })
}

async fn fetch_releases(
    ctx: &SiteContext,
    url: &url::Url,
    api_base: &str,
    owner: &str,
    repo: &str,
) -> Result<SiteResult, String> {
    let api = format!("{api_base}/repos/{owner}/{repo}/releases?per_page=10");
    let (v, cached, etag) = gh_get_json(ctx, &api).await?;
    let mut sections = Vec::new();
    if let Some(arr) = v.as_array() {
        for rel in arr.iter().take(10) {
            sections.push(format_release(rel, "##"));
        }
    }
    let content = format!(
        "# Releases: {owner}/{repo}\n\n{}",
        if sections.is_empty() { "No releases found.".to_string() } else { sections.join("\n\n---\n\n") }
    );
    Ok(SiteResult {
        title: format!("{owner}/{repo} releases"),
        author: String::new(),
        published_at: String::new(),
        final_url: url.to_string(),
        content,
        source: str_source(cached),
        etag,
        image_urls: Vec::new(),
        from_cache: cached,
    })
}

