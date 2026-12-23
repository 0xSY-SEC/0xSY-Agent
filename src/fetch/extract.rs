//! Main-content extraction and Markdown rendering with `scraper` (spec §2.1.4, §4.3.2).

use scraper::{ElementRef, Html, Selector};

const SKIP_TAGS: &[&str] = &[
    "script", "style", "noscript", "svg", "iframe", "canvas", "template", "form", "nav", "footer",
    "aside", "button", "input", "select", "textarea", "dialog",
];

const CLUTTER_TOKENS: &[&str] = &[
    "nav", "sidebar", "footer", "header", "menu", "advert", "ad-", "ads", "banner", "breadcrumb",
    "related", "recommend", "comment", "share", "social", "subscribe", "promo", "cookie",
];

const KEEP_TOKENS: &[&str] = &[
    "content", "article", "post", "main", "body", "entry", "text", "story", "detail",
];

const BLOCK_MARKERS: &[&str] = &[
    "just a moment",
    "attention required! | cloudflare",
    "checking your browser before accessing",
    "verifying you are human",
    "enable javascript and cookies to continue",
    "please enable javascript to view this page",
    "access denied",
    "captcha",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Document {
    pub title: String,
    pub author: String,
    pub published_at: String,
    pub markdown: String,
}

fn is_skipped(el: ElementRef<'_>) -> bool {
    let tag = el.value().name();
    if SKIP_TAGS.contains(&tag) {
        return true;
    }
    if el.attr("hidden").is_some() {
        return true;
    }
    if el.attr("aria-hidden").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false) {
        return true;
    }
    if let Some(style) = el.attr("style") {
        let compact: String = style
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        if compact.contains("display:none") || compact.contains("visibility:hidden") {
            return true;
        }
    }
    false
}

/// Check self and ancestors so nodes inside `<nav>`/hidden subtrees are not selected by selectors.
fn is_inside_skipped(el: ElementRef<'_>) -> bool {
    if is_skipped(el) {
        return true;
    }
    let mut cur = el.parent();
    while let Some(node) = cur {
        if let Some(anc) = ElementRef::wrap(node) {
            if is_skipped(anc) {
                return true;
            }
            cur = anc.parent();
        } else {
            cur = node.parent();
        }
    }
    false
}

fn id_class_text(el: ElementRef<'_>) -> String {
    format!(
        "{} {}",
        el.attr("id").unwrap_or(""),
        el.attr("class").unwrap_or("")
    )
    .to_lowercase()
}

fn hits_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn collect_text(el: ElementRef<'_>, out: &mut String) {
    if is_skipped(el) {
        return;
    }
    for child in el.children() {
        if let Some(t) = child.value().as_text() {
            let s: &str = t;
            push_collapsed(out, s);
        } else if let Some(sub) = ElementRef::wrap(child) {
            collect_text(sub, out);
        }
    }
}

fn push_collapsed(out: &mut String, raw: &str) {
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            out.push(ch);
        }
    }
}

fn plain_text(el: ElementRef<'_>) -> String {
    let mut s = String::new();
    collect_text(el, &mut s);
    s.trim().to_string()
}

#[derive(Default)]
struct TextStats {
    total_chars: usize,
    p_chars: usize,
    a_chars: usize,
    p_count: usize,
}

fn gather_stats(el: ElementRef<'_>, st: &mut TextStats, in_p: bool, in_a: bool) {
    if is_skipped(el) {
        return;
    }
    for child in el.children() {
        if let Some(t) = child.value().as_text() {
            let s: &str = t;
            let n = s.chars().filter(|c| !c.is_whitespace()).count();
            st.total_chars += n;
            if in_p {
                st.p_chars += n;
            }
            if in_a {
                st.a_chars += n;
            }
        } else if let Some(sub) = ElementRef::wrap(child) {
            if is_skipped(sub) {
                continue;
            }
            let name = sub.value().name();
            let is_p = matches!(name, "p" | "pre" | "li");
            if is_p {
                st.p_count += 1;
            }
            let is_a = name == "a";
            gather_stats(sub, st, in_p || is_p, in_a || is_a);
        }
    }
}

fn score_candidate(el: ElementRef<'_>) -> f64 {
    if is_skipped(el) {
        return 0.0;
    }
    let idc = id_class_text(el);
    let has_keep = hits_any(&idc, KEEP_TOKENS);
    let has_clutter = hits_any(&idc, CLUTTER_TOKENS);
    if has_clutter && !has_keep {
        return 0.0;
    }
    let mut st = TextStats::default();
    gather_stats(el, &mut st, false, false);
    if st.total_chars < 120 {
        return 0.0;
    }
    let link_ratio = st.a_chars as f64 / st.total_chars.max(1) as f64;
    if link_ratio > 0.55 {
        return 0.0;
    }
    let base = st.p_chars as f64 + st.total_chars as f64 * 0.25 + st.p_count as f64 * 15.0;
    let keep_mult = if has_keep { 1.35 } else { 1.0 };
    base * (1.0 - link_ratio * 0.8) * keep_mult
}

fn sel(s: &str) -> Selector {
    Selector::parse(s).unwrap()
}

pub fn extract_title_only(raw_html: &str) -> String {
    let html = Html::parse_document(raw_html);
    let title_sel = sel("title");
    html.select(&title_sel)
        .next()
        .map(|e| e.text().collect::<String>().trim().to_string())
        .unwrap_or_default()
}

fn extract_meta(html: &Html) -> (String, String, String) {
    let mut og_title = String::new();
    let mut author = String::new();
    let mut published = String::new();
    let meta_sel = sel("meta");
    for m in html.select(&meta_sel) {
        let name = m
            .attr("name")
            .or_else(|| m.attr("property"))
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let content = m.attr("content").unwrap_or("").trim();
        if content.is_empty() {
            continue;
        }
        if og_title.is_empty() && (name == "og:title" || name == "twitter:title") {
            og_title = content.to_string();
        }
        if author.is_empty()
            && matches!(name.as_str(), "author" | "article:author" | "og:article:author")
        {
            author = content.to_string();
        }
        if published.is_empty()
            && matches!(
                name.as_str(),
                "article:published_time"
                    | "pubdate"
                    | "date"
                    | "publishdate"
                    | "og:published_time"
            )
        {
            published = content.to_string();
        }
    }
    (og_title, author, published)
}

pub fn extract_html(raw_html: &str, base_url: &str) -> Document {
    let html = Html::parse_document(raw_html);

    let title_sel = sel("title");
    let mut title = html
        .select(&title_sel)
        .next()
        .map(|e| e.text().collect::<String>().trim().to_string())
        .unwrap_or_default();
    let (og_title, author, mut published_at) = extract_meta(&html);
    if title.is_empty() {
        title = og_title;
    }
    if published_at.is_empty() {
        let time_sel = sel("time[datetime]");
        if let Some(t) = html.select(&time_sel).next()
            && let Some(dt) = t.attr("datetime")
        {
            published_at = dt.trim().to_string();
        }
    }

    // 1. Semantic priority: #js_content, then longest <article>/<main>/[role=main] (>200 chars).
    let mut chosen: Option<ElementRef<'_>> = None;
    if let Some(js) = html
        .select(&sel("#js_content"))
        .find(|e| !is_inside_skipped(*e) && !plain_text(*e).is_empty())
    {
        chosen = Some(js);
    }

    if chosen.is_none() {
        let semantic: Vec<ElementRef<'_>> = html
            .select(&sel("article, main, [role=main]"))
            .filter(|e| !is_inside_skipped(*e))
            .filter(|e| plain_text(*e).chars().count() > 200)
            .collect();
        if let Some(best) = semantic
            .into_iter()
            .max_by_key(|e| plain_text(*e).chars().count())
        {
            chosen = Some(best);
        }
    }

    // 2. Scoring candidates over div/section/main/article, min score 80.
    if chosen.is_none() {
        let mut best_score = 0.0_f64;
        let mut best_el: Option<ElementRef<'_>> = None;
        for cand in html.select(&sel("div, section, main, article")) {
            if is_inside_skipped(cand) {
                continue;
            }
            let sc = score_candidate(cand);
            if sc > best_score {
                best_score = sc;
                best_el = Some(cand);
            }
        }
        if best_score >= 80.0 {
            chosen = best_el;
        }
    }

    // 3. Body or root element.
    let container = chosen
        .or_else(|| html.select(&sel("body")).next())
        .unwrap_or_else(|| html.root_element());

    let mut raw_md = String::new();
    render_children(
        container,
        &mut raw_md,
        RCtx { base: base_url, list_depth: 0 },
    );
    let markdown = clean_markdown(&raw_md);

    if title.trim().is_empty() {
        for line in markdown.lines() {
            if let Some(rest) = line.strip_prefix("# ") {
                let t = rest.trim();
                if !t.is_empty() {
                    title = t.to_string();
                    break;
                }
            }
        }
    }

    Document { title, author, published_at, markdown }
}

fn ensure_newlines(out: &mut String, n: usize) {
    if out.is_empty() {
        return;
    }
    while out.ends_with(' ') || out.ends_with('\t') {
        out.pop();
    }
    if out.is_empty() {
        return;
    }
    let mut have = 0usize;
    for c in out.chars().rev() {
        if c == '\n' {
            have += 1;
            if have >= n {
                break;
            }
        } else {
            break;
        }
    }
    for _ in have..n {
        out.push('\n');
    }
}

fn push_inline_text(out: &mut String, raw: &str) {
    if raw.is_empty() {
        return;
    }
    let mut collapsed = String::with_capacity(raw.len());
    let mut last_ws = false;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !last_ws {
                collapsed.push(' ');
            }
            last_ws = true;
        } else {
            collapsed.push(ch);
            last_ws = false;
        }
    }
    let mut s = collapsed.as_str();
    if (out.is_empty() || out.ends_with('\n') || out.ends_with(' ')) && s.starts_with(' ') {
        s = &s[1..];
    }
    out.push_str(s);
}

fn collapse_inline(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn resolve_url(base: &str, href: &str) -> String {
    match url::Url::parse(base) {
        Ok(b) => b.join(href).map(|u| u.to_string()).unwrap_or_else(|_| href.to_string()),
        Err(_) => href.to_string(),
    }
}

fn collect_raw_text(el: ElementRef<'_>, out: &mut String) {
    if is_skipped(el) {
        return;
    }
    for child in el.children() {
        if let Some(t) = child.value().as_text() {
            let s: &str = t;
            out.push_str(s);
        } else if let Some(sub) = ElementRef::wrap(child) {
            collect_raw_text(sub, out);
        }
    }
}

#[derive(Clone, Copy)]
struct RCtx<'a> {
    base: &'a str,
    list_depth: usize,
}

fn render_children(el: ElementRef<'_>, out: &mut String, ctx: RCtx<'_>) {
    for child in el.children() {
        if let Some(t) = child.value().as_text() {
            let s: &str = t;
            push_inline_text(out, s);
        } else if let Some(sub) = ElementRef::wrap(child) {
            render_element(sub, out, ctx);
        }
    }
}

fn render_list_item(li: ElementRef<'_>, out: &mut String, ctx: RCtx<'_>, marker: &str) {
    let indent = "  ".repeat(ctx.list_depth);
    let mut inner = String::new();
    render_children(li, &mut inner, RCtx { base: ctx.base, list_depth: ctx.list_depth + 1 });
    let mut lines: Vec<&str> = inner.lines().collect();
    while lines.first().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.remove(0);
    }
    while lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.pop();
    }
    ensure_newlines(out, if ctx.list_depth == 0 { 2 } else { 1 });
    out.push_str(&indent);
    out.push_str(marker);
    if let Some((first, rest)) = lines.split_first() {
        out.push_str(first.trim());
        for line in rest {
            out.push('\n');
            if line.starts_with(' ') {
                out.push_str(line);
            } else {
                out.push_str(&indent);
                out.push_str(&" ".repeat(marker.len()));
                out.push_str(line);
            }
        }
    }
    out.push('\n');
}

fn collect_table_rows<'a>(el: ElementRef<'a>, rows: &mut Vec<ElementRef<'a>>) {
    for child in el.children() {
        if let Some(sub) = ElementRef::wrap(child) {
            if is_skipped(sub) {
                continue;
            }
            let tag = sub.value().name();
            if tag == "tr" {
                rows.push(sub);
            } else if tag != "table" {
                collect_table_rows(sub, rows);
            }
        }
    }
}

fn render_table(el: ElementRef<'_>) -> String {
    let mut trs = Vec::new();
    collect_table_rows(el, &mut trs);
    let mut rows: Vec<Vec<String>> = Vec::new();
    for tr in trs {
        let mut cells = Vec::new();
        for c in tr.child_elements() {
            let tag = c.value().name();
            if tag == "th" || tag == "td" {
                let txt = plain_text(c).replace('|', "\\|").replace('\n', " ");
                cells.push(txt.split_whitespace().collect::<Vec<_>>().join(" "));
            }
        }
        if !cells.is_empty() {
            rows.push(cells);
        }
    }
    if rows.is_empty() {
        return String::new();
    }
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(1).max(1);
    let mut out = String::new();
    for (i, row) in rows.iter().enumerate() {
        let mut padded = row.clone();
        while padded.len() < cols {
            padded.push(String::new());
        }
        out.push_str("| ");
        out.push_str(&padded.join(" | "));
        out.push_str(" |\n");
        if i == 0 {
            let sep: Vec<&str> = vec!["---"; cols];
            out.push_str("| ");
            out.push_str(&sep.join(" | "));
            out.push_str(" |\n");
        }
    }
    out
}

fn render_element(el: ElementRef<'_>, out: &mut String, ctx: RCtx<'_>) {
    if is_skipped(el) {
        return;
    }
    let tag = el.value().name();
    match tag {
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
            let level = tag[1..].parse::<usize>().unwrap_or(2).clamp(1, 6);
            let mut inner = String::new();
            render_children(el, &mut inner, ctx);
            let text = collapse_inline(&inner);
            if !text.is_empty() {
                ensure_newlines(out, 2);
                out.push_str(&"#".repeat(level));
                out.push(' ');
                out.push_str(&text);
                ensure_newlines(out, 2);
            }
        }
        "p" => {
            ensure_newlines(out, 2);
            render_children(el, out, ctx);
            ensure_newlines(out, 2);
        }
        "br" => {
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        "hr" => {
            ensure_newlines(out, 2);
            out.push_str("---");
            ensure_newlines(out, 2);
        }
        "pre" => {
            let mut raw = String::new();
            collect_raw_text(el, &mut raw);
            let code = raw
                .trim_matches(|c: char| c == '\n' || c == '\r')
                .lines()
                .map(|l| l.trim_end())
                .collect::<Vec<_>>()
                .join("\n");
            if code.trim().is_empty() {
                return;
            }
            let mut lang = String::new();
            for code_el in el.select(&sel("code")) {
                if let Some(class) = code_el.attr("class") {
                    for token in class.split_whitespace() {
                        if let Some(l) = token.strip_prefix("language-").or_else(|| token.strip_prefix("lang-")) {
                            lang = l.to_string();
                            break;
                        }
                    }
                }
                if !lang.is_empty() {
                    break;
                }
            }
            ensure_newlines(out, 2);
            out.push_str(&format!("```{lang}\n{code}\n```"));
            ensure_newlines(out, 2);
        }
        "code" => {
            let mut inner = String::new();
            render_children(el, &mut inner, ctx);
            let text = collapse_inline(&inner);
            if !text.is_empty() {
                if text.contains('`') {
                    out.push_str(&format!("`` {text} ``"));
                } else {
                    out.push_str(&format!("`{text}`"));
                }
            }
        }
        "ul" | "ol" => {
            let ordered = tag == "ol";
            let depth = ctx.list_depth;
            ensure_newlines(out, if depth == 0 { 2 } else { 1 });
            let mut idx = 0usize;
            for child in el.children() {
                if let Some(sub) = ElementRef::wrap(child)
                    && sub.value().name() == "li"
                    && !is_skipped(sub)
                {
                    idx += 1;
                    let marker = if ordered { format!("{idx}. ") } else { "- ".to_string() };
                    render_list_item(sub, out, RCtx { base: ctx.base, list_depth: depth }, &marker);
                }
            }
            ensure_newlines(out, 2);
        }
        "li" => {
            render_list_item(el, out, ctx, "- ");
        }
        "blockquote" => {
            let mut inner = String::new();
            render_children(el, &mut inner, ctx);
            let cleaned = clean_markdown(&inner);
            if !cleaned.is_empty() {
                ensure_newlines(out, 2);
                for (i, line) in cleaned.lines().enumerate() {
                    if i > 0 {
                        out.push('\n');
                    }
                    if line.is_empty() {
                        out.push('>');
                    } else {
                        out.push_str("> ");
                        out.push_str(line);
                    }
                }
                ensure_newlines(out, 2);
            }
        }
        "a" => {
            let mut inner = String::new();
            render_children(el, &mut inner, ctx);
            let text = collapse_inline(&inner);
            if text.is_empty() {
                return;
            }
            let href = el.attr("href").unwrap_or("").trim();
            let lower = href.to_ascii_lowercase();
            if href.is_empty() || href.starts_with('#') || lower.starts_with("javascript:") {
                out.push_str(&text);
            } else {
                let abs = resolve_url(ctx.base, href);
                out.push_str(&format!("[{text}]({abs})"));
            }
        }
        "img" => {
            let src = el
                .attr("data-src")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| el.attr("src").map(str::trim).filter(|s| !s.is_empty()));
            if let Some(s) = src {
                let abs = resolve_url(ctx.base, s);
                let alt = el.attr("alt").unwrap_or("");
                out.push_str(&format!("![{alt}]({abs})"));
            }
        }
        "table" => {
            let tbl = render_table(el);
            if !tbl.is_empty() {
                ensure_newlines(out, 2);
                out.push_str(tbl.trim_end());
                ensure_newlines(out, 2);
            }
        }
        "div" | "section" => {
            let idc = id_class_text(el);
            let has_keep = hits_any(&idc, KEEP_TOKENS);
            let has_clutter = hits_any(&idc, CLUTTER_TOKENS);
            if has_clutter && !has_keep && plain_text(el).chars().count() < 400 {
                return;
            }
            ensure_newlines(out, 1);
            render_children(el, out, ctx);
            ensure_newlines(out, 1);
        }
        _ => {
            render_children(el, out, ctx);
        }
    }
}

pub fn clean_markdown(input: &str) -> String {
    let lines: Vec<&str> = input.split('\n').map(|l| l.trim_end()).collect();
    let mut s = lines.join("\n");
    while s.contains("\n\n\n") {
        s = s.replace("\n\n\n", "\n\n");
    }
    s.trim().to_string()
}

pub fn looks_blocked_or_thin(title: &str, content: &str) -> bool {
    let trimmed = content.trim();
    let len = trimmed.chars().count();
    if len < 120 {
        return true;
    }
    let t = title.to_ascii_lowercase();
    let c = trimmed.to_ascii_lowercase();
    for marker in BLOCK_MARKERS {
        if t.contains(marker) {
            return true;
        }
        if len < 1200 && c.contains(marker) {
            return true;
        }
    }
    false
}

pub fn decode_entities(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&#x27;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_article_without_nav_footer_sidebar_scripts_or_hidden() {
        let article_body = format!(
            "<p>{}</p><p>{}</p>",
            "网络安全研究人员发现了一种新型的内存安全漏洞利用方式，攻击者可以通过精心构造的输入绕过现有的边界检查机制。".repeat(4),
            "Experts analyzed memory safety mitigations and exploit mitigations across modern operating systems."
        );
        let html = format!(
            r#"<html><head><title>安全研究文章</title><script>var secret_nav = "SCRIPT_NOISE";</script>
            <style>.x ( color: red; )</style></head><body>
            <nav>NAVIGATION_MENU_NOISE home products pricing</nav>
            <div class="sidebar">SIDEBAR_PROMO_BANNER</div>
            <div style="display: none">HIDDEN_TEXT_SECRET</div>
            <div style="display:none; visibility: hidden">HIDDEN_TWO_SECRET</div>
            <article>{article_body}</article>
            <footer>FOOTER_COPYRIGHT_NOISE all rights reserved</footer>
            </body></html>"#
        );
        let doc = extract_html(&html, "https://example.com/post/1");
        assert_eq!(doc.title, "安全研究文章");
        assert!(doc.markdown.contains("内存安全漏洞"), "{}", doc.markdown);
        for noise in [
            "NAVIGATION_MENU_NOISE",
            "SIDEBAR_PROMO_BANNER",
            "FOOTER_COPYRIGHT_NOISE",
            "SCRIPT_NOISE",
            "HIDDEN_TEXT_SECRET",
            "HIDDEN_TWO_SECRET",
        ] {
            assert!(!doc.markdown.contains(noise), "found {noise} in {}", doc.markdown);
        }
    }

    #[test]
    fn link_heavy_div_does_not_win_over_article() {
        let links = (0..20)
            .map(|i| format!("<p><a href=\"/link{i}\">这是第{i}个导航链接文本内容很长很长用来提高链接占比</a> 极短</p>"))
            .collect::<Vec<_>>()
            .join("");
        let article = format!(
            "<article><h1>深度分析标题</h1><p>{}</p><p>{}</p></article>",
            "这是真正的正文内容，详细阐述了系统架构设计的核心思想与关键权衡。".repeat(6),
            "详细讨论了缓存一致性协议、并发调度模型以及故障恢复机制。".repeat(6)
        );
        let html = format!("<html><body><div class=\"links-list\">{links}</div>{article}</body></html>");
        let doc = extract_html(&html, "https://example.com/");
        assert!(doc.markdown.contains("深度分析标题"), "{}", doc.markdown);
        assert!(!doc.markdown.contains("这是第5个导航链接"), "{}", doc.markdown);
    }

    #[test]
    fn renders_markdown_blocks_links_images_and_tables() {
        let html = r##"<html><head><title></title></head><body><article>
            <h1>示例文章标题</h1>
            <p>第一段包含 <strong>加粗</strong> 和 <code>let x = 1;</code> 行内代码。</p>
            <pre><code class="language-rust">fn main() {
    println!("hello");
}</code></pre>
            <ul><li>第一项<ul><li>子项</li></ul></li><li>第二项</li></ul>
            <ol><li>第一</li><li>第二</li></ol>
            <blockquote>引用第一行<br>引用第二行</blockquote>
            <p><a href="/docs/guide">阅读文档</a> <a href="#section">锚点链接</a> <a href="javascript:void(0)">脚本链接</a></p>
            <img data-src="/images/pic.png" src="fallback.jpg" alt="示意图">
            <table><tr><th>名称</th><th>数值</th></tr><tr><td>alpha</td><td>42</td></tr></table>
        </article></body></html>"##;
        let doc = extract_html(html, "https://example.com/blog/post");
        let md = &doc.markdown;
        assert_eq!(doc.title, "示例文章标题");
        assert!(md.contains("# 示例文章标题"), "{md}");
        assert!(md.contains("`let x = 1;`"), "{md}");
        assert!(md.contains("```rust\nfn main() {\n    println!(\"hello\");\n}\n```"), "{md}");
        assert!(md.contains("- 第一项") && md.contains("  - 子项"), "{md}");
        assert!(md.contains("1. 第一") && md.contains("2. 第二"), "{md}");
        assert!(md.contains("> 引用第一行") && md.contains("> 引用第二行"), "{md}");
        assert!(md.contains("[阅读文档](https://example.com/docs/guide)"), "{md}");
        assert!(md.contains("锚点链接") && !md.contains("](https://example.com/blog/post#section)"), "{md}");
        assert!(md.contains("脚本链接") && !md.contains("javascript:"), "{md}");
        assert!(md.contains("![示意图](https://example.com/images/pic.png)"), "{md}");
        assert!(md.contains("| 名称 | 数值 |") && md.contains("| --- | --- |") && md.contains("| alpha | 42 |"), "{md}");
    }

    #[test]
    fn blocked_and_thin_detection_cases() {
        assert!(looks_blocked_or_thin("Short", "太短了"));
        assert!(looks_blocked_or_thin("Just a moment...", &"a".repeat(2000)));
        assert!(looks_blocked_or_thin("Page", &format!("请完成 {} 验证", "captcha ".repeat(40))));
        assert!(!looks_blocked_or_thin("Real Article", &"正常文章内容".repeat(500)));
        assert!(looks_blocked_or_thin("Access Denied", &"normal ".repeat(500)));
    }

    #[test]
    fn metadata_og_title_author_and_published_time() {
        let body = "正文内容段落".repeat(80);
        let html = format!(
            r#"<html><head><title> </title><meta property="og:title" content="OG 标题">
            <meta name="author" content="张三"><meta property="article:published_time" content="2026-12-01T08:00:00Z">
            </head><body><div id="js_content"><p>{body}</p><p>第二段补充内容保证超过阈值。</p></div></body></html>"#
        );
        let doc = extract_html(&html, "https://mp.weixin.qq.com/s/abc");
        assert_eq!(doc.title, "OG 标题");
        assert_eq!(doc.author, "张三");
        assert_eq!(doc.published_at, "2026-12-01T08:00:00Z");
        assert!(doc.markdown.contains("正文内容段落"));
    }

    #[test]
    fn body_fallback_skips_small_clutter_divs() {
        let html = r#"<html><body>
            <div class="breadcrumb">首页 &gt; 栏目 &gt; 当前</div>
            <div>短文本片段没有足够内容获得八十分。</div>
        </body></html>"#;
        let doc = extract_html(html, "https://example.com/x");
        assert!(!doc.markdown.contains("首页"), "breadcrumb should be skipped: {}", doc.markdown);
        assert!(doc.markdown.contains("短文本片段"), "{}", doc.markdown);
    }
}
