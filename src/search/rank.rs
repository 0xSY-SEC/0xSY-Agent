//! Hit post-processing, RRF consensus merge and tiered stable ranking.

use crate::search::providers::RawHit;
use crate::search::query::{
    PathFilter, extract_date, matches_domain, matches_host_path, normalize_url_for_dedup,
    recency_days, unwrap_redirect_url,
};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

pub const DEFAULT_DEMOTE_HOSTS: &[&str] = &[
    "csdn.net",
    "jb51.net",
    "codenong.com",
    "iter01.com",
    "programmersought.com",
    "codeleading.com",
    "developpaper.com",
    "twblogs.net",
];

#[derive(Debug, Clone)]
pub struct RankOptions {
    pub query: String,
    pub recency: Option<String>,
    pub domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub path_filters: Vec<PathFilter>,
    pub exclude_path_filters: Vec<PathFilter>,
    pub use_default_demotions: bool,
    pub demote_hosts: Vec<String>,
    pub prefer_hosts: Vec<String>,
    pub now_unix_secs: i64,
}

pub(crate) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Convert Unix seconds to `YYYY-MM-DD` using Howard Hinnant's civil_from_days algorithm.
pub fn unix_secs_to_date(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

const SHELL_MARKERS: &[&str] = &[
    "loading",
    "just a moment",
    "please wait",
    "redirecting",
    "attention required cloudflare",
    "attention required! | cloudflare",
    "checking your browser before accessing",
    "enable javascript and cookies to continue",
    "请稍候",
    "加载中",
    "正在加载",
    "verify you are human",
];

pub fn looks_like_shell_text(text: &str) -> bool {
    let norm = text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    if norm.is_empty() || norm.chars().count() > 60 {
        return false;
    }
    SHELL_MARKERS.iter().any(|m| norm.contains(m))
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn postprocess_hits(hits: Vec<RawHit>, opts: &RankOptions) -> Vec<RawHit> {
    let mut out = Vec::with_capacity(hits.len());
    let mut seen: HashSet<String> = HashSet::new();

    for mut hit in hits {
        let unwrapped = unwrap_redirect_url(&hit.url);
        let Ok(u) = Url::parse(&unwrapped) else { continue };
        if u.scheme() != "http" && u.scheme() != "https" {
            continue;
        }
        let Some(host) = u.host_str().filter(|h| !h.is_empty()).map(str::to_string) else {
            continue;
        };
        if opts.exclude_domains.iter().any(|d| matches_domain(&host, d)) {
            continue;
        }
        if opts.exclude_path_filters.iter().any(|pf| matches_host_path(&unwrapped, pf)) {
            continue;
        }
        if !opts.domains.is_empty() && !opts.domains.iter().any(|d| matches_domain(&host, d)) {
            continue;
        }
        if !opts.path_filters.is_empty() && !opts.path_filters.iter().any(|pf| matches_host_path(&unwrapped, pf)) {
            continue;
        }

        let dedup_key = normalize_url_for_dedup(&unwrapped);
        if !seen.insert(dedup_key) {
            continue;
        }

        hit.url = unwrapped;
        hit.title = collapse_ws(&hit.title);
        hit.snippet = collapse_ws(&hit.snippet);
        hit.published_at = hit.published_at.trim().to_string();
        if hit.title.is_empty() {
            hit.title = hit.url.clone();
        }
        out.push(hit);
    }
    out
}

struct MergedEntry {
    hit: RawHit,
    rrf: f64,
    first_seen: usize,
}

fn merge_snippet(cur: &str, cand: &str) -> String {
    if cand.trim().is_empty() {
        return cur.to_string();
    }
    if cur.trim().is_empty() {
        return cand.to_string();
    }
    let cur_shell = looks_like_shell_text(cur);
    let cand_shell = looks_like_shell_text(cand);
    if (!cand_shell && cur_shell)
        || (cand_shell == cur_shell && cand.chars().count() > cur.chars().count())
    {
        cand.to_string()
    } else {
        cur.to_string()
    }
}

pub fn merge_hits(batches: Vec<Vec<RawHit>>) -> Vec<RawHit> {
    let mut map: HashMap<String, MergedEntry> = HashMap::new();
    let mut counter = 0usize;

    for batch in batches {
        // Deduplicate within a single batch so each source contributes at most one vote per URL.
        let mut batch_seen: HashSet<String> = HashSet::new();
        let mut rank_idx = 0usize;
        for mut hit in batch {
            let key = normalize_url_for_dedup(&hit.url);
            if !batch_seen.insert(key.clone()) {
                continue;
            }
            let r = rank_idx;
            rank_idx += 1;

            let mut sources = Vec::new();
            for s in hit.sources.drain(..) {
                if !s.is_empty() && !sources.contains(&s) {
                    sources.push(s);
                }
            }
            hit.sources = sources;

            let rrf_add = 1.0 / (r as f64 + 6.0);
            match map.get_mut(&key) {
                Some(existing) => {
                    // Reciprocal rank fusion plus cross-source consensus bonus (+0.15 per repeat appearance).
                    existing.rrf += rrf_add + 0.15;
                    for s in &hit.sources {
                        if !existing.hit.sources.contains(s) {
                            existing.hit.sources.push(s.clone());
                        }
                    }
                    existing.hit.snippet = merge_snippet(&existing.hit.snippet, &hit.snippet);
                    if existing.hit.published_at.trim().is_empty() && !hit.published_at.trim().is_empty() {
                        existing.hit.published_at = hit.published_at;
                    }
                    if existing.hit.title.trim().is_empty() && !hit.title.trim().is_empty() {
                        existing.hit.title = hit.title;
                    }
                }
                None => {
                    map.insert(key, MergedEntry { hit, rrf: rrf_add, first_seen: counter });
                    counter += 1;
                }
            }
        }
    }

    let mut all: Vec<MergedEntry> = map.into_values().collect();
    all.sort_by(|a, b| {
        b.hit
            .sources
            .len()
            .cmp(&a.hit.sources.len())
            .then_with(|| b.rrf.partial_cmp(&a.rrf).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| a.first_seen.cmp(&b.first_seen))
    });
    all.into_iter().map(|e| e.hit).collect()
}

pub fn rank_hits(hits: Vec<RawHit>, opts: &RankOptions) -> Vec<RawHit> {
    let cutoff = opts
        .recency
        .as_deref()
        .and_then(recency_days)
        .map(|d| unix_secs_to_date(opts.now_unix_secs - d * 86_400));

    let mut demote_hosts: Vec<String> = Vec::new();
    if opts.use_default_demotions {
        for h in DEFAULT_DEMOTE_HOSTS {
            demote_hosts.push((*h).to_string());
        }
    }
    for h in &opts.demote_hosts {
        demote_hosts.push(h.clone());
    }

    let query_mentions_llms = opts.query.to_ascii_lowercase().contains("llms");

    let tier_of = |hit: &RawHit| -> i32 {
        let (host, path) = match Url::parse(&hit.url) {
            Ok(u) => (u.host_str().unwrap_or("").to_string(), u.path().to_string()),
            Err(_) => (String::new(), String::new()),
        };
        let targeted = !host.is_empty() && opts.domains.iter().any(|d| matches_domain(&host, d));
        let preferred = !host.is_empty() && opts.prefer_hosts.iter().any(|p| matches_domain(&host, p));

        let mut tier: i32 = match &cutoff {
            Some(c) => match extract_date(&hit.published_at) {
                Some(d) if &d >= c => 0,
                Some(_) => 10,
                None => 1,
            },
            None => 0,
        };

        let demoted = !host.is_empty()
            && !targeted
            && !preferred
            && demote_hosts.iter().any(|d| matches_domain(&host, d));
        if demoted {
            tier += 1;
        }
        if preferred {
            tier -= 1;
        }
        if !query_mentions_llms
            && !targeted
            && (path.ends_with("/llms.txt")
                || path.ends_with("/llms-full.txt")
                || path.ends_with("/llms-small.txt"))
        {
            tier += 2;
        }

        if looks_like_shell_text(&hit.title) {
            tier += 2;
        } else if looks_like_shell_text(&hit.snippet) {
            tier += 1;
        }
        tier
    };

    let mut decorated: Vec<(i32, RawHit)> = hits.into_iter().map(|h| (tier_of(&h), h)).collect();
    decorated.sort_by_key(|(t, _)| *t);
    decorated.into_iter().map(|(_, h)| h).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(title: &str, url: &str, snippet: &str, date: &str, sources: &[&str]) -> RawHit {
        RawHit {
            title: title.into(),
            url: url.into(),
            snippet: snippet.into(),
            published_at: date.into(),
            sources: sources.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn base_opts() -> RankOptions {
        RankOptions {
            query: "rust".into(),
            recency: None,
            domains: vec![],
            exclude_domains: vec![],
            path_filters: vec![],
            exclude_path_filters: vec![],
            use_default_demotions: true,
            demote_hosts: vec![],
            prefer_hosts: vec![],
            now_unix_secs: 1_704_067_200, // 2024-01-01 UTC
        }
    }

    #[test]
    fn unix_date_conversion() {
        assert_eq!(unix_secs_to_date(0), "1970-01-01");
        assert_eq!(unix_secs_to_date(1_704_067_200), "2024-01-01");
        assert_eq!(unix_secs_to_date(1_708_156_800), "2024-02-17");
        assert_eq!(unix_secs_to_date(-86_400), "1969-12-31");
    }

    #[test]
    fn postprocess_filters_and_unwraps_and_dedups() {
        let mut opts = base_opts();
        opts.domains = vec!["example.com".into()];
        opts.exclude_path_filters = vec![PathFilter { host: "example.com".into(), path_prefix: "/private".into() }];
        let hits = vec![
            hit(" A  B ", "https://www.google.com/goto?url=https%3A%2F%2Fexample.com%2Fp%3Futm_source%3Dx", "s", "", &["parallel"]),
            hit("dup", "https://example.com/p", "s2", "", &["exa"]),
            hit("bad", "javascript:alert(1)", "s", "", &["exa"]),
            hit("other", "https://other.com/1", "s", "", &["exa"]),
            hit("priv", "https://example.com/private/x", "s", "", &["exa"]),
        ];
        let out = postprocess_hits(hits, &opts);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].title, "A B");
        assert_eq!(out[0].url, "https://example.com/p?utm_source=x");
    }

    #[test]
    fn merge_prefers_cross_source_consensus_and_longer_snippet() {
        let b1 = vec![
            hit("Only A", "https://a.com/1", "short", "", &["p"]),
            hit("Both", "https://b.com/2?utm_source=x", "short", "2024-01-01", &["p"]),
        ];
        let b2 = vec![
            hit("Both", "https://www.b.com/2", "a much longer and richer snippet about the topic", "", &["exa"]),
            hit("Only B", "https://c.com/3", "c", "", &["exa"]),
        ];
        let merged = merge_hits(vec![b1, b2]);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].title, "Both");
        assert_eq!(merged[0].sources, vec!["p".to_string(), "exa".to_string()]);
        assert_eq!(merged[0].snippet, "a much longer and richer snippet about the topic");
        assert_eq!(merged[0].published_at, "2024-01-01");
    }

    #[test]
    fn rank_demotes_content_farms_unless_targeted_or_preferred() {
        let hits = vec![
            hit("good", "https://rust-lang.org/", "s", "", &["p"]),
            hit("csdn", "https://blog.csdn.net/a/1", "s", "", &["p"]),
        ];
        let ranked = rank_hits(hits.clone(), &base_opts());
        assert_eq!(ranked[0].title, "good");

        let mut targeted = base_opts();
        targeted.domains = vec!["csdn.net".into()];
        let hits2 = vec![
            hit("csdn", "https://blog.csdn.net/a/1", "s", "", &["p"]),
            hit("blog", "https://blog.rust-lang.org/1", "s", "", &["p"]),
        ];
        assert_eq!(rank_hits(hits2.clone(), &base_opts())[0].title, "blog", "untargeted csdn demoted");
        let r2 = rank_hits(hits2, &targeted);
        assert_eq!(r2[0].title, "csdn", "targeted csdn not demoted; stable order keeps csdn first");

        let mut pref = base_opts();
        pref.prefer_hosts = vec!["csdn.net".into()];
        let r3 = rank_hits(hits, &pref);
        assert_eq!(r3[0].title, "csdn");
    }

    #[test]
    fn recency_buckets_order() {
        let mut opts = base_opts();
        opts.recency = Some("week".into());
        // now = 2024-01-01, cutoff = 2023-12-25.
        let hits = vec![
            hit("old", "https://a.com/old", "s", "2023-12-22", &["p"]), // 10 days ago
            hit("fresh", "https://a.com/fresh", "s", "2023-12-30", &["p"]),
            hit("nodate", "https://a.com/nd", "s", "", &["p"]),
        ];
        let ranked = rank_hits(hits, &opts);
        let titles: Vec<&str> = ranked.iter().map(|h| h.title.as_str()).collect();
        assert_eq!(titles, vec!["fresh", "nodate", "old"]);
    }

    #[test]
    fn shell_titles_and_llms_txt_sink() {
        let mut opts = base_opts();
        opts.query = "deepseek docs".into();
        let hits = vec![
            hit("Just a moment...", "https://a.com/cf", "Checking...", "", &["p"]),
            hit("llms", "https://a.com/llms.txt", "docs", "", &["p"]),
            hit("real", "https://a.com/docs", "useful content", "", &["p"]),
            hit("shell snippet", "https://a.com/2", "Please wait", "", &["p"]),
        ];
        let ranked = rank_hits(hits.clone(), &opts);
        let titles: Vec<&str> = ranked.iter().map(|h| h.title.as_str()).collect();
        assert_eq!(titles, vec!["real", "shell snippet", "Just a moment...", "llms"]);

        opts.query = "llms.txt specification".into();
        let hits2 = vec![
            hit("llms", "https://a.com/llms.txt", "docs", "", &["p"]),
            hit("real", "https://a.com/docs", "useful content", "", &["p"]),
        ];
        let r2 = rank_hits(hits2, &opts);
        assert_eq!(r2[0].title, "llms", "llms.txt should not be demoted when query mentions llms");
    }
}
