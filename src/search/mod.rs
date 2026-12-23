//! Web search engine: candidate routing, circuit breaking, failover and merge.

pub mod health;
pub mod providers;
pub mod query;
pub mod rank;
pub mod tool;

#[cfg(test)]
mod tests;

pub use tool::WebSearchTool;

use crate::config::{Config, DEFAULT_SEARCH_TIMEOUT_MS};
use health::{CooldownInfo, HealthStore};
use providers::{
    FailureKind, ProviderCred, ProviderError, SearchProvider, SearchRequest, anysearch::AnySearchProvider,
    brave::BraveProvider, default_free_providers, exa::ExaProvider, known_provider_ids,
    parallel::ParallelProvider, searxng::SearxngProvider, tavily::TavilyProvider,
};
use query::{normalize_recency, parse_query};
use rank::{RankOptions, merge_hits, postprocess_hits, rank_hits};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    pub query: String,
    pub limit: usize,
    pub recency: Option<String>,
    pub domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub provider: Option<String>,
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub hits: Vec<providers::RawHit>,
    pub providers_used: Vec<String>,
    pub attempts: Vec<String>,
    pub warnings: Vec<String>,
    pub elapsed_ms: u64,
    pub mode: String,
}

struct EngineInner {
    providers: HashMap<&'static str, Arc<dyn SearchProvider>>,
    health: HealthStore,
    http: reqwest::Client,
}

pub struct SearchEngine {
    inner: Arc<EngineInner>,
}

impl Clone for SearchEngine {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl std::fmt::Debug for SearchEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchEngine")
            .field("providers", &self.inner.providers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Default for SearchEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn default_providers() -> HashMap<&'static str, Arc<dyn SearchProvider>> {
    let mut map: HashMap<&'static str, Arc<dyn SearchProvider>> = HashMap::new();
    let list: Vec<Arc<dyn SearchProvider>> = vec![
        Arc::new(TavilyProvider::new()),
        Arc::new(BraveProvider::new()),
        Arc::new(ExaProvider::new()),
        Arc::new(ParallelProvider::new()),
        Arc::new(SearxngProvider::new()),
        Arc::new(AnySearchProvider::new()),
    ];
    for p in list {
        map.insert(p.id(), p);
    }
    map
}

fn non_blank(s: &str) -> bool {
    !s.trim().is_empty()
}

fn env_api_key(id: &str) -> Option<String> {
    let names: &[&str] = match id {
        "tavily" => &["TAVILY_API_KEY"],
        "brave" => &["BRAVE_API_KEY", "BRAVE_SEARCH_API_KEY"],
        "exa" => &["EXA_API_KEY"],
        "parallel" => &["PARALLEL_API_KEY"],
        "anysearch" => &["ANYSEARCH_API_KEY"],
        _ => &[],
    };
    for n in names {
        if let Ok(v) = std::env::var(n) {
            if non_blank(&v) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn env_key_hint(id: &str) -> &'static str {
    match id {
        "tavily" => "TAVILY_API_KEY",
        "brave" => "BRAVE_API_KEY (or BRAVE_SEARCH_API_KEY)",
        "exa" => "EXA_API_KEY",
        "parallel" => "PARALLEL_API_KEY",
        "anysearch" => "ANYSEARCH_API_KEY",
        "searxng" => "SEARXNG_URL",
        _ => "API_KEY",
    }
}

fn api_key_for(cfg: &Config, id: &str) -> Option<String> {
    if let Some(k) = cfg
        .search_providers
        .get(id)
        .and_then(|p| p.api_key.as_deref())
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        return Some(k.to_string());
    }
    env_api_key(id)
}

fn base_url_for(cfg: &Config, id: &str) -> Option<String> {
    if let Some(u) = cfg
        .search_providers
        .get(id)
        .and_then(|p| p.base_url.as_deref())
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        return Some(u.to_string());
    }
    if id == "searxng" {
        if let Ok(u) = std::env::var("SEARXNG_URL") {
            if non_blank(&u) {
                return Some(u.trim().to_string());
            }
        }
    }
    None
}

fn is_disabled(cfg: &Config, id: &str) -> bool {
    if cfg.search_disabled.iter().any(|d| d.trim().eq_ignore_ascii_case(id)) {
        return true;
    }
    cfg.search_providers.get(id).map(|p| !p.enabled).unwrap_or(false)
}

fn has_credential(cfg: &Config, id: &str) -> bool {
    match id {
        "tavily" | "brave" => api_key_for(cfg, id).is_some(),
        "searxng" => base_url_for(cfg, id).is_some(),
        _ => api_key_for(cfg, id).is_some(),
    }
}

fn has_nonfree_credential(cfg: &Config, id: &str) -> bool {
    match id {
        "tavily" | "brave" => api_key_for(cfg, id).is_some(),
        "searxng" => base_url_for(cfg, id).is_some(),
        _ => true,
    }
}

enum CallOutcome {
    NonEmpty(Vec<providers::RawHit>),
    Empty,
    Failed,
}

struct OneResult {
    id: String,
    outcome: CallOutcome,
    attempt: String,
    warnings: Vec<String>,
}

fn lock_vec<'a>(m: &'a Mutex<Vec<String>>) -> std::sync::MutexGuard<'a, Vec<String>> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl SearchEngine {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .user_agent(providers::BROWSER_UA)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let health = HealthStore::new(crate::config::oxsy_home_dir().map(|p| p.join("search_health.json")));
        Self::with_http_client(http, health)
    }

    pub fn with_http_client(client: reqwest::Client, health: health::HealthStore) -> Self {
        Self { inner: Arc::new(EngineInner { providers: default_providers(), health, http: client }) }
    }

    pub fn health(&self) -> &health::HealthStore {
        &self.inner.health
    }

    pub fn candidate_chain(&self, cfg: &Config) -> Result<Vec<String>, String> {
        let known = known_provider_ids();
        let usable = |id: &str| -> bool {
            !is_disabled(cfg, id)
                && (self.is_free_capable(id) || has_nonfree_credential(cfg, id))
        };

        let mut out: Vec<String> = Vec::new();
        if !cfg.search_priority.is_empty() {
            for item in &cfg.search_priority {
                let id = item.trim().to_ascii_lowercase();
                if !known.contains(&id.as_str()) || out.contains(&id) {
                    continue;
                }
                if usable(&id) {
                    out.push(id);
                }
            }
            return Ok(out);
        }

        for id in ["tavily", "brave", "exa", "parallel", "searxng", "anysearch"] {
            if !out.iter().any(|x| x == id) && !is_disabled(cfg, id) && has_credential(cfg, id) {
                out.push(id.to_string());
            }
        }

        let keyless_added = out.len();
        if keyless_added == 0 || cfg.search_allow_free_fallback {
            for id in default_free_providers() {
                if !out.contains(&id) && !is_disabled(cfg, &id) {
                    out.push(id);
                }
            }
        }
        Ok(out)
    }

    fn is_free_capable(&self, id: &str) -> bool {
        self.inner.providers.get(id).map(|p| p.supports_free()).unwrap_or(false)
    }

    fn explicit_candidates(&self, cfg: &Config, raw: &str) -> Result<Vec<String>, String> {
        let known = known_provider_ids();
        let mut list: Vec<String> = Vec::new();
        for part in raw.split(',') {
            let id = part.trim().to_ascii_lowercase();
            if id.is_empty() {
                continue;
            }
            if !known.contains(&id.as_str()) {
                return Err(format!(
                    "unknown search provider '{id}' (available: {})",
                    known.join(", ")
                ));
            }
            if is_disabled(cfg, &id) {
                return Err(format!("search provider '{id}' is disabled by configuration"));
            }
            if !self.is_free_capable(&id) && !has_nonfree_credential(cfg, &id) {
                if id == "searxng" {
                    return Err(
                        "searxng requires base_url (set SEARXNG_URL or search.providers.searxng.base_url)"
                            .to_string(),
                    );
                }
                return Err(format!(
                    "{id} requires an API key (set {} or search.providers.{id}.api_key)",
                    env_key_hint(&id)
                ));
            }
            if !list.contains(&id) {
                list.push(id);
            }
        }
        Ok(list)
    }

    fn reorder_by_health(&self, candidates: Vec<String>, explicit_single: bool, warnings: &mut Vec<String>) -> Vec<String> {
        if candidates.is_empty() {
            return candidates;
        }
        let cooling: Vec<(&String, CooldownInfo)> = candidates
            .iter()
            .filter_map(|id| self.inner.health.cooldown(id).map(|ci| (id, ci)))
            .collect();

        if explicit_single && cooling.len() == 1 {
            let (id, ci) = &cooling[0];
            warnings.push(format!("{id} in cooldown ({}), trying anyway", ci.reason));
            return candidates;
        }
        if cooling.len() == candidates.len() {
            warnings.push("all candidate providers are cooling down; probing anyway".to_string());
            return candidates;
        }
        if cooling.is_empty() {
            return candidates;
        }

        let mut healthy = Vec::new();
        let mut cool = Vec::new();
        for id in candidates {
            if self.inner.health.cooldown(&id).is_some() {
                cool.push(id);
            } else {
                healthy.push(id);
            }
        }
        healthy.extend(cool);
        healthy
    }

    async fn call_one(
        &self,
        cfg: &Config,
        id: &str,
        req: &SearchRequest,
        rank_opts: &RankOptions,
    ) -> OneResult {
        let Some(prov) = self.inner.providers.get(id).cloned() else {
            return OneResult {
                id: id.to_string(),
                outcome: CallOutcome::Failed,
                attempt: format!("{id}: error (provider not registered)"),
                warnings: Vec::new(),
            };
        };

        let keyed = if !prov.supports_free() {
            true
        } else if id == "anysearch" {
            false
        } else {
            api_key_for(cfg, id).is_some()
        };
        let cred = ProviderCred {
            api_key: api_key_for(cfg, id),
            base_url: base_url_for(cfg, id),
            keyed,
        };
        let timeout_dur = if keyed { Duration::from_secs(12) } else { Duration::from_secs(8) };

        let call_result = tokio::time::timeout(
            timeout_dur,
            prov.search(req, &cred, &self.inner.http),
        )
        .await;

        match call_result {
            Ok(Ok(hits)) => {
                let raw_count = hits.len();
                let cleaned = postprocess_hits(hits, rank_opts);
                if !rank_opts.domains.is_empty()
                    && raw_count >= 3
                    && (cleaned.len() as f32 / raw_count as f32) < 0.3
                {
                    return OneResult {
                        id: id.to_string(),
                        outcome: CallOutcome::Empty,
                        attempt: format!("{id}: ok ({raw_count} results, domain filter ignored)"),
                        warnings: vec![format!(
                            "{id} ignored domain filter (matched {}/{raw_count})",
                            cleaned.len()
                        )],
                    };
                }
                self.inner.health.record_success(id);
                if cleaned.is_empty() {
                    OneResult {
                        id: id.to_string(),
                        outcome: CallOutcome::Empty,
                        attempt: format!("{id}: ok (0 results)"),
                        warnings: Vec::new(),
                    }
                } else {
                    let n = cleaned.len();
                    let ranked = rank_hits(cleaned, rank_opts);
                    OneResult {
                        id: id.to_string(),
                        outcome: CallOutcome::NonEmpty(ranked),
                        attempt: format!("{id}: ok ({n} results)"),
                        warnings: Vec::new(),
                    }
                }
            }
            Ok(Err(err)) => self.record_call_error(id, err, keyed),
            Err(_) => {
                let err = ProviderError {
                    kind: FailureKind::Timeout,
                    status: None,
                    message: format!("timed out after {}s", timeout_dur.as_secs()),
                    retry_after_ms: None,
                };
                self.record_call_error(id, err, keyed)
            }
        }
    }

    fn record_call_error(&self, id: &str, err: ProviderError, keyed: bool) -> OneResult {
        self.inner
            .health
            .record_failure(id, err.kind, &err.message, !keyed, err.retry_after_ms);
        let mut warnings = Vec::new();
        if err.kind == FailureKind::Auth {
            warnings.push(format!("{id} auth failed (check API key)"));
        }
        OneResult {
            id: id.to_string(),
            outcome: CallOutcome::Failed,
            attempt: format!("{id}: error ({})", err.message),
            warnings,
        }
    }

    fn record_attempts(attempts: &Mutex<Vec<String>>, warnings: &Mutex<Vec<String>>, results: &[OneResult]) {
        {
            let mut a = lock_vec(attempts);
            for r in results {
                a.push(r.attempt.clone());
            }
        }
        {
            let mut w = lock_vec(warnings);
            for r in results {
                for msg in &r.warnings {
                    w.push(msg.clone());
                }
            }
        }
    }

    pub async fn search(&self, cfg: &Config, opts: SearchOptions) -> Result<SearchResponse, String> {
        let started = Instant::now();
        let parsed = parse_query(&opts.query, &opts.domains, &opts.exclude_domains);
        let limit = if opts.limit == 0 { 10 } else { opts.limit.clamp(1, 30) };

        let recency = match opts.recency.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(r) => Some(
                normalize_recency(r)
                    .ok_or_else(|| format!("invalid recency '{r}' (expected day, week, month, or year)"))?
                    .to_string(),
            ),
            None => None,
        };

        let mode = match opts.mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(m) => {
                let ml = m.to_ascii_lowercase();
                if ml != "failover" && ml != "merge" {
                    return Err(format!("invalid mode '{m}' (expected failover or merge)"));
                }
                ml
            }
            None => match cfg.search_mode.trim().to_ascii_lowercase().as_str() {
                "merge" => "merge".to_string(),
                _ => "failover".to_string(),
            },
        };

        let mut explicit_single = false;
        let candidates = match opts.provider.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto")) {
            Some(raw) => {
                let list = self.explicit_candidates(cfg, raw)?;
                explicit_single = list.len() == 1;
                list
            }
            None => self.candidate_chain(cfg)?,
        };

        if candidates.is_empty() {
            return Err(
                "no search providers available (check search_priority, search_disabled, or provider API keys)"
                    .to_string(),
            );
        }

        let search_req = SearchRequest {
            query: parsed.keywords.clone(),
            raw_query: opts.query.clone(),
            limit,
            recency: recency.clone(),
            domains: parsed.domains.clone(),
            exclude_domains: parsed.exclude_domains.clone(),
            path_filters: parsed.path_filters.clone(),
            exclude_path_filters: parsed.exclude_path_filters.clone(),
        };
        let rank_opts = RankOptions {
            query: opts.query.clone(),
            recency: recency.clone(),
            domains: parsed.domains.clone(),
            exclude_domains: parsed.exclude_domains.clone(),
            path_filters: parsed.path_filters.clone(),
            exclude_path_filters: parsed.exclude_path_filters.clone(),
            use_default_demotions: cfg.search_use_default_demotions,
            demote_hosts: cfg.search_demote_hosts.clone(),
            prefer_hosts: cfg.search_prefer_hosts.clone(),
            now_unix_secs: rank::now_unix_secs(),
        };

        let mut pre_warnings = Vec::new();
        let ordered = self.reorder_by_health(candidates, explicit_single, &mut pre_warnings);
        let shared_attempts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let shared_warnings: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(pre_warnings));

        let attempts_ref = Arc::clone(&shared_attempts);
        let warnings_shared: Arc<Mutex<Vec<String>>> = shared_warnings;

        let exec = self.execute(
            cfg,
            &ordered,
            &mode,
            limit,
            &search_req,
            &rank_opts,
            Arc::clone(&attempts_ref),
            Arc::clone(&warnings_shared),
        );

        let result = match tokio::time::timeout(Duration::from_millis(DEFAULT_SEARCH_TIMEOUT_MS), exec).await {
            Ok(r) => r,
            Err(_) => {
                let done = lock_vec(&attempts_ref).join("; ");
                Err(format!("search timed out after 20s (attempts: {done})"))
            }
        };

        let elapsed_ms = started.elapsed().as_millis() as u64;
        let attempts = lock_vec(&attempts_ref).clone();
        let mut warnings = lock_vec(&warnings_shared).clone();
        if warnings.len() > 20 {
            warnings.truncate(20);
        }

        result.map(|(hits, providers_used)| SearchResponse {
            hits,
            providers_used,
            attempts,
            warnings,
            elapsed_ms,
            mode,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute(
        &self,
        cfg: &Config,
        ordered: &[String],
        mode: &str,
        limit: usize,
        search_req: &SearchRequest,
        rank_opts: &RankOptions,
        attempts: Arc<Mutex<Vec<String>>>,
        warnings: Arc<Mutex<Vec<String>>>,
    ) -> Result<(Vec<providers::RawHit>, Vec<String>), String> {
        if mode == "failover" {
            return self
                .run_failover(cfg, ordered, limit, search_req, rank_opts, &attempts, &warnings)
                .await;
        }

        // Merge mode: run first merge_sources.max(2) candidates concurrently.
        let n = cfg.search_merge_sources.max(2).min(ordered.len());
        let head = &ordered[..n];
        let results = futures_util::future::join_all(
            head.iter().map(|id| self.call_one(cfg, id, search_req, rank_opts)),
        )
        .await;
        Self::record_attempts(&attempts, &warnings, &results);

        let mut batches: Vec<Vec<providers::RawHit>> = Vec::new();
        let mut providers_used: Vec<String> = Vec::new();
        let mut any_empty_ok = false;
        for r in results {
            match r.outcome {
                CallOutcome::NonEmpty(h) => {
                    if !providers_used.contains(&r.id) {
                        providers_used.push(r.id.clone());
                    }
                    batches.push(h);
                }
                CallOutcome::Empty => any_empty_ok = true,
                CallOutcome::Failed => {}
            }
        }

        if !batches.is_empty() {
            let merged = merge_hits(batches);
            let ranked = rank_hits(merged, rank_opts);
            let hits: Vec<_> = ranked.into_iter().take(limit.max(10)).collect();
            return Ok((hits, providers_used));
        }

        // All head candidates came back empty or failed: try remaining candidates sequentially.
        if ordered.len() > n {
            let (rem_hits, rem_providers, rem_empty_ok, any_ok) = self
                .failover_into(cfg, &ordered[n..], limit, search_req, rank_opts, &attempts, &warnings)
                .await;
            if !rem_hits.is_empty() {
                return Ok((rem_hits, rem_providers));
            }
            any_empty_ok = any_empty_ok || rem_empty_ok || any_ok;
        }

        if any_empty_ok {
            return Ok((Vec::new(), providers_used));
        }
        let done = lock_vec(&attempts).join("; ");
        Err(format!("all search providers failed: {done}"))
    }

    async fn run_failover(
        &self,
        cfg: &Config,
        ordered: &[String],
        limit: usize,
        search_req: &SearchRequest,
        rank_opts: &RankOptions,
        attempts: &Mutex<Vec<String>>,
        warnings: &Mutex<Vec<String>>,
    ) -> Result<(Vec<providers::RawHit>, Vec<String>), String> {
        let (hits, providers_used, any_empty_ok, _any_ok) = self
            .failover_into(cfg, ordered, limit, search_req, rank_opts, attempts, warnings)
            .await;
        if !hits.is_empty() {
            return Ok((hits, providers_used));
        }
        if any_empty_ok {
            return Ok((Vec::new(), providers_used));
        }
        let done = lock_vec(attempts).join("; ");
        Err(format!("all search providers failed: {done}"))
    }

    async fn failover_into(
        &self,
        cfg: &Config,
        ordered: &[String],
        limit: usize,
        search_req: &SearchRequest,
        rank_opts: &RankOptions,
        attempts: &Mutex<Vec<String>>,
        warnings: &Mutex<Vec<String>>,
    ) -> (Vec<providers::RawHit>, Vec<String>, bool, bool) {
        let mut any_empty_ok = false;
        let mut empty_providers: Vec<String> = Vec::new();
        let mut any_ok = false;
        for id in ordered {
            let r = self.call_one(cfg, id, search_req, rank_opts).await;
            Self::record_attempts(attempts, warnings, std::slice::from_ref(&r));
            match r.outcome {
                CallOutcome::NonEmpty(h) => {
                    let capped: Vec<_> = h.into_iter().take(limit).collect();
                    return (capped, vec![id.clone()], any_empty_ok, true);
                }
                CallOutcome::Empty => {
                    any_empty_ok = true;
                    any_ok = true;
                    if !empty_providers.contains(&r.id) {
                        empty_providers.push(r.id.clone());
                    }
                }
                CallOutcome::Failed => {}
            }
        }
        (Vec::new(), empty_providers, any_empty_ok, any_ok)
    }
}
