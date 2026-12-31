//! Web page fetching engine (`web_fetch`): site parsers -> cache -> local HTTP ->
//! remote reader -> session browser rendering, with BM25 / offset slicing (spec §4.3.6, §5.1).

pub mod browser_pool;
pub mod cache;
pub mod extract;
pub mod http;
pub mod objective;
pub mod sites;
pub mod tool;
pub use tool::WebFetchTool;

#[cfg(test)]
mod tests;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cache::{CachedPage, PageCache};
use crate::browser::policy::{BrowserPolicyConfig, check_url_policy_async};
use crate::scope::ScopePolicy;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use url::{Host, Url};

use crate::tools::contract::{ToolContext, ToolImage};
use crate::traffic::TrafficStore;

const MAX_IMAGE_BYTES: usize = 3 * 1024 * 1024;

pub const BROWSER_THIN_GUIDANCE: &str = "[Browser rendering returned thin/blocked content — the page likely requires login or human verification (CAPTCHA/Cloudflare). The page is open in the session browser. Options: 1) use the browser tool to interact with it; 2) ask the user to open the \"浏览器画面\" panel in the web UI, click \"接管浏览器\" to complete login/verification, then retry web_fetch.]";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UseBrowserMode {
    Auto,
    Never,
    Always,
}

#[derive(Debug, Clone)]
pub struct FetchOptions {
    pub url: String,
    pub objective: Option<String>,
    pub max_chars: usize,
    pub offset: usize,
    pub raw: bool,
    pub include_images: bool,
    pub use_browser: UseBrowserMode,
    /// Project scope hard gate applied to the initial URL, every redirect hop and any image
    /// URLs. `None` (and no scope on `tool_ctx`) disables the extra check.
    pub scope: Option<Arc<ScopePolicy>>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            url: String::new(),
            objective: None,
            max_chars: 12_000,
            offset: 0,
            raw: false,
            include_images: false,
            use_browser: UseBrowserMode::Auto,
            scope: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FetchOutput {
    pub text: String,
    pub images: Vec<ToolImage>,
    pub title: String,
    pub final_url: String,
    pub source: String,
    pub from_cache: bool,
    pub warnings: Vec<String>,
}

/// Whether `ip` is loopback / private / link-local / CGNAT / documentation / reserved /
/// multicast — i.e. not a publicly routable internet address. IPv4-mapped IPv6 addresses are
/// canonicalized so `::ffff:127.0.0.1` is caught like `127.0.0.1`.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    let canon: IpAddr = match ip {
        IpAddr::V6(v6) => v6.to_canonical(),
        other => other,
    };
    match canon {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT (incl. Alibaba metadata)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
                || o[0] >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link local fe80::/10
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation 2001:db8::/32
                || (seg[0] == 0x0064 && seg[1] == 0xff9b) // 64:ff9b::/96 NAT64 (well-known prefix)
        }
    }
}

/// Local / private hostname suffix check (after lowercasing and stripping a trailing dot).
fn is_private_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h.is_empty()
        || h == "localhost"
        || h == "localhost.localdomain"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".lan")
        || h.ends_with(".home.arpa")
        || h.ends_with(".localdomain")
}

/// Privacy / SSRF guard for the third-party remote reader: localhost, loopback and
/// private/reserved addresses (and `.local`/`.internal`-style names) are never sent to
/// external reader services. IP literals are normalized through WHATWG URL parsing so
/// shorthand/decimal/hex forms (`127.1`, `2130706433`, `0x7f000001`, `[::ffff:127.0.0.1]`) are
/// recognized. Hostnames are additionally resolved (fail-closed) by
/// [`url_targets_non_public_network`] before the remote reader is used.
pub fn is_local_or_private_host(host: &str) -> bool {
    let raw = host.trim();
    if raw.is_empty() {
        return true;
    }
    let lower = raw.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower == "localhost.localdomain" || lower.ends_with(".localhost") {
        return true;
    }
    // Try WHATWG URL host parsing (handles IPv4 shorthand/decimal/hex and IPv6 literals).
    if let Ok(url) = Url::parse(&format!("http://{raw}/")) {
        match url.host() {
            Some(Host::Ipv4(ip)) => return is_non_public_ip(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => return is_non_public_ip(IpAddr::V6(ip)),
            Some(Host::Domain(domain)) => {
                if is_private_hostname(&domain) {
                    return true;
                }
            }
            None => return true,
        }
    }
    if is_private_hostname(&lower) {
        return true;
    }
    // Fallbacks for bracket-less IPv6 literals that URL parsing rejected.
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return is_non_public_ip(ip);
    }
    if lower.starts_with("127.") || lower.starts_with("10.") || lower.starts_with("192.168.") || lower.starts_with("169.254.") {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("172.") {
        let second = rest.split('.').next().unwrap_or("");
        if let Ok(n) = second.parse::<u8>()
            && (16..=31).contains(&n)
            && lower.split('.').count() == 4
        {
            return true;
        }
    }
    false
}

/// Full privacy check for the remote-reader fallback: resolves hostnames via DNS (3s
/// timeout) and treats any private/reserved address, resolution failure or timeout as
/// non-public (fail-closed) so internal URLs are never forwarded to a third party.
pub async fn url_targets_non_public_network(url: &Url) -> bool {
    match url.host() {
        None => true,
        Some(Host::Ipv4(ip)) => is_non_public_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => is_non_public_ip(IpAddr::V6(ip)),
        Some(Host::Domain(domain)) => {
            if is_private_hostname(&domain) {
                return true;
            }
            let port = url.port_or_known_default().unwrap_or(443);
            let lookup = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::lookup_host((domain, port)),
            )
            .await;
            match lookup {
                Ok(Ok(addrs)) => {
                    let mut any = false;
                    for addr in addrs {
                        any = true;
                        if is_non_public_ip(addr.ip()) {
                            return true;
                        }
                    }
                    // No addresses: fail closed.
                    !any
                }
                // DNS error / timeout: fail closed.
                _ => true,
            }
        }
    }
}

/// Headers sent to the remote reader: `Accept: text/plain` plus an optional `Authorization`
/// bearer when `JINA_API_KEY` is configured (used both for the request and for the
/// content-affecting header fingerprint in the cache key).
fn jina_request_headers() -> Vec<(String, String)> {
    let mut headers = vec![("Accept".to_string(), "text/plain".to_string())];
    if let Ok(key) = std::env::var("JINA_API_KEY") {
        let key = key.trim();
        if !key.is_empty() {
            headers.push(("Authorization".to_string(), format!("Bearer {key}")));
        }
    }
    headers
}

pub struct FetchEngine {
    pub client: reqwest::Client,
    pub cache: PageCache,
    pub site_ctx: sites::SiteContext,
    /// Optional traffic store injected by the Web layer (via `ToolContext.traffic` or
    /// `FetchEngine::with_traffic`). `None` for CLI/standalone runs: agent traffic recording is
    /// skipped naturally.
    pub traffic: Option<Arc<TrafficStore>>,
}

impl Default for FetchEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl FetchEngine {
    pub fn new() -> Self {
        Self {
            client: http::build_http_client(),
            cache: PageCache::new(PageCache::default_dir(), 600),
            site_ctx: sites::SiteContext::from_env(),
            traffic: None,
        }
    }

    pub fn with_components(
        client: reqwest::Client,
        cache: PageCache,
        mut site_ctx: sites::SiteContext,
    ) -> Self {
        site_ctx.client = client.clone();
        if site_ctx.cache.is_none() {
            site_ctx.cache = Some(cache.clone());
        }
        Self { client, cache, site_ctx, traffic: None }
    }

    /// Inject the traffic store used for `source: "agent"` `web_fetch` recording.
    pub fn with_traffic(mut self, traffic: Option<Arc<TrafficStore>>) -> Self {
        self.traffic = traffic;
        self
    }

    fn traffic_recorder(&self, tool_ctx: Option<&ToolContext>) -> Option<http::FetchTrafficRecorder> {
        let store = self
            .traffic
            .clone()
            .or_else(|| tool_ctx.and_then(|ctx| ctx.traffic.clone()))?;
        let cfg = store.config();
        if !cfg.enabled || cfg.max_entries == 0 {
            return None;
        }
        Some(http::FetchTrafficRecorder::from_parts(
            store,
            tool_ctx.and_then(|ctx| ctx.caller_id.as_deref()),
            tool_ctx.and_then(|ctx| ctx.session_id.as_deref()),
            tool_ctx.and_then(|ctx| ctx.project_id.as_deref()),
        ))
    }

    pub async fn fetch(
        &self,
        cfg: &crate::config::Config,
        opts: FetchOptions,
        tool_ctx: Option<&ToolContext>,
    ) -> Result<FetchOutput, String> {
        let mut opts = opts;
        let url = Url::parse(&opts.url).map_err(|e| format!("invalid URL: {e}"))?;
        if url.scheme() != "http" && url.scheme() != "https" {
            return Err("only http and https URLs are supported".to_string());
        }
        // Work with the WHATWG-normalized URL everywhere (policy check, cache key, site
        // parsers, remote reader and browser fallback) so parser-differential tricks such as
        // backslashes in the authority never reach a downstream component unnormalized.
        let normalized_url = url.to_string();
        opts.url = normalized_url.clone();
        let project_scope = opts.scope.clone().or_else(|| tool_ctx.and_then(|ctx| ctx.scope()));
        // Project scope hard gate runs before cache lookup, policy DNS resolution and any
        // network activity; an empty/unconfigured scope is a no-op.
        if let Some(scope) = &project_scope {
            if let Err(e) = scope.check_url(&opts.url) {
                return Err(format!("blocked by project scope: {e}"));
            }
        }
        // URL/SSRF policy applies before cache lookup, site parsers, local HTTP, remote reader
        // and browser rendering. Private/loopback/metadata targets are blocked by default.
        let policy = BrowserPolicyConfig::from(cfg);
        check_url_policy_async(&opts.url, &policy)
            .await
            .map_err(|reason| format!("blocked by policy: {reason}"))?;
        let max_chars = effective_max_chars(&opts, cfg);
        // Cache isolation: project + session scope, plus separate provider-mode keys for
        // local/site/browser extraction vs the remote reader (and its credentials).
        let scope = cache::cache_scope(
            tool_ctx.and_then(|ctx| ctx.project_id.as_deref()),
            tool_ctx.and_then(|ctx| ctx.session_id.as_deref()),
        );
        let local_cache_key = cache::scoped_cache_key(&opts.url, opts.raw, "local", &scope, &[]);
        let jina_headers = jina_request_headers();
        let jina_cache_key = cache::scoped_cache_key(
            &opts.url,
            opts.raw,
            "jina",
            &scope,
            &jina_headers,
        );
        let recorder = self.traffic_recorder(tool_ctx);

        let mut warnings: Vec<String> = Vec::new();
        let mut thin_page: Option<CachedPage> = None;
        let mut local_err: Option<String> = None;
        let mut remote_failed = false;

        // Non-Always modes run cache -> site parsers -> local static -> remote reader first.
        if !(opts.use_browser == UseBrowserMode::Always && !opts.raw) {
            // Cache lookup (keys already encode scope, `raw`, source mode and headers).
            if let Some(cached) = self
                .cache
                .get(&local_cache_key)
                .or_else(|| (!opts.raw).then(|| self.cache.get(&jina_cache_key)).flatten())
            {
                let images = self.fetch_images_with_scope(&cached.image_urls, opts.include_images, recorder.as_ref(), &policy, project_scope.as_deref()).await;
                return Ok(build_output(&cached, &opts, max_chars, true, images, warnings, None));
            }

            // Dedicated site parsers (skipped for raw).
            if !opts.raw {
                let mut sctx = self.site_ctx.clone();
                sctx.client = self.client.clone();
                if sctx.cache.is_none() {
                    sctx.cache = Some(self.cache.clone());
                }
                sctx.traffic = recorder.clone();
                sctx.policy = Some(policy.clone());
                sctx.scope = project_scope.clone();
                sctx.cache_scope = Some(scope.clone());
                if let Some(res) = sites::try_site_parser(&sctx, &url).await {
                    match res {
                        Ok(site) if !site.content.trim().is_empty() => {
                            let from_cache = site.from_cache || site.source.contains("cache");
                            let page = CachedPage {
                                url: opts.url.clone(),
                                final_url: if site.final_url.is_empty() {
                                    opts.url.clone()
                                } else {
                                    site.final_url
                                },
                                title: site.title,
                                author: site.author,
                                published_at: site.published_at,
                                source: site.source,
                                content: site.content,
                                etag: site.etag,
                                last_modified: None,
                                cached_at_unix: cache::now_unix(),
                                image_urls: site.image_urls,
                                content_type: String::new(),
                            };
                            self.cache.put(&local_cache_key, &page);
                            let images = self.fetch_images_with_scope(&page.image_urls, opts.include_images, recorder.as_ref(), &policy, project_scope.as_deref()).await;
                            return Ok(build_output(
                                &page, &opts, max_chars, from_cache, images, warnings, None,
                            ));
                        }
                        Ok(_) => warnings.push("site parser returned empty content".to_string()),
                        Err(e) => warnings.push(format!("site parser failed: {e}")),
                    }
                }
            }

            // Local static HTTP fetch.
            match self
                .fetch_local(&opts, &url, &local_cache_key, max_chars, warnings.clone(), tool_ctx, recorder.as_ref(), &policy, project_scope.as_deref())
                .await
            {
                LocalStep::Done(out) => return Ok(out),
                LocalStep::Thin(page, msg) => {
                    thin_page = Some(page);
                    local_err = Some(msg);
                }
                LocalStep::Failed(msg) => {
                    local_err = Some(msg);
                }
            }

            // Remote reader fallback: skipped for raw and for local/private hosts. Full DNS
            // + private/reserved check runs before any internal URL is sent to the third party,
            // and the target must still be inside the project scope.
            if local_err.is_some() && cfg.fetch_remote_fallback && !opts.raw {
                let host = url.host_str().unwrap_or("");
                let scope_ok = project_scope
                    .as_deref()
                    .map(|policy| policy.check_url(&opts.url).is_ok())
                    .unwrap_or(true);
                let non_public = !self.site_ctx.allow_remote_for_local_test
                    && (url.host().is_some_and(|h| match h {
                        url::Host::Ipv4(ip) => is_non_public_ip(IpAddr::V4(ip)),
                        url::Host::Ipv6(ip) => is_non_public_ip(IpAddr::V6(ip)),
                        url::Host::Domain(domain) => is_private_hostname(&domain),
                    }) || is_local_or_private_host(host)
                        || url_targets_non_public_network(&url).await);
                if !scope_ok {
                    warnings.push("skipped remote reader fallback: target is out of project scope".to_string());
                } else if non_public {
                    warnings.push("skipped remote reader fallback for local/private URL".to_string());
                } else {
                    match self
                        .try_jina(
                            &opts.url,
                            &jina_cache_key,
                            &jina_headers,
                            recorder.as_ref(),
                            &policy,
                            project_scope.as_deref(),
                        )
                        .await
                    {
                        Ok(page) => {
                            warnings.push("local fetch fell back to jina".to_string());
                            let images = self.fetch_images_with_scope(&page.image_urls, opts.include_images, recorder.as_ref(), &policy, project_scope.as_deref()).await;
                            return Ok(build_output(
                                &page, &opts, max_chars, false, images, warnings, None,
                            ));
                        }
                        Err(jina_err) => {
                            warnings.push(format!("remote reader failed: {jina_err}"));
                            local_err = Some(jina_err);
                            remote_failed = true;
                        }
                    }
                }
            }
        }

        // Browser stage decision.
        let should_try_browser = match opts.use_browser {
            UseBrowserMode::Never => false,
            // For raw, only reached here when local raw fetch failed.
            UseBrowserMode::Always => true,
            UseBrowserMode::Auto => !opts.raw && cfg.fetch_browser_fallback,
        };

        if should_try_browser {
            if let Some(tctx) = tool_ctx {
                match browser_pool::fetch_via_browser(&opts.url, tctx, project_scope.as_deref()).await {
                    Some(Ok(ex)) => {
                        let is_thin = extract::looks_blocked_or_thin(&ex.title, &ex.text);
                        if !ex.text.trim().is_empty() && !is_thin {
                            let page = CachedPage {
                                url: opts.url.clone(),
                                final_url: if ex.url.trim().is_empty() {
                                    opts.url.clone()
                                } else {
                                    ex.url.clone()
                                },
                                title: if ex.title.trim().is_empty() {
                                    url.host_str().unwrap_or("browser page").to_string()
                                } else {
                                    ex.title.clone()
                                },
                                author: String::new(),
                                published_at: String::new(),
                                source: "browser-render".to_string(),
                                content: ex.text.clone(),
                                etag: None,
                                last_modified: None,
                                cached_at_unix: cache::now_unix(),
                                image_urls: Vec::new(),
                                content_type: String::new(),
                            };
                            self.cache.put(&local_cache_key, &page);
                            warnings.push("rendered via session browser".to_string());
                            return Ok(build_output(
                                &page, &opts, max_chars, false, Vec::new(), warnings, None,
                            ));
                        }

                        let body_content = if !ex.text.trim().is_empty() {
                            ex.text
                        } else if let Some(tp) = &thin_page {
                            tp.content.clone()
                        } else {
                            String::new()
                        };
                        let page = CachedPage {
                            url: opts.url.clone(),
                            final_url: if ex.url.trim().is_empty() { opts.url.clone() } else { ex.url },
                            title: if ex.title.trim().is_empty() { opts.url.clone() } else { ex.title },
                            author: String::new(),
                            published_at: String::new(),
                            source: "browser-render".to_string(),
                            content: body_content,
                            etag: None,
                            last_modified: None,
                            cached_at_unix: cache::now_unix(),
                            image_urls: Vec::new(),
                            content_type: String::new(),
                        };
                        warnings.push(
                            "browser rendering returned thin or blocked content; page may require login or human verification"
                                .to_string(),
                        );
                        return Ok(build_output(
                            &page,
                            &opts,
                            max_chars,
                            false,
                            Vec::new(),
                            warnings,
                            Some(BROWSER_THIN_GUIDANCE),
                        ));
                    }
                    Some(Err(bmsg)) => {
                        warnings.push(format!("browser rendering unavailable or failed: {bmsg}"));
                    }
                    None => {
                        warnings.push("browser rendering skipped: no tool context binding".to_string());
                    }
                }
            } else {
                warnings.push("browser rendering skipped: no ToolContext provided".to_string());
            }

            // Browser could not render -> best-effort local/thin/stale page with guidance.
            if let Some(page) = thin_page {
                warnings.push(
                    "returning best-effort local page content (browser fallback unavailable)".to_string(),
                );
                return Ok(build_output(
                    &page,
                    &opts,
                    max_chars,
                    false,
                    Vec::new(),
                    warnings,
                    Some(BROWSER_THIN_GUIDANCE),
                ));
            }
            if let Some(best) = self
                .local_best_effort(&opts, &url, &local_cache_key, max_chars, warnings.clone(), tool_ctx, recorder.as_ref(), &policy, project_scope.as_deref())
                .await
            {
                return Ok(build_output(
                    &best,
                    &opts,
                    max_chars,
                    false,
                    Vec::new(),
                    warnings.clone(),
                    Some(BROWSER_THIN_GUIDANCE),
                ));
            }

            warnings.push(
                "no usable page content was obtained; set up the browser sidecar (Python + browser-use, `cd browser && uv sync`) or open the page manually".to_string(),
            );
            let notes = warnings.iter().map(|w| format!("- {w}")).collect::<Vec<_>>().join("\n");
            return Ok(FetchOutput {
                text: format!(
                    "Title: {}\nURL: {}\nSource: unavailable\n\nCould not retrieve page content (local: {}).\n\n{BROWSER_THIN_GUIDANCE}\n\nNotes:\n{notes}",
                    url.host_str().unwrap_or("web_fetch"),
                    opts.url,
                    local_err.as_deref().unwrap_or("browser-only request failed")
                ),
                images: Vec::new(),
                title: url.host_str().unwrap_or("web_fetch").to_string(),
                final_url: opts.url.clone(),
                source: "unavailable".to_string(),
                from_cache: false,
                warnings,
            });
        }

        // Browser not used (Never / Auto disabled / raw Auto failure).
        if let Some(page) = thin_page {
            warnings.push(
                "only thin or blocked local content was available; returning best-effort extracted page"
                    .to_string(),
            );
            return Ok(build_output(&page, &opts, max_chars, false, Vec::new(), warnings, None));
        }
        if remote_failed {
            let notes = warnings.iter().map(|w| format!("- {w}")).collect::<Vec<_>>().join("
");
            let _ = &local_err;
            return Ok(FetchOutput {
                text: format!(
                    "Title: {}
URL: {}
Source: unavailable

Could not retrieve page content locally or via remote reader.

Notes:
{notes}",
                    url.host_str().unwrap_or("web_fetch"),
                    opts.url
                ),
                images: Vec::new(),
                title: url.host_str().unwrap_or("web_fetch").to_string(),
                final_url: opts.url.clone(),
                source: "unavailable".to_string(),
                from_cache: false,
                warnings,
            });
        }
        Err(local_err.unwrap_or_else(|| "fetch failed".to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    async fn local_best_effort(
        &self,
        opts: &FetchOptions,
        url: &Url,
        cache_key: &str,
        max_chars: usize,
        warnings: Vec<String>,
        tool_ctx: Option<&ToolContext>,
        traffic: Option<&http::FetchTrafficRecorder>,
        policy: &BrowserPolicyConfig,
        scope: Option<&ScopePolicy>,
    ) -> Option<CachedPage> {
        match self.fetch_local(opts, url, cache_key, max_chars, warnings, tool_ctx, traffic, policy, scope).await {
            LocalStep::Thin(page, _) => Some(page),
            _ => self.cache.get_stale(cache_key).filter(|p| !p.content.trim().is_empty()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_local(
        &self,
        opts: &FetchOptions,
        url: &Url,
        cache_key: &str,
        max_chars: usize,
        warnings: Vec<String>,
        tool_ctx: Option<&ToolContext>,
        traffic: Option<&http::FetchTrafficRecorder>,
        policy: &BrowserPolicyConfig,
        scope: Option<&ScopePolicy>,
    ) -> LocalStep {
        let stale = self.cache.get_stale(cache_key);
        let mut extra_headers: Vec<(String, String)> = Vec::new();
        if let Some(s) = &stale {
            if let Some(et) = s.etag.as_deref().filter(|e| !e.is_empty()) {
                extra_headers.push(("If-None-Match".to_string(), et.to_string()));
            }
            if let Some(lm) = s.last_modified.as_deref().filter(|v| !v.is_empty()) {
                extra_headers.push(("If-Modified-Since".to_string(), lm.to_string()));
            }
        }

        let dl = match http::download_recorded_with_policy_and_scope(
            &self.client,
            &opts.url,
            &extra_headers,
            traffic,
            None,
            policy,
            scope,
        )
        .await
        {
            Ok(d) => d,
            Err(e) => return LocalStep::Failed(e),
        };

        if dl.status == 304 {
            if let Some(s) = stale {
                self.cache.refresh_timestamp(cache_key, s.clone());
                return LocalStep::Done(build_output(
                    &s, opts, max_chars, true, Vec::new(), warnings, None,
                ));
            }
            return LocalStep::Failed("server returned 304 Not Modified without cached copy".to_string());
        }

        if !dl.is_textual() {
            return match self.save_binary(&dl, url, opts, max_chars, warnings, tool_ctx).await {
                Ok(out) => LocalStep::Done(out),
                Err(e) => LocalStep::Failed(e),
            };
        }

        if opts.raw || !dl.is_html() {
            let mut text = dl.text.clone();
            if dl.mime_type.contains("json")
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
                && let Ok(pretty) = serde_json::to_string_pretty(&v)
            {
                text = pretty;
            }
            let title = if dl.is_html() {
                extract::extract_title_only(&dl.text)
            } else {
                url.path_segments()
                    .and_then(|segs| segs.filter(|s| !s.is_empty()).last())
                    .unwrap_or_else(|| url.host_str().unwrap_or("resource"))
                    .to_string()
            };
            let page = CachedPage {
                url: opts.url.clone(),
                final_url: dl.final_url.clone(),
                title,
                author: String::new(),
                published_at: String::new(),
                source: "local-raw".to_string(),
                content: text,
                etag: dl.etag.clone(),
                last_modified: dl.last_modified.clone(),
                cached_at_unix: cache::now_unix(),
                image_urls: Vec::new(),
                content_type: dl.content_type.clone(),
            };
            self.cache.put(cache_key, &page);
            let mut w = warnings;
            if dl.truncated {
                w.push("response body exceeded 5 MiB cap and was truncated".to_string());
            }
            let images = self.fetch_images_with_scope(&page.image_urls, opts.include_images, traffic, policy, scope).await;
            return LocalStep::Done(build_output(&page, opts, max_chars, false, images, w, None));
        }

        let doc = extract::extract_html(&dl.text, &dl.final_url);
        let is_thin = extract::looks_blocked_or_thin(&doc.title, &doc.markdown);
        let page = CachedPage {
            url: opts.url.clone(),
            final_url: dl.final_url.clone(),
            title: doc.title,
            author: doc.author,
            published_at: doc.published_at,
            source: "local-html".to_string(),
            content: doc.markdown,
            etag: dl.etag.clone(),
            last_modified: dl.last_modified.clone(),
            cached_at_unix: cache::now_unix(),
            image_urls: Vec::new(),
            content_type: dl.content_type.clone(),
        };

        if !is_thin {
            self.cache.put(cache_key, &page);
            let mut w = warnings;
            if dl.truncated {
                w.push("response body exceeded 5 MiB cap and was truncated".to_string());
            }
            let images = self.fetch_images_with_scope(&page.image_urls, opts.include_images, traffic, policy, scope).await;
            return LocalStep::Done(build_output(&page, opts, max_chars, false, images, w, None));
        }

        LocalStep::Thin(page, "blocked or thin content".to_string())
    }

    async fn save_binary(
        &self,
        dl: &http::DownloadedPage,
        url: &Url,
        opts: &FetchOptions,
        _max_chars: usize,
        warnings: Vec<String>,
        tool_ctx: Option<&ToolContext>,
    ) -> Result<FetchOutput, String> {
        let base_dir = tool_ctx
            .map(|c| c.tool_output_dir.clone())
            .unwrap_or_else(|| std::env::temp_dir().join("oxsy-web-fetch"));
        let dir = base_dir.join("downloads");
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| format!("could not create downloads directory {}: {e}", dir.display()))?;

        let mut seg = String::new();
        if let Some(segs) = url.path_segments() {
            for s in segs {
                if !s.is_empty() {
                    seg = s.to_string();
                }
            }
        }
        let clean: String = seg
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let clean = clean.trim_start_matches('.').to_string();
        let clean = if clean.is_empty() { "download".to_string() } else { clean };

        let has_ext = clean
            .rsplit_once('.')
            .map(|(_, ext)| !ext.is_empty() && ext.len() <= 8)
            .unwrap_or(false);

        let digest = Sha256::digest(opts.url.as_bytes());
        let hash8 = bytes_hex(&digest[..4]);

        let filename = if has_ext {
            let (stem, ext) = clean.rsplit_once('.').unwrap_or((&clean, "bin"));
            format!("{stem}-{hash8}.{ext}")
        } else {
            format!("{clean}-{hash8}.{}", ext_for_mime(&dl.mime_type))
        };
        let path = dir.join(&filename);
        tokio::fs::write(&path, &dl.body)
            .await
            .map_err(|e| format!("failed to write binary download {}: {e}", path.display()))?;
        let abs_path = path.canonicalize().unwrap_or(path);
        let path_str = abs_path.display().to_string();

        let title = clean;
        let source = "binary-download".to_string();
        let mut text = format!(
            "Title: {title}\nURL: {}\nSource: {source}\n\nDownloaded binary content ({}, {} bytes) to {path_str}.\nUse appropriate tools (e.g. read for PDF/image) to inspect it.",
            dl.final_url, dl.mime_type, dl.body.len()
        );
        let mut warnings = warnings;
        if dl.truncated {
            warnings.push("file exceeded 5 MiB limit and was truncated during download".to_string());
        }
        if !warnings.is_empty() {
            text.push_str("\n\nNotes:\n");
            for w in &warnings {
                text.push_str(&format!("- {w}\n"));
            }
            text = text.trim_end().to_string();
        }

        Ok(FetchOutput {
            text,
            images: Vec::new(),
            title,
            final_url: dl.final_url.clone(),
            source,
            from_cache: false,
            warnings,
        })
    }

    async fn try_jina(
        &self,
        target_url: &str,
        cache_key: &str,
        headers: &[(String, String)],
        traffic: Option<&http::FetchTrafficRecorder>,
        policy: &BrowserPolicyConfig,
        scope: Option<&crate::scope::ScopePolicy>,
    ) -> Result<CachedPage, String> {
        // The remote-reader endpoint itself is an outbound request: when a project scope is
        // enforced, skip the fallback entirely unless the reader host is inside the scope.
        let jina_base = self.site_ctx.jina_base.trim();
        if let Some(scope) = scope.filter(|policy| policy.is_enforced())
            && let Err(err) = scope.check_url(jina_base)
        {
            return Err(format!(
                "remote reader endpoint `{jina_base}` is out of project scope: {err}"
            ));
        }
        let req_url = if self.site_ctx.jina_base.contains("{url}") {
            self.site_ctx.jina_base.replace("{url}", target_url)
        } else {
            format!("{}/{}", self.site_ctx.jina_base.trim_end_matches('/'), target_url)
        };
        let headers = headers.to_vec();

        // Hard 15s cap around the entire request + streaming body read. The reader endpoint
        // and every redirect hop are subject to the project/session scope as well.
        let fut = http::download_recorded_with_policy_and_scope(
            &self.client,
            &req_url,
            &headers,
            traffic,
            Some("XHR"),
            policy,
            scope,
        );
        let dl = match tokio::time::timeout(Duration::from_secs(15), fut).await {
            Ok(Ok(d)) => d,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err("jina remote reader timed out after 15s".to_string()),
        };

        let text = dl.text;
        if extract::looks_blocked_or_thin("", &text) {
            return Err("remote reader returned thin or blocked content".to_string());
        }

        let mut title = target_url.to_string();
        let body = if let Some(rest) = text.strip_prefix("Title: ") {
            if let Some((first_line, after_first)) = rest.split_once('\n') {
                let t = first_line.trim().to_string();
                if !t.is_empty() {
                    title = t;
                }
                after_first.trim_start_matches('\n')
            } else {
                text.as_str()
            }
        } else {
            text.as_str()
        };

        let page = CachedPage {
            url: target_url.to_string(),
            final_url: target_url.to_string(),
            title,
            author: String::new(),
            published_at: String::new(),
            source: "jina".to_string(),
            content: body.to_string(),
            etag: None,
            last_modified: None,
            cached_at_unix: cache::now_unix(),
            image_urls: Vec::new(),
            content_type: String::new(),
        };
        self.cache.put(cache_key, &page);
        Ok(page)
    }

    #[allow(dead_code)]
    async fn fetch_images(
        &self,
        urls: &[String],
        enabled: bool,
        traffic: Option<&http::FetchTrafficRecorder>,
        policy: &BrowserPolicyConfig,
    ) -> Vec<ToolImage> {
        self.fetch_images_with_scope(urls, enabled, traffic, policy, None).await
    }

    async fn fetch_images_with_scope(
        &self,
        urls: &[String],
        enabled: bool,
        traffic: Option<&http::FetchTrafficRecorder>,
        policy: &BrowserPolicyConfig,
        scope: Option<&ScopePolicy>,
    ) -> Vec<ToolImage> {
        if !enabled || urls.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for u in urls.iter().take(2) {
            // Each image URL is validated by the same URL/SSRF policy and project scope before
            // any request.
            if check_url_policy_async(u, policy).await.is_err() {
                continue;
            }
            if let Some(scope) = scope {
                if scope.check_url(u).is_err() {
                    continue;
                }
            }
            let fut = http::download_recorded_with_policy_and_scope(
                &self.client,
                u,
                &[],
                traffic,
                Some("Image"),
                policy,
                scope,
            );
            match tokio::time::timeout(Duration::from_secs(10), fut).await {
                Ok(Ok(dl)) if dl.body.len() <= MAX_IMAGE_BYTES => {
                    let mime = dl.mime_type.as_str();
                    if matches!(mime, "image/jpeg" | "image/png" | "image/webp" | "image/gif") {
                        out.push(ToolImage::new(mime, STANDARD.encode(&dl.body)));
                    }
                }
                _ => {}
            }
        }
        out
    }
}

enum LocalStep {
    Done(FetchOutput),
    Thin(CachedPage, String),
    Failed(String),
}

fn effective_max_chars(opts: &FetchOptions, cfg: &crate::config::Config) -> usize {
    if opts.max_chars == 0 {
        cfg.fetch_max_chars
    } else {
        opts.max_chars.min(30_000)
    }
    .max(1)
}

fn bytes_hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xf) as usize] as char);
    }
    s
}

fn ext_for_mime(mime: &str) -> &'static str {
    match mime {
        "application/pdf" => "pdf",
        "application/zip" | "application/x-zip-compressed" => "zip",
        "application/gzip" | "application/x-gzip" => "gz",
        "image/png" => "png",
        "image/jpeg" | "image/jpg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "image/bmp" => "bmp",
        "application/octet-stream" => "bin",
        _ => "bin",
    }
}

fn build_output(
    page: &CachedPage,
    opts: &FetchOptions,
    max_chars: usize,
    from_cache: bool,
    images: Vec<ToolImage>,
    warnings: Vec<String>,
    extra_tail: Option<&str>,
) -> FetchOutput {
    let total = page.content.chars().count();
    let objective = opts
        .objective
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let body = if let Some(obj) = objective.filter(|_| !opts.raw) {
        match objective::extract_by_objective(&page.content, obj, max_chars) {
            Some(extracted) => {
                let first_off = extracted
                    .lines()
                    .next()
                    .and_then(|l| l.strip_prefix("[offset="))
                    .and_then(|r| r.strip_suffix(']'))
                    .unwrap_or("0");
                format!(
                    "{extracted}\n\n[BM25 objective extract from {total} chars. Use offset={first_off} without objective to read surrounding context sequentially.]"
                )
            }
            None => sequential_slice(&page.content, opts, max_chars, total),
        }
    } else {
        sequential_slice(&page.content, opts, max_chars, total)
    };

    let mut out = String::new();
    out.push_str(&format!(
        "Title: {}\nURL: {}\nSource: {}{}\n",
        page.title,
        page.final_url,
        page.source,
        if from_cache { " (cached)" } else { "" }
    ));
    if !page.author.trim().is_empty() {
        out.push_str(&format!("Author: {}\n", page.author.trim()));
    }
    if !page.published_at.trim().is_empty() {
        out.push_str(&format!("Date: {}\n", page.published_at.trim()));
    }
    out.push('\n');
    out.push_str(&body);
    if let Some(tail) = extra_tail {
        out.push_str("\n\n");
        out.push_str(tail);
    }
    if !warnings.is_empty() {
        out.push_str("\n\nNotes:\n");
        for w in &warnings {
            out.push_str(&format!("- {w}\n"));
        }
    }
    let text = out.trim_end().to_string();

    FetchOutput {
        text,
        images,
        title: page.title.clone(),
        final_url: page.final_url.clone(),
        source: page.source.clone(),
        from_cache,
        warnings,
    }
}

fn sequential_slice(content: &str, opts: &FetchOptions, max_chars: usize, total: usize) -> String {
    let (slice, returned, next) = objective::slice_by_offset(content, opts.offset, max_chars);
    match next {
        Some(n) => format!(
            "{slice}\n\n[Showing {}..{} of {total} chars. Use offset={n} to continue.]",
            opts.offset,
            opts.offset + returned
        ),
        None => slice,
    }
}
