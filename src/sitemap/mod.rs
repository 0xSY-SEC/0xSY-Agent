//! Site / JS / URL-path roadmap index (`site_map` tool + `/api/sitemap/*` HTTP/SSE endpoints).
//!
//! Hierarchy: browser instance (`instance_key`) -> site (`origin`) -> JS scripts and aggregated
//! endpoints. JS string/template paths and real network traffic merge into shared endpoint records.

pub mod extract;
pub mod normalize;
pub mod index;
pub mod persist;
pub mod tool;
pub mod http;

#[cfg(test)]
mod tests;

pub use index::{ScriptSourceInput, SiteMapStore};
pub use tool::SiteMapTool;

use crate::config::{Config, DEFAULT_TRAFFIC_SCRIPT_MAX_BODY_BYTES, oxsy_home_dir};
use std::path::PathBuf;

/// Runtime configuration for [`SiteMapStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SitemapConfig {
    pub enabled: bool,
    pub persist: bool,
    pub script_max_body_bytes: usize,
    pub max_script_bytes: usize,
    pub max_endpoints_per_site: usize,
    pub max_scripts_per_site: usize,
    pub persist_dir: PathBuf,
}

/// Default directory for sitemap metadata snapshots (`<oxsy_home>/sitemap`).
pub fn default_sitemap_persist_dir() -> PathBuf {
    match oxsy_home_dir() {
        Some(home) => home.join("sitemap"),
        None => std::env::temp_dir().join("oxsy-sitemap"),
    }
}

impl Default for SitemapConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            persist: false,
            script_max_body_bytes: DEFAULT_TRAFFIC_SCRIPT_MAX_BODY_BYTES,
            max_script_bytes: DEFAULT_TRAFFIC_SCRIPT_MAX_BODY_BYTES,
            max_endpoints_per_site: 50_000,
            max_scripts_per_site: 1_000,
            persist_dir: default_sitemap_persist_dir(),
        }
    }
}

impl SitemapConfig {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            enabled: cfg.sitemap_enabled,
            persist: cfg.sitemap_persist,
            script_max_body_bytes: cfg.traffic_script_max_body_bytes,
            max_script_bytes: cfg.traffic_script_max_body_bytes.max(1024),
            max_endpoints_per_site: 50_000,
            max_scripts_per_site: 1_000,
            persist_dir: default_sitemap_persist_dir(),
        }
    }
}
