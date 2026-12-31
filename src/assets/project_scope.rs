//! Project scope as an asset-collection starting point (spec §4.1).
//!
//! Saving a project's scope writes its domains, single IPs and CIDR ranges into the project's
//! asset inventory with source [`AssetSource::ProjectScope`]. Entries removed from the scope are
//! not deleted: their assets are marked with `attributes.out_of_scope = true` instead.

use super::{
    AssetDraft, AssetFilter, AssetKind, AssetSource, AssetSourceRecord, AssetStore, now_unix_ms,
};
use crate::scope::ScopePolicy;
use serde_json::{Map, Value, json};
use std::net::IpAddr;

/// Summary of one project-scope asset synchronization.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectScopeSyncSummary {
    /// Number of current scope entries written/refreshed.
    pub synced: usize,
    /// Number of previously synced entries marked `out_of_scope: true`.
    pub marked_out_of_scope: usize,
}

fn normalize_scope_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        if let Ok(url) = url::Url::parse(trimmed)
            && let Some(host) = url.host_str()
            && !host.is_empty()
        {
            return Some(host.trim_end_matches('.').to_ascii_lowercase());
        }
        return None;
    }
    let value = trimmed.trim_end_matches('.').to_ascii_lowercase();
    (!value.is_empty()).then_some(value)
}

fn normalize_scope_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    // CIDR entries are kept in their original normalized lowercase form.
    let lower = trimmed.to_ascii_lowercase();
    let (addr, prefix) = lower.split_once('/')?;
    let ip = addr.parse::<IpAddr>().ok()?;
    let prefix_num: u8 = prefix.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (prefix_num <= max).then(|| format!("{ip}/{prefix_num}"))
}

fn scope_source_record(summary: impl Into<String>) -> AssetSourceRecord {
    AssetSourceRecord::new(
        AssetSource::ProjectScope,
        Some("project_scope".to_string()),
        summary,
    )
}

/// Write the project's current scope entries into its asset list and mark removed entries with
/// `out_of_scope: true` without deleting them. Idempotent: repeated saves dedupe by
/// `(kind, value, project_id)`.
pub fn sync_project_scope_assets(
    store: &AssetStore,
    project_id: &str,
    scope: Option<&ScopePolicy>,
) -> ProjectScopeSyncSummary {
    let mut summary = ProjectScopeSyncSummary::default();
    let now = now_unix_ms();
    let mut current: Vec<(AssetKind, String, &'static str, Value)> = Vec::new();
    if let Some(scope) = scope {
        for raw in &scope.domains {
            if let Some(value) = normalize_scope_domain(raw) {
                current.push((AssetKind::Domain, value, "domain", json!(raw)));
            }
        }
        for raw in &scope.ips {
            if let Some(value) = normalize_scope_ip(raw) {
                current.push((AssetKind::Ip, value, "ip", json!(raw)));
            }
        }
        for raw in &scope.cidrs {
            if let Some(value) = normalize_scope_ip(raw) {
                current.push((AssetKind::Ip, value, "cidr", json!(raw)));
            }
        }
    }
    let mut current_keys: Vec<(AssetKind, String)> = Vec::new();
    for (kind, value, entry_type, raw) in &current {
        current_keys.push((*kind, value.clone()));
        let mut attributes = Map::new();
        attributes.insert("in_scope".to_string(), json!(true));
        attributes.insert("out_of_scope".to_string(), json!(false));
        attributes.insert("scope_entry".to_string(), json!(entry_type));
        attributes.insert("scope_value".to_string(), raw.clone());
        let draft = AssetDraft::new(
            *kind,
            value.clone(),
            scope_source_record(format!("项目授权范围（{entry_type}）")),
        )
        .with_owner(Some(project_id.to_string()), None)
        .with_attributes(attributes)
        .with_seen_at(now);
        if store.upsert(draft).is_some() {
            summary.synced += 1;
        }
    }

    // Mark assets previously written by project scope that are no longer in the current scope.
    let (nodes, _) = store.list(&AssetFilter {
        project_id: Some(project_id.to_string()),
        limit: usize::MAX / 2,
        ..Default::default()
    });
    for node in nodes {
        if !matches!(node.kind, AssetKind::Domain | AssetKind::Ip) {
            continue;
        }
        if !node
            .sources
            .iter()
            .any(|record| record.source == AssetSource::ProjectScope)
        {
            continue;
        }
        if current_keys
            .iter()
            .any(|(kind, value)| *kind == node.kind && *value == node.value)
        {
            continue;
        }
        let mut attributes = Map::new();
        attributes.insert("in_scope".to_string(), json!(false));
        attributes.insert("out_of_scope".to_string(), json!(true));
        let draft = AssetDraft::new(
            node.kind,
            node.value.clone(),
            scope_source_record("已从项目授权范围移除"),
        )
        .with_owner(Some(project_id.to_string()), None)
        .with_attributes(attributes)
        .with_seen_at(now);
        store.upsert(draft);
        summary.marked_out_of_scope += 1;
    }
    summary
}

/// Extract dictionary words from project scope domains (channel `project_scope`) according to
/// the current `auto_add_dictionary` setting.
pub fn sync_project_scope_dictionary(
    project_id: &str,
    scope: Option<&ScopePolicy>,
    cwd: &std::path::Path,
) -> usize {
    let Some(scope) = scope else { return 0 };
    let auto_add = super::dictionary::auto_add_dictionary_enabled(cwd);
    let mut processed = 0usize;
    let mut handled_roots: Vec<(String, Vec<String>)> = Vec::new();
    for raw in &scope.domains {
        let Some(domain) = normalize_scope_domain(raw) else { continue };
        if domain.starts_with("*.") {
            continue;
        }
        let labels: Vec<&str> = domain.split('.').filter(|s| !s.is_empty()).collect();
        if labels.len() <= 2 {
            continue;
        }
        let root = labels[labels.len() - 2..].join(".");
        if let Some((_, list)) = handled_roots.iter_mut().find(|(r, _)| *r == root) {
            if !list.contains(&domain) {
                list.push(domain);
            }
        } else {
            handled_roots.push((root, vec![domain]));
        }
    }
    for (root, domains) in handled_roots {
        if super::dictionary::record_extraction(
            Some(project_id),
            &root,
            &domains,
            "project_scope",
            auto_add,
        )
        .is_ok()
        {
            processed += domains.len();
        }
    }
    processed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::{AssetFilter, AssetStoreConfig};
    use crate::scope::ScopePolicy;

    #[test]
    fn project_scope_sync_writes_assets_and_marks_removed_entries() {
        let store = AssetStore::new(AssetStoreConfig::default());
        let scope = ScopePolicy {
            domains: vec!["example.com".into(), "*.api.example.com".into()],
            ips: vec!["10.0.0.5".into()],
            cidrs: vec!["192.168.1.0/24".into()],
            ..Default::default()
        };
        let summary = sync_project_scope_assets(&store, "proj-1", Some(&scope));
        assert_eq!(summary.synced, 4, "{summary:?}");
        assert_eq!(summary.marked_out_of_scope, 0);
        let (nodes, total) = store.list(&AssetFilter {
            project_id: Some("proj-1".into()),
            limit: 100,
            ..Default::default()
        });
        assert_eq!(total, 4);
        for node in &nodes {
            assert!(node.sources.iter().any(|s| s.source == AssetSource::ProjectScope), "{node:?}");
            assert_eq!(node.attributes.get("in_scope").and_then(Value::as_bool), Some(true));
            assert_eq!(node.attributes.get("out_of_scope").and_then(Value::as_bool), Some(false));
        }
        let values: Vec<(AssetKind, &str)> = nodes.iter().map(|n| (n.kind, n.value.as_str())).collect();
        assert!(values.contains(&(AssetKind::Domain, "example.com")));
        assert!(values.contains(&(AssetKind::Domain, "*.api.example.com")));
        assert!(values.contains(&(AssetKind::Ip, "10.0.0.5")));
        assert!(values.contains(&(AssetKind::Ip, "192.168.1.0/24")));

        // Saving the same scope again does not duplicate assets.
        let again = sync_project_scope_assets(&store, "proj-1", Some(&scope));
        assert_eq!(again.synced, 4);
        assert_eq!(store.len(), 4);

        // Removing entries marks corresponding assets out_of_scope without deleting them.
        let narrowed = ScopePolicy {
            domains: vec!["example.com".into()],
            ips: vec![],
            cidrs: vec!["192.168.1.0/24".into()],
            ..Default::default()
        };
        let removed = sync_project_scope_assets(&store, "proj-1", Some(&narrowed));
        assert_eq!(removed.marked_out_of_scope, 2, "{removed:?}");
        assert_eq!(store.len(), 4, "removed scope entries are kept as assets");
        let (nodes, _) = store.list(&AssetFilter {
            project_id: Some("proj-1".into()),
            limit: 100,
            ..Default::default()
        });
        let removed_domain = nodes.iter().find(|n| n.value == "*.api.example.com").unwrap();
        assert_eq!(removed_domain.attributes.get("out_of_scope").and_then(Value::as_bool), Some(true));
        let removed_ip = nodes.iter().find(|n| n.value == "10.0.0.5").unwrap();
        assert_eq!(removed_ip.attributes.get("out_of_scope").and_then(Value::as_bool), Some(true));
        let kept = nodes.iter().find(|n| n.value == "example.com").unwrap();
        assert_eq!(kept.attributes.get("out_of_scope").and_then(Value::as_bool), Some(false));

        // Re-adding the removed entry clears out_of_scope again without duplication.
        let restored = sync_project_scope_assets(&store, "proj-1", Some(&scope));
        assert_eq!(restored.marked_out_of_scope, 0);
        assert_eq!(store.len(), 4);
        let (nodes, _) = store.list(&AssetFilter {
            project_id: Some("proj-1".into()),
            limit: 100,
            ..Default::default()
        });
        let readded = nodes.iter().find(|n| n.value == "10.0.0.5").unwrap();
        assert_eq!(readded.attributes.get("out_of_scope").and_then(Value::as_bool), Some(false));

        // Clearing the scope marks all project-scope assets out_of_scope.
        let cleared = sync_project_scope_assets(&store, "proj-1", None);
        assert_eq!(cleared.marked_out_of_scope, 4);
        let (nodes, _) = store.list(&AssetFilter {
            project_id: Some("proj-1".into()),
            limit: 100,
            ..Default::default()
        });
        assert!(nodes.iter().all(|n| n.attributes.get("out_of_scope").and_then(Value::as_bool) == Some(true)));
    }
}
