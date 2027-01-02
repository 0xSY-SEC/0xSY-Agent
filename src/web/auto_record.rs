//! Automatic session artifacts recorded at the end of each run.
//!
//! The network topology and JS intelligence panels must not depend on the model remembering to
//! call `update_topology` / `js_analyze`. After a run finishes we deterministically fold the
//! session's captured traffic + vulnerability annotations into the topology graph and, when the
//! session has traffic but no `intel:*` blackboard entries yet, run captured-traffic JS analysis
//! to populate the blackboard intelligence.

use super::{SessionSlot, WebState};
use crate::blackboard;
use crate::core::AgentContext;
use crate::session_meta;
use crate::tools::contract::Tool;
use crate::tools::js_analyze::JsAnalyzeTool;
use crate::topology::{
    self, SessionTopology, TopologyEdge, TopologyEdgeKind, TopologyEdgeStatus, TopologyNode,
    TopologyNodeKind, TopologyNodeStatus,
};
use crate::traffic::{TrafficFilter, TrafficSummary};
use crate::vulns::{VulnFilter, VulnRecord};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

const TRAFFIC_LIMIT: usize = 1000;
const VULN_LIMIT: usize = 300;

#[derive(Debug, Default, Clone, serde::Serialize)]
pub(crate) struct AutoRecordOutcome {
    pub topology_updated: bool,
    pub topology_nodes: usize,
    pub topology_edges: usize,
    pub js_intel_updated: bool,
    pub js_intel_skipped: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Default)]
struct HostAgg {
    services: BTreeSet<String>,
}

fn clean_service(raw: String) -> String {
    let trimmed = raw.trim();
    let mut out: String = trimmed.chars().take(78).collect();
    if trimmed.chars().count() > 78 {
        out.push('…');
    }
    out
}

fn push_service(services: &mut Vec<String>, service: String) {
    let service = clean_service(service);
    if service.is_empty() || services.iter().any(|s| s == &service) {
        return;
    }
    if services.len() < topology::MAX_SERVICES {
        services.push(service);
    }
}

fn push_tag(tags: &mut Vec<String>, tag: &str) {
    if !tags.iter().any(|t| t == tag) && tags.len() < topology::MAX_TAGS {
        tags.push(tag.to_string());
    }
}

fn parse_endpoint(url: &str, raw_host: &str) -> Option<(String, Option<u16>, String)> {
    if let Ok(parsed) = url::Url::parse(url) {
        if let Some(host) = parsed.host_str().filter(|h| !h.trim().is_empty()) {
            return Some((
                host.trim().to_ascii_lowercase(),
                parsed.port_or_known_default(),
                parsed.scheme().to_string(),
            ));
        }
    }
    let raw = raw_host.trim();
    if raw.is_empty() {
        return None;
    }
    let (host, port) = match raw.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h, p.parse::<u16>().ok())
        }
        _ => (raw, None),
    };
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some((host, port, "http".to_string()))
}

fn endpoint_service(host: &str, port: Option<u16>, scheme: &str) -> String {
    match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

fn existing_host_node_id(nodes: &[TopologyNode], host: &str, id: &str) -> Option<String> {
    nodes
        .iter()
        .find(|node| {
            node.id == id
                || node.id.eq_ignore_ascii_case(&format!("host:{host}"))
                || node
                    .ip
                    .as_deref()
                    .is_some_and(|ip| ip.eq_ignore_ascii_case(host))
                || node
                    .hostname
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(host))
                || node
                    .domain
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case(host))
        })
        .map(|node| node.id.clone())
}

fn ensure_host_node(
    topology: &mut SessionTopology,
    host: &str,
    services: impl IntoIterator<Item = String>,
    changed: &mut bool,
) -> Option<String> {
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let id = format!("host:{host}");
    let services: Vec<String> = services.into_iter().collect();
    if let Some(existing_id) = existing_host_node_id(&topology.nodes, &host, &id) {
        if let Some(node) = topology.nodes.iter_mut().find(|n| n.id == existing_id) {
            for service in services {
                let before = node.services.len();
                push_service(&mut node.services, service);
                if node.services.len() != before {
                    *changed = true;
                }
            }
            for tag in ["auto", "traffic"] {
                let before = node.tags.len();
                push_tag(&mut node.tags, tag);
                if node.tags.len() != before {
                    *changed = true;
                }
            }
            if node.kind == TopologyNodeKind::Other {
                node.kind = TopologyNodeKind::Host;
                *changed = true;
            }
        }
        return Some(existing_id);
    }
    if topology.nodes.len() >= topology::MAX_TOPOLOGY_NODES {
        return None;
    }
    let is_ip = host.parse::<IpAddr>().is_ok();
    topology.nodes.push(TopologyNode {
        id: id.clone(),
        label: host.clone(),
        kind: TopologyNodeKind::Host,
        ip: is_ip.then(|| host.clone()),
        hostname: (!is_ip).then(|| host.clone()),
        domain: (!is_ip && host.contains('.')).then(|| host.clone()),
        os: None,
        services,
        status: TopologyNodeStatus::Discovered,
        notes: Some("自动记录：来自会话流量".to_string()),
        tags: vec!["auto".to_string(), "traffic".to_string()],
    });
    *changed = true;
    Some(id)
}

/// Merge captured traffic + vulnerability annotations into an existing topology. Pure and
/// idempotent: returns `None` when nothing changed.
pub(crate) fn merge_auto_topology(
    existing: Option<SessionTopology>,
    traffic: &[TrafficSummary],
    vulns: &[VulnRecord],
    preferred_title: Option<&str>,
) -> Option<SessionTopology> {
    if traffic.is_empty() && vulns.is_empty() {
        return None;
    }
    let mut topology = existing.unwrap_or_default();
    let mut changed = false;

    if topology
        .title
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
        && let Some(title) = preferred_title.map(str::trim).filter(|t| !t.is_empty())
    {
        topology.title = Some(title.chars().take(topology::MAX_TITLE_CHARS).collect());
        changed = true;
    }

    let mut hosts: BTreeMap<String, HostAgg> = BTreeMap::new();
    let mut traffic_host_by_id: HashMap<u64, String> = HashMap::new();
    for summary in traffic {
        // CONNECT entries are proxy tunnels (e.g. platform API / LLM gateways), not target
        // hosts; non-HTTP entries cannot describe a target web service.
        if summary.method.eq_ignore_ascii_case("CONNECT")
            || !(summary.url.starts_with("http://") || summary.url.starts_with("https://"))
        {
            continue;
        }
        let Some((host, port, scheme)) = parse_endpoint(&summary.url, &summary.host) else {
            continue;
        };
        let entry = hosts.entry(host.clone()).or_insert_with(|| HostAgg {
            services: BTreeSet::new(),
        });
        entry
            .services
            .insert(endpoint_service(&host, port, &scheme));
        traffic_host_by_id
            .entry(summary.id)
            .or_insert_with(|| host.clone());
    }

    // Snapshot services so we can detect newly added ones after ensure_host_node.
    let host_services: HashMap<String, Vec<String>> = hosts
        .iter()
        .map(|(host, agg)| (host.clone(), agg.services.iter().cloned().collect()))
        .collect();
    let mut host_ids: HashMap<String, String> = HashMap::new();
    for (host, services) in &host_services {
        if let Some(id) = ensure_host_node(&mut topology, host, services.clone(), &mut changed) {
            host_ids.insert(host.clone(), id);
        }
    }

    for vuln in vulns {
        let category = if vuln.category_label.trim().is_empty() {
            vuln.category.trim()
        } else {
            vuln.category_label.trim()
        };
        let node_id = format!("vuln:{}", vuln.id);
        let host = vuln
            .url
            .as_deref()
            .and_then(|url| parse_endpoint(url, "").map(|(host, _, _)| host))
            .or_else(|| traffic_host_by_id.get(&vuln.traffic_id).cloned());
        if let Some(host) = host.as_deref() {
            ensure_host_node(&mut topology, host, std::iter::empty(), &mut changed);
        }
        let host_id = host
            .as_deref()
            .and_then(|host| host_ids.get(host).cloned())
            .or_else(|| {
                host.as_deref().and_then(|host| {
                    existing_host_node_id(&topology.nodes, host, &format!("host:{host}"))
                })
            });

        if !topology.nodes.iter().any(|n| n.id == node_id) {
            if topology.nodes.len() < topology::MAX_TOPOLOGY_NODES {
                topology.nodes.push(TopologyNode {
                    id: node_id.clone(),
                    label: format!("{category} #{}", vuln.id),
                    kind: TopologyNodeKind::Vuln,
                    ip: None,
                    hostname: None,
                    domain: None,
                    os: None,
                    services: Vec::new(),
                    status: if vuln.verdict == "confirmed" {
                        TopologyNodeStatus::Compromised
                    } else {
                        TopologyNodeStatus::Discovered
                    },
                    notes: Some(format!(
                        "verdict={} · confidence={} · {}",
                        vuln.verdict,
                        vuln.confidence.as_deref().unwrap_or("—"),
                        vuln.path.as_deref().or(vuln.url.as_deref()).unwrap_or("")
                    )),
                    tags: vec!["auto".to_string(), "vuln".to_string()],
                });
                changed = true;
            }
        }

        if let Some(host_id) = host_id {
            let edge_exists = topology
                .edges
                .iter()
                .any(|e| e.from == host_id && e.to == node_id);
            if !edge_exists && topology.edges.len() < topology::MAX_TOPOLOGY_EDGES {
                let label = format!("{category} · {}", vuln.verdict);
                topology.edges.push(TopologyEdge {
                    from: host_id,
                    to: node_id,
                    label: label.chars().take(topology::MAX_EDGE_LABEL_CHARS).collect(),
                    kind: TopologyEdgeKind::Attack,
                    status: if vuln.verdict == "confirmed" {
                        TopologyEdgeStatus::Confirmed
                    } else {
                        TopologyEdgeStatus::Potential
                    },
                    notes: vuln
                        .param
                        .as_deref()
                        .or(vuln.path.as_deref())
                        .map(|s| s.chars().take(topology::MAX_EDGE_NOTE_CHARS).collect()),
                });
                changed = true;
            }
        }
    }

    if !changed {
        return None;
    }
    topology.updated_at_ms = session_meta::now_unix_ms();
    Some(topology)
}

fn publish_topology(slot: &SessionSlot, topology: &SessionTopology, run_id: Option<&str>) {
    let mut value = json!({
        "type": "topology",
        "title": topology.title,
        "nodes": topology.nodes,
        "edges": topology.edges,
        "updated_at_ms": topology.updated_at_ms,
    });
    if let Some(run_id) = run_id.map(str::trim).filter(|r| !r.is_empty()) {
        value["run_id"] = json!(run_id);
    }
    slot.events.publish(value);
}

fn had_intel_entries(session_dir: &std::path::Path, session_id: &str) -> (bool, u64) {
    let board = blackboard::load_blackboard(session_dir, session_id);
    (
        board.entries.iter().any(|e| e.key.starts_with("intel:")),
        board.updated_at_ms,
    )
}

async fn auto_js_intel(
    state: &Arc<WebState>,
    ctx: &AgentContext,
    session_id: &str,
    traffic: &[TrafficSummary],
    force: bool,
) -> (bool, bool, Vec<String>) {
    // (updated, skipped, notes)
    let mut notes = Vec::new();
    if traffic.is_empty() {
        return (false, true, notes);
    }
    let (has_intel, board_updated) = had_intel_entries(&state.session_dir, session_id);
    let latest_traffic = traffic.iter().map(|t| t.time).max().unwrap_or(0);
    if !force && has_intel && latest_traffic <= board_updated {
        notes.push("JS intel already up to date; skipped automatic js_analyze".to_string());
        return (false, true, notes);
    }
    let env = ctx.execution_env();
    let tool = JsAnalyzeTool::with_pool(Arc::clone(&state.browser_pool));
    let input = json!({
        "action": "analyze",
        "use_captured_js": true,
        "include_unassigned": false,
        "fetch_missing_chunks": false,
        "max_scripts": 30,
        "max_bytes": 2 * 1024 * 1024,
        "timeout_ms": 15_000,
        "persist": true,
    });
    match tool.call(input, &env.tool_ctx).await {
        Ok(result) => {
            if result.is_error {
                notes.push(format!(
                    "automatic js_analyze returned error: {}",
                    result.content.chars().take(240).collect::<String>()
                ));
                return (false, false, notes);
            }
            tracing::info!(session_id = %session_id, "自动记录：已完成 JS 情报提取");
            (true, false, notes)
        }
        Err(err) => {
            notes.push(format!("automatic js_analyze failed: {err}"));
            tracing::warn!(session_id = %session_id, %err, "自动记录：JS 情报提取失败");
            (false, false, notes)
        }
    }
}

/// Record topology and JS intel for `session_id` after a run (best-effort; never fails the run).
pub(crate) async fn auto_record_session(
    state: &Arc<WebState>,
    slot: &SessionSlot,
    ctx: &AgentContext,
    run_id: Option<&str>,
    allow_js: bool,
    force_js: bool,
) -> AutoRecordOutcome {
    let session_id = ctx.session_id.trim().to_string();
    let mut outcome = AutoRecordOutcome::default();
    if session_id.is_empty() || slot.is_deleted() || crate::web::api::session_slot_deleted(state.as_ref(), &session_id) {
        return outcome;
    }
    let project_id = ctx.tool_ctx.project_id.clone();
    let traffic: Vec<TrafficSummary> = state
        .traffic
        .query(&TrafficFilter {
            session_id: Some(session_id.clone()),
            limit: TRAFFIC_LIMIT,
            ..TrafficFilter::default()
        })
        .into_iter()
        .filter(|summary| {
            summary.session_id.as_deref() == Some(session_id.as_str())
                && match project_id.as_deref() {
                    Some(pid) => summary.project_id.as_deref() == Some(pid),
                    None => true,
                }
        })
        .collect();
    let (vulns, _, _) = state.browser_pool.vuln_store().list(&VulnFilter {
        session_id: Some(session_id.clone()),
        project_id: project_id.clone(),
        limit: VULN_LIMIT,
        ..VulnFilter::default()
    });
    let meta = session_meta::load(&state.session_dir, &session_id);
    let title = meta
        .as_ref()
        .map(|m| m.title.trim().to_string())
        .filter(|t| !t.is_empty())
        .map(|t| format!("{t} · 网络拓扑"));
    let before = topology::load_topology(&state.session_dir, &session_id);
    let merged = topology::with_session_topology_lock(&state.session_dir, &session_id, || {
        let existing = topology::load_topology(&state.session_dir, &session_id);
        let next = merge_auto_topology(existing, &traffic, &vulns, title.as_deref())?;
        match topology::save_topology(&state.session_dir, &session_id, &next) {
            Ok(()) => Some(next),
            Err(err) => {
                tracing::warn!(session_id = %session_id, %err, "自动记录拓扑保存失败");
                None
            }
        }
    });

    let (js_updated, js_skipped, notes) = if allow_js {
        auto_js_intel(state, ctx, &session_id, &traffic, force_js).await
    } else {
        (false, true, Vec::new())
    };
    outcome.notes.extend(notes);

    let after = topology::load_topology(&state.session_dir, &session_id);
    let changed = merged.is_some()
        || match (&before, &after) {
            (Some(b), Some(a)) => {
                b.updated_at_ms != a.updated_at_ms
                    || b.nodes.len() != a.nodes.len()
                    || b.edges.len() != a.edges.len()
            }
            (None, Some(_)) | (Some(_), None) => true,
            (None, None) => false,
        };
    if let Some(topology) = &after {
        outcome.topology_nodes = topology.nodes.len();
        outcome.topology_edges = topology.edges.len();
        if changed {
            outcome.topology_updated = true;
            publish_topology(slot, topology, run_id);
        }
    }
    outcome.js_intel_updated = js_updated;
    outcome.js_intel_skipped = js_skipped;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(id: u64, url: &str, host: &str) -> TrafficSummary {
        serde_json::from_value(json!({
            "id": id,
            "key": format!("agent-{id}"),
            "time": 1000 + id,
            "method": "GET",
            "url": url,
            "host": host,
            "path": "/",
            "status": 200,
            "size": 10,
            "body_bytes": 10,
            "wire_bytes": 10,
            "state": "complete",
            "session_id": "sess-auto",
            "project_id": "proj-auto",
        }))
        .expect("summary")
    }

    fn vuln(id: u64, url: &str) -> VulnRecord {
        serde_json::from_value(json!({
            "id": id,
            "traffic_id": 1,
            "session_id": "sess-auto",
            "project_id": "proj-auto",
            "category": "auth_bypass",
            "category_label": "认证绕过",
            "verdict": "confirmed",
            "confidence": "high",
            "url": url,
            "path": "/admin/",
            "created_at": 1,
            "updated_at": 2,
        }))
        .expect("vuln")
    }

    #[test]
    fn builds_hosts_vulns_edges_and_is_idempotent() {
        let traffic = vec![
            summary(1, "http://192.168.111.10:8088/admin/", "192.168.111.10:8088"),
            summary(2, "http://192.168.111.10:8088/api", "192.168.111.10:8088"),
        ];
        let vulns = vec![vuln(625, "http://192.168.111.10:8088/admin/")];
        let topo = merge_auto_topology(None, &traffic, &vulns, Some("测试 · 网络拓扑"))
            .expect("topology created");
        assert_eq!(topo.title.as_deref(), Some("测试 · 网络拓扑"));
        assert_eq!(topo.nodes.len(), 2, "host + vuln: {:?}", topo.nodes);
        assert_eq!(topo.edges.len(), 1);
        assert_eq!(topo.edges[0].kind, TopologyEdgeKind::Attack);
        assert_eq!(topo.edges[0].status, TopologyEdgeStatus::Confirmed);
        let host = topo
            .nodes
            .iter()
            .find(|n| n.kind == TopologyNodeKind::Host)
            .expect("host node");
        assert_eq!(host.id, "host:192.168.111.10");
        assert!(host.services.iter().any(|s| s.contains("8088")));
        assert!(topo.nodes.iter().any(|n| n.kind == TopologyNodeKind::Vuln));

        let again = merge_auto_topology(Some(topo), &traffic, &vulns, Some("ignored"));
        assert!(again.is_none(), "second merge must be a no-op");
    }

    #[test]
    fn preserves_existing_manual_topology() {
        let manual: SessionTopology = serde_json::from_value(json!({
            "title": "手工拓扑",
            "nodes": [{
                "id": "domain:target.test",
                "label": "target.test",
                "kind": "domain",
                "status": "discovered"
            }],
            "edges": [],
            "updated_at_ms": 5
        }))
        .unwrap();
        let topo = merge_auto_topology(
            Some(manual),
            &[summary(3, "http://target.test/", "target.test")],
            &[],
            Some("auto"),
        )
        .expect("merged");
        assert_eq!(topo.title.as_deref(), Some("手工拓扑"));
        assert!(topo.nodes.iter().any(|n| n.id == "domain:target.test"));
        assert!(
            topo.nodes
                .iter()
                .any(|n| n.id == "host:target.test" && n.kind == TopologyNodeKind::Host)
        );
    }
}
