//! `update_topology` — the main agent's incremental network/attack topology graph (rendered in
//! the Web console's "网络拓扑" view inside the Path Map panel).
//!
//! The tool merges the model-supplied nodes/edges into the persisted session topology, emits
//! [`AgentEvent::TopologyUpdate`] on the current run's event channel (the Web runner persists it
//! and publishes a `topology` session SSE event), and echoes a compact node/edge summary back to
//! the model.

use crate::core::events::AgentEvent;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::topology::{self, SessionTopology, TopologyEdge, TopologyNode};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::path::PathBuf;

/// Model-facing name of the tool.
pub const UPDATE_TOPOLOGY_TOOL_NAME: &str = "update_topology";

const MAX_OUTPUT_CHARS: usize = 12_000;

/// Built-in `update_topology` tool. Main agent only.
pub struct UpdateTopologyTool;

impl UpdateTopologyTool {
    pub fn new() -> Self {
        Self
    }
}

impl Default for UpdateTopologyTool {
    fn default() -> Self {
        Self::new()
    }
}

fn persistence_target(ctx: &ToolContext) -> Option<(PathBuf, String)> {
    let parent = ctx.parent_agent.as_ref()?;
    let session_id = if parent.session_id.trim().is_empty() {
        ctx.session_id.clone().unwrap_or_default()
    } else {
        parent.session_id.clone()
    };
    let session_id = session_id.trim().to_string();
    if session_id.is_empty() {
        None
    } else {
        Some((parent.session_dir.clone(), session_id))
    }
}

fn truncate_output(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn node_line(node: &TopologyNode) -> String {
    let mut line = format!(
        "- [{}/{}] {} ({})",
        node.kind.as_str(),
        node.status.as_str(),
        node.label,
        node.id
    );
    if let Some(ip) = &node.ip {
        line.push_str(&format!(" ip={ip}"));
    }
    if let Some(hostname) = &node.hostname {
        line.push_str(&format!(" hostname={hostname}"));
    }
    if let Some(domain) = &node.domain {
        line.push_str(&format!(" domain={domain}"));
    }
    line
}

fn edge_line(edge: &TopologyEdge) -> String {
    let label = edge.label.trim();
    if label.is_empty() {
        format!(
            "- {} --[{}/{}]--> {}",
            edge.from,
            edge.kind.as_str(),
            edge.status.as_str(),
            edge.to
        )
    } else {
        format!(
            "- {} --[{} · {}/{}]--> {}",
            edge.from,
            label,
            edge.kind.as_str(),
            edge.status.as_str(),
            edge.to
        )
    }
}

fn format_topology_result(topology: &SessionTopology) -> String {
    let node_count = topology.nodes.len();
    let edge_count = topology.edges.len();
    let prefix =
        format!("网络拓扑已更新（共 {node_count} 个节点，{edge_count} 条关系）：\n");
    let hint = "\n后续仅传入新增或变化的节点与边即可（节点 id 保持稳定）。";

    let mut body = String::new();
    for (index, node) in topology.nodes.iter().enumerate() {
        if index > 0 {
            body.push('\n');
        }
        body.push_str(&node_line(node));
    }
    if !topology.nodes.is_empty() && !topology.edges.is_empty() {
        body.push_str("\n\n");
    }
    for (index, edge) in topology.edges.iter().enumerate() {
        if index > 0 {
            body.push('\n');
        }
        body.push_str(&edge_line(edge));
    }

    let full = format!("{prefix}{body}{hint}");
    if full.chars().count() <= MAX_OUTPUT_CHARS {
        return full;
    }
    let marker = "\n…（清单过长已截断，完整拓扑见路径图）";
    let overhead =
        prefix.chars().count() + hint.chars().count() + marker.chars().count() + 2;
    let budget = MAX_OUTPUT_CHARS.saturating_sub(overhead);
    let truncated = truncate_output(&body, budget);
    format!("{prefix}{truncated}{marker}{hint}")
}

#[async_trait]
impl Tool for UpdateTopologyTool {
    fn name(&self) -> &str {
        UPDATE_TOPOLOGY_TOOL_NAME
    }

    fn description(&self) -> &str {
        "Maintain the network/attack topology graph shown to the user in the Path Map's 网络拓扑 view. Use it throughout reconnaissance and exploitation in internal/Active Directory engagements: record domains, domain controllers (DC), hosts, networks/subnets, users, groups, credentials (hashes/tickets/ccache), vulnerabilities, flags and the relationships or attack edges between them (e.g. WriteOwner, WriteDACL, GenericWrite, AS-REP roasting, Kerberoasting, RBCD, S4U2Proxy, SMB/WinRM/LDAP access, group membership, trusts). Calls are incremental: send only new or changed nodes and edges. Nodes are upserted by stable `id` (only explicitly provided fields change); edges are upserted by (`from`, `to`, `label`) and accept node ids, labels, hostnames or IPs as endpoints. Update promptly when you discover a new host, account, credential, privilege or attack path. Use `remove_nodes` / `remove_edges` to correct mistakes and `clear: true` to reset the graph for a new target. Main agent only — subagents should report hosts/edges to the parent instead."
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "title": {
                    "type": "string",
                    "description": "Optional title for the topology graph (e.g. the target domain `sec.lab`); max 200 chars. Empty string clears it."
                },
                "nodes": {
                    "type": "array",
                    "description": "Nodes to add or update (upsert by `id`). Send only new or changed nodes; omitted fields keep their previous values.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {
                                "type": "string",
                                "description": "Stable unique node id (max 80 chars, no control characters), e.g. `domain:sec.lab`, `dc:AD.sec.lab`, `host:MHTLV1`, `user:GATE$`, `cred:gate-ccache`, `flag:admin-desktop`."
                            },
                            "label": {
                                "type": "string",
                                "description": "Display label (max 120 chars). Defaults to the id when the node is created."
                            },
                            "kind": {
                                "type": "string",
                                "enum": ["domain", "dc", "host", "network", "user", "group", "credential", "vuln", "flag", "other"],
                                "description": "Node kind (default `other`; aliases such as server/account/ticket are accepted)."
                            },
                            "ip": {
                                "type": "string",
                                "description": "IPv4/IPv6 address of the host/DC."
                            },
                            "hostname": {
                                "type": "string",
                                "description": "Hostname or FQDN (e.g. `AD.sec.lab`)."
                            },
                            "domain": {
                                "type": "string",
                                "description": "AD/Windows domain the node belongs to."
                            },
                            "os": {
                                "type": "string",
                                "description": "Operating system, if known."
                            },
                            "services": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Exposed/accessible services (e.g. SMB, LDAP, Kerberos, WinRM, RDP). Array of strings or a comma/newline separated string; max 30."
                            },
                            "status": {
                                "type": "string",
                                "enum": ["unknown", "discovered", "compromised", "controlled", "blocked"],
                                "description": "Node status (default `unknown`). Use `controlled` for fully controlled hosts/domain admin, `compromised` for exploited access."
                            },
                            "notes": {
                                "type": "string",
                                "description": "Free-form notes/findings (max 600 chars)."
                            },
                            "tags": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Tags (e.g. `dc`, `kerberoastable`, `unconstrained-delegation`, `flag`); array of strings or a comma/newline separated string; max 20."
                            }
                        },
                        "required": ["id"]
                    }
                },
                "edges": {
                    "type": "array",
                    "description": "Directed relationships/attack edges to add or update (upsert by `from` + `to` + case-insensitive `label`). Send only new or changed edges.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "from": {
                                "type": "string",
                                "description": "Source node id, label, hostname or IP (must resolve to an existing/added node)."
                            },
                            "to": {
                                "type": "string",
                                "description": "Target node id, label, hostname or IP (must resolve to an existing/added node)."
                            },
                            "label": {
                                "type": "string",
                                "description": "Edge label/technique (e.g. `WriteOwner`, `GenericWrite`, `AS-REP`, `RBCD`, `S4U2Proxy`, `MemberOf`); max 140 chars. Also accepts `technique` or `action`."
                            },
                            "kind": {
                                "type": "string",
                                "enum": ["attack", "network", "membership", "trust", "other"],
                                "description": "Edge kind (default `attack`). `membership` for group membership, `trust` for domain trust/delegation, `network` for reachability."
                            },
                            "status": {
                                "type": "string",
                                "enum": ["confirmed", "potential", "attempted", "failed"],
                                "description": "Edge status (default `confirmed`). Use `potential` for suspected paths and `failed` for blocked attempts."
                            },
                            "notes": {
                                "type": "string",
                                "description": "Optional edge notes/evidence (max 300 chars)."
                            }
                        },
                        "required": ["from", "to"]
                    }
                },
                "remove_nodes": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Delete nodes by id (preferred), label, hostname or IP. All adjacent edges are removed too."
                },
                "remove_edges": {
                    "type": "array",
                    "description": "Delete directed edges between two endpoints. Provide `label` to delete only that labelled edge; omit it to delete all edges between the pair.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "from": { "type": "string", "description": "Source node id, label, hostname or IP." },
                            "to": { "type": "string", "description": "Target node id, label, hostname or IP." },
                            "label": { "type": "string", "description": "Optional edge label; when provided only the matching label is removed." }
                        },
                        "required": ["from", "to"]
                    }
                },
                "clear": {
                    "type": "boolean",
                    "description": "Reset the topology to an empty graph before applying any other fields in this call. Use when starting a new target/engagement."
                }
            }
        })
    }

    /// Any input carrying topology mutation fields writes the persisted session topology, so
    /// Plan mode must gate it like any other write. Inputs without any mutation field are
    /// rejected by `parse_topology_input` before any state change.
    fn is_read_only(&self, input: &Value) -> bool {
        !input.as_object().is_some_and(|object| {
            object.keys().any(|key| {
                matches!(
                    key.as_str(),
                    "title" | "nodes" | "edges" | "remove_nodes" | "remove_edges" | "clear"
                )
            })
        })
    }

    /// Topology updates must be applied in call order (each call merges into the prior graph).
    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        false
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        // The topology belongs to the main agent. Subagents (including forked ones that inherit
        // the parent's tool registry) report hosts/edges to their parent instead.
        let depth = ctx
            .parent_agent
            .as_ref()
            .map(|parent| parent.agent_depth)
            .unwrap_or(0);
        let caller_is_main = ctx
            .caller_id
            .as_deref()
            .map(str::trim)
            .is_none_or(|id| id.is_empty() || id == "main");
        if depth > 0 || !caller_is_main {
            return Ok(ToolResult::error(
                "`update_topology` is only available to the main agent; subagents should report hosts/edges to the parent instead.",
            ));
        }

        let target = persistence_target(ctx);
        let existing = target
            .as_ref()
            .and_then(|(dir, session_id)| topology::load_topology(dir, session_id));
        let parsed = match topology::parse_topology_input(&input, existing.as_ref()) {
            Ok(topology) => topology,
            Err(err) => return Ok(ToolResult::error(format!("invalid topology: {err}"))),
        };
        let empty = parsed.nodes.is_empty() && parsed.edges.is_empty();

        if let Some((dir, session_id)) = &target {
            let result = if empty {
                topology::delete_topology(dir, session_id)
            } else {
                topology::save_topology(dir, session_id, &parsed)
            };
            if let Err(err) = result {
                tracing::warn!(
                    session_id = %session_id,
                    %err,
                    "failed to persist session topology"
                );
                return Ok(ToolResult::error(format!(
                    "failed to persist session topology: {err}"
                )));
            }
        }
        if let Some(tx) = &ctx.subagent_event_tx {
            let _ = tx.send(AgentEvent::TopologyUpdate { topology: parsed.clone() });
        }

        if empty {
            return Ok(ToolResult::ok("网络拓扑已清空。").with_summary("网络拓扑已清空"));
        }
        let content = format_topology_result(&parsed);
        let summary = format!(
            "网络拓扑 {} 节点 · {} 关系",
            parsed.nodes.len(),
            parsed.edges.len()
        );
        Ok(ToolResult::ok(content).with_summary(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::registry::AgentRegistry;
    use crate::agents::runtime::ParentAgentState;
    use crate::agents::testing::{ScriptedProvider, TempDir, parent_context};
    use crate::tools::registry::ToolRegistry;
    use crate::topology::{
        MAX_EDGE_LABEL_CHARS, MAX_EDGE_NOTE_CHARS, MAX_NODE_ID_CHARS, MAX_NODE_LABEL_CHARS,
        MAX_NOTE_CHARS, MAX_SERVICES, MAX_TAGS,
    };
    use serde_json::json;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn base_ctx(
        caller: Option<&str>,
        tx: Option<mpsc::UnboundedSender<AgentEvent>>,
        parent: Option<Arc<ParentAgentState>>,
    ) -> ToolContext {
        ToolContext {
            caller_id: caller.map(str::to_string),
            session_id: Some("sess-1".into()),
            project_id: None,
            cwd: PathBuf::from("."),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 30_000,
            tool_output_dir: std::env::temp_dir(),
            parent_agent: parent,
            parent_tool_use_id: None,
            subagent_event_tx: tx,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        }
    }

    fn parent_state(dir: &Path, session_id: &str, depth: u32) -> Arc<ParentAgentState> {
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let agents = AgentRegistry::with_user_dir(dir, None);
        let mut parent = parent_context(provider, ToolRegistry::new(), dir, agents);
        parent.session_id = session_id.to_string();
        parent.session_dir = dir.join("sessions");
        parent.agent_depth = depth;
        Arc::new(ParentAgentState::from_context(&parent))
    }

    #[test]
    fn update_topology_schema_and_flags() {
        let tool = UpdateTopologyTool::new();
        assert_eq!(tool.name(), UPDATE_TOPOLOGY_TOOL_NAME);
        assert!(
            !tool.is_read_only(&json!({"nodes": [{"id": "a"}]})),
            "topology updates write session state"
        );
        assert!(!tool.is_read_only(&json!({"clear": true})));
        assert!(!tool.is_read_only(&json!({"title": "x"})));
        assert!(!tool.is_concurrency_safe(&json!({})));
        assert!(!tool.should_defer());
        assert!(tool.description().contains("WriteOwner"));
        assert!(tool.description().contains("S4U2Proxy"));
        assert!(tool.description().contains("Main agent only"));
        assert!(!tool.description().contains("update_plan"));

        let schema = tool.input_schema();
        assert_eq!(schema["type"], "object");
        assert!(schema.get("required").is_none(), "root has no required fields: {schema}");
        for key in [
            "title",
            "nodes",
            "edges",
            "remove_nodes",
            "remove_edges",
            "clear",
        ] {
            assert!(schema["properties"].get(key).is_some(), "schema missing {key}");
        }
        let node = &schema["properties"]["nodes"]["items"];
        assert_eq!(node["required"], json!(["id"]));
        assert_eq!(
            node["properties"]["kind"]["enum"],
            json!(["domain", "dc", "host", "network", "user", "group", "credential", "vuln", "flag", "other"])
        );
        assert_eq!(
            node["properties"]["status"]["enum"],
            json!(["unknown", "discovered", "compromised", "controlled", "blocked"])
        );
        assert_eq!(node["properties"]["services"]["type"], "array");
        assert_eq!(node["properties"]["services"]["items"]["type"], "string");
        assert_eq!(node["properties"]["tags"]["type"], "array");
        let edge = &schema["properties"]["edges"]["items"];
        assert_eq!(edge["required"], json!(["from", "to"]));
        assert_eq!(
            edge["properties"]["kind"]["enum"],
            json!(["attack", "network", "membership", "trust", "other"])
        );
        assert_eq!(
            edge["properties"]["status"]["enum"],
            json!(["confirmed", "potential", "attempted", "failed"])
        );
        assert_eq!(
            schema["properties"]["remove_edges"]["items"]["required"],
            json!(["from", "to"])
        );
        assert_eq!(schema["properties"]["clear"]["type"], "boolean");
        assert_eq!(schema["properties"]["remove_nodes"]["items"]["type"], "string");
        assert_eq!(MAX_NODE_ID_CHARS, 80);
        assert_eq!(MAX_NODE_LABEL_CHARS, 120);
        assert_eq!(MAX_NOTE_CHARS, 600);
        assert_eq!(MAX_SERVICES, 30);
        assert_eq!(MAX_TAGS, 20);
        assert_eq!(MAX_EDGE_LABEL_CHARS, 140);
        assert_eq!(MAX_EDGE_NOTE_CHARS, 300);
    }

    #[tokio::test]
    async fn update_topology_emits_event_and_formats_graph() {
        let tool = UpdateTopologyTool::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let result = tool
            .call(
                json!({
                    "title": "sec.lab",
                    "nodes": [
                        {"id": "dc", "label": "AD.sec.lab", "kind": "dc", "ip": "192.168.111.10", "status": "discovered"},
                        {"id": "gate", "label": "GATE$", "kind": "user", "status": "compromised"}
                    ],
                    "edges": [
                        {"from": "gate", "to": "dc", "label": "RBCD", "kind": "acl", "status": "verified"}
                    ]
                }),
                &base_ctx(Some("main"), Some(tx), None),
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("网络拓扑已更新（共 2 个节点，1 条关系）："));
        assert!(result.content.contains("- [dc/discovered] AD.sec.lab (dc) ip=192.168.111.10"));
        assert!(result.content.contains("- [user/compromised] GATE$ (gate)"));
        assert!(result.content.contains("- gate --[RBCD · attack/confirmed]--> dc"));
        assert!(result.content.contains("后续仅传入新增或变化的节点与边即可"));
        assert_eq!(result.summary.as_deref(), Some("网络拓扑 2 节点 · 1 关系"));

        match rx.recv().await.expect("topology event") {
            AgentEvent::TopologyUpdate { topology } => {
                assert_eq!(topology.title.as_deref(), Some("sec.lab"));
                assert_eq!(topology.nodes.len(), 2);
                assert_eq!(topology.edges.len(), 1);
                assert_eq!(topology.edges[0].kind, topology::TopologyEdgeKind::Attack);
                assert_eq!(topology.edges[0].status, topology::TopologyEdgeStatus::Confirmed);
                assert!(topology.updated_at_ms > 0);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn update_topology_rejects_invalid_input_and_subagents() {
        let tool = UpdateTopologyTool::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let result = tool
            .call(
                json!({"edges": [{"from": "ghost", "to": "ghost"}]}),
                &base_ctx(Some("main"), Some(tx.clone()), None),
            )
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.starts_with("invalid topology: "), "{}", result.content);
        assert!(result.content.contains("unknown node `ghost`"));
        assert!(rx.try_recv().is_err());

        // Subagent caller id -> rejected, no event.
        let result = tool
            .call(
                json!({"nodes": [{"id": "a"}]}),
                &base_ctx(Some("a123456"), Some(tx.clone()), None),
            )
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("only available to the main agent"));
        assert!(result.content.contains("report hosts/edges to the parent"));
        assert!(rx.try_recv().is_err());

        // Depth > 0 -> rejected even with caller id "main".
        let dir = TempDir::new("topology-subagent");
        let depth_parent = parent_state(dir.path(), "sess-1", 1);
        let result = tool
            .call(
                json!({"nodes": [{"id": "a"}]}),
                &base_ctx(Some("main"), Some(tx), Some(depth_parent)),
            )
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("only available to the main agent"));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn update_topology_persists_merges_and_clears_with_parent() {
        let dir = TempDir::new("topology-persist");
        let parent = parent_state(dir.path(), "sess-1", 0);
        let tool = UpdateTopologyTool::new();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let result = tool
            .call(
                json!({
                    "title": "sec.lab",
                    "nodes": [
                        {"id": "mhtlv1", "label": "MHTLV1", "kind": "host", "ip": "192.168.111.21", "status": "controlled"},
                        {"id": "gate", "label": "GATE$", "kind": "user", "status": "discovered", "notes": "service account"}
                    ],
                    "edges": [{"from": "MHTLV1", "to": "GATE$", "label": "WriteOwner", "notes": "GenericWrite"}]
                }),
                &base_ctx(Some("main"), Some(tx), Some(Arc::clone(&parent))),
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        let stored = topology::load_topology(&dir.path().join("sessions"), "sess-1")
            .expect("topology persisted");
        assert_eq!(stored.nodes.len(), 2);
        assert_eq!(stored.edges.len(), 1);
        match rx.recv().await.expect("event") {
            AgentEvent::TopologyUpdate { topology } => assert_eq!(topology.nodes.len(), 2),
            other => panic!("unexpected event: {other:?}"),
        }

        // Incremental call loads the persisted graph and keeps omitted fields.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let result = tool
            .call(
                json!({
                    "nodes": [{"id": "gate", "status": "compromised"}],
                    "edges": [
                        {"from": "GATE$", "to": "MHTLV1", "label": "AS-REP", "status": "attempted"},
                        {"from": "MHTLV1", "to": "GATE$", "label": "WriteOwner", "status": "attempted"}
                    ]
                }),
                &base_ctx(Some("main"), Some(tx), Some(Arc::clone(&parent))),
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        let stored = topology::load_topology(&dir.path().join("sessions"), "sess-1")
            .expect("topology persisted");
        assert_eq!(stored.nodes.len(), 2);
        let gate = stored.nodes.iter().find(|node| node.id == "gate").unwrap();
        assert_eq!(gate.status, topology::TopologyNodeStatus::Compromised);
        assert_eq!(gate.notes.as_deref(), Some("service account"));
        assert_eq!(stored.edges.len(), 2);
        let write_owner = stored
            .edges
            .iter()
            .find(|edge| edge.label == "WriteOwner")
            .unwrap();
        assert_eq!(write_owner.from, "mhtlv1");
        assert_eq!(write_owner.to, "gate");
        assert_eq!(write_owner.status, topology::TopologyEdgeStatus::Attempted);
        match rx.recv().await.expect("event") {
            AgentEvent::TopologyUpdate { topology } => {
                assert_eq!(topology.edges.len(), 2);
                assert_eq!(topology.nodes.len(), 2);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // Clearing deletes the persisted file and still emits an empty topology event.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let result = tool
            .call(
                json!({"clear": true}),
                &base_ctx(Some("main"), Some(tx), Some(parent)),
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert_eq!(result.content, "网络拓扑已清空。");
        assert_eq!(result.summary.as_deref(), Some("网络拓扑已清空"));
        assert!(topology::load_topology(&dir.path().join("sessions"), "sess-1").is_none());
        match rx.recv().await.expect("clear event") {
            AgentEvent::TopologyUpdate { topology } => {
                assert!(topology.nodes.is_empty());
                assert!(topology.edges.is_empty());
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn update_topology_reports_persist_failure_and_does_not_emit_event() {
        let dir = TempDir::new("topology-persist-failure");
        // Make `<session_dir>` a regular file so creating the topology file fails.
        std::fs::write(dir.path().join("sessions"), b"not a directory").unwrap();
        let parent = parent_state(dir.path(), "sess-fail", 0);
        let tool = UpdateTopologyTool::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let result = tool
            .call(
                json!({"nodes": [{"id": "a"}]}),
                &base_ctx(Some("main"), Some(tx), Some(parent)),
            )
            .await
            .unwrap();
        assert!(result.is_error, "persist failure must not be reported as success: {}", result.content);
        assert!(result.content.contains("failed to persist session topology"), "{}", result.content);
        assert!(rx.try_recv().is_err(), "no topology event on persist failure");
    }

    #[test]
    fn topology_output_truncation_keeps_hint() {
        let long_label = "长".repeat(500);
        let mut nodes = Vec::new();
        for index in 0..100 {
            nodes.push(json!({
                "id": format!("n{index}"),
                "label": long_label,
                "kind": "host",
                "ip": format!("10.0.0.{index}")
            }));
        }
        let parsed = topology::parse_topology_input(&json!({"nodes": nodes}), None).unwrap();
        let out = format_topology_result(&parsed);
        assert!(out.chars().count() <= MAX_OUTPUT_CHARS);
        assert!(out.contains("清单过长已截断"));
        assert!(out.ends_with("后续仅传入新增或变化的节点与边即可（节点 id 保持稳定）。"));
    }
}
