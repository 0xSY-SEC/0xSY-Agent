//! `update_topology` — the session's incremental network/attack topology graph (rendered in
//! the Web console's "网络拓扑" view inside the Path Map panel).
//!
//! Any agent (including subagents) may add/update the title, nodes and edges; only the main
//! agent may clear the graph or remove entries. The tool merges the model-supplied nodes/edges
//! into the persisted session topology under a per-session lock, emits
//! [`AgentEvent::TopologyUpdate`] on the current run's event channel (the Web runner merges the
//! snapshot into the persisted graph under the same lock and publishes a `topology` session SSE
//! event), and echoes a compact node/edge summary back to the model.

use crate::core::events::AgentEvent;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::topology::{self, SessionTopology, TopologyEdge, TopologyNode};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::path::PathBuf;

/// Model-facing name of the tool.
pub const UPDATE_TOPOLOGY_TOOL_NAME: &str = "update_topology";

const MAX_OUTPUT_CHARS: usize = 12_000;

/// Built-in `update_topology` tool. Shared by the main agent and subagents (subagents may only
/// add/update the title, nodes and edges; clear/remove is main-agent only).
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

/// Load → merge → persist one `update_topology` input. The caller holds the per-session
/// topology lock around this function when the session topology is persisted, so parallel
/// subagents cannot lose each other's updates. Emits [`AgentEvent::TopologyUpdate`] only after
/// the persisted state changed successfully.
fn apply_topology_update(
    input: &Value,
    ctx: &ToolContext,
    target: Option<&(PathBuf, String)>,
) -> Result<(SessionTopology, bool), ToolResult> {
    let existing = target
        .and_then(|(dir, session_id)| topology::load_topology(dir, session_id));
    let parsed = match topology::parse_topology_input(input, existing.as_ref()) {
        Ok(topology) => topology,
        Err(err) => return Err(ToolResult::error(format!("invalid topology: {err}"))),
    };
    let empty = parsed.nodes.is_empty() && parsed.edges.is_empty();

    if let Some((dir, session_id)) = target {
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
            return Err(ToolResult::error(format!(
                "failed to persist session topology: {err}"
            )));
        }
    }
    if let Some(tx) = &ctx.subagent_event_tx {
        let _ = tx.send(AgentEvent::TopologyUpdate { topology: parsed.clone() });
    }
    Ok((parsed, empty))
}

#[async_trait]
impl Tool for UpdateTopologyTool {
    fn name(&self) -> &str {
        UPDATE_TOPOLOGY_TOOL_NAME
    }

    fn description(&self) -> &str {
        "Maintain the network/attack topology graph shown to the user in the Path Map's 网络拓扑 view. Use it throughout reconnaissance and exploitation in internal/Active Directory engagements: record domains, domain controllers (DC), hosts, networks/subnets, users, groups, credentials (hashes/tickets/ccache), vulnerabilities, flags and the relationships or attack edges between them (e.g. WriteOwner, WriteDACL, GenericWrite, AS-REP roasting, Kerberoasting, RBCD, S4U2Proxy, SMB/WinRM/LDAP access, group membership, trusts). Calls are incremental: send only new or changed nodes and edges. Nodes are upserted by stable `id` (only explicitly provided fields change); edges are upserted by (`from`, `to`, `label`) and accept node ids, labels, hostnames or IPs as endpoints. Update promptly when you discover a new host, subnet, domain, account, credential, vulnerability, privilege or attack path. Any agent (including subagents) should call it incrementally when discovering hosts, subnets, credentials, vulnerabilities or attack edges; only the main agent may use `remove_nodes` / `remove_edges` to correct mistakes or `clear: true` to reset the graph for a new target (subagents may only add/update `title`, `nodes` and `edges`)."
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

    /// Any input carrying an effective topology mutation writes the persisted session
    /// topology, so Plan mode must gate it like any other write. This mirrors
    /// `parse_topology_input`'s action semantics rather than mere key presence: `clear: false`,
    /// empty arrays and malformed fields are no-ops (or rejected before any write) and count
    /// as read-only; `clear: true`, any `title` string/null (including clearing) and any
    /// non-empty `nodes`/`edges`/`remove_nodes`/`remove_edges` array are writes.
    fn is_read_only(&self, input: &Value) -> bool {
        let Some(object) = input.as_object() else {
            return true;
        };
        let clear = object.get("clear").and_then(Value::as_bool) == Some(true);
        let title = matches!(object.get("title"), Some(Value::String(_)) | Some(Value::Null));
        let non_empty_array = |key: &str| {
            object
                .get(key)
                .and_then(Value::as_array)
                .is_some_and(|items| !items.is_empty())
        };
        let mutating = clear
            || title
            || non_empty_array("nodes")
            || non_empty_array("edges")
            || non_empty_array("remove_nodes")
            || non_empty_array("remove_edges");
        !mutating
    }

    /// Topology updates must be applied in call order (each call merges into the prior graph).
    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        false
    }

    /// Clearing an existing graph or removing nodes / edges is a medium-risk operation. The
    /// session scope distinguishes `clear` from removals so approving one does not allow the
    /// other. `clear` is only destructive when the session already has a persisted topology
    /// and the request does not carry a complete replacement node list.
    fn risk_assessment(&self, input: &Value, ctx: &ToolContext) -> Option<crate::tools::risk::RiskHit> {
        let object = input.as_object()?;
        let non_empty_array = |key: &str| {
            object.get(key).and_then(Value::as_array).is_some_and(|items| !items.is_empty())
        };
        let clear_requested = object.get("clear").and_then(Value::as_bool) == Some(true);
        let has_complete_nodes = non_empty_array("nodes");
        let existing_topology = if clear_requested && !has_complete_nodes {
            persistence_target(ctx)
                .and_then(|(dir, session_id)| topology::load_topology(&dir, &session_id))
                .is_some()
        } else {
            false
        };
        let cleared = clear_requested && existing_topology && !has_complete_nodes;
        let removes_nodes = non_empty_array("remove_nodes");
        let removes_edges = non_empty_array("remove_edges");
        if !cleared && !removes_nodes && !removes_edges {
            return None;
        }
        let (reason, target) = if cleared {
            ("清空拓扑图", "clear")
        } else if removes_nodes && removes_edges {
            ("删除拓扑节点和边", "remove_nodes_edges")
        } else if removes_nodes {
            ("删除拓扑节点", "remove_nodes")
        } else {
            ("删除拓扑边", "remove_edges")
        };
        Some(crate::tools::risk::RiskHit::new(
            crate::tools::risk::RiskLevel::Medium,
            crate::tools::risk::RiskCategory::Delete,
            reason,
            target,
        ))
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        // Any agent may add/update the topology; only the main agent may clear or remove
        // entries. Subagents (including forked ones) are detected by their agent depth or
        // caller id.
        let depth = ctx
            .parent_agent
            .as_ref()
            .map(|parent| parent.agent_depth)
            .unwrap_or(0);
        let caller_is_main = depth == 0
            && ctx
                .caller_id
                .as_deref()
                .map(str::trim)
                .is_none_or(|id| id.is_empty() || id == "main");
        if !caller_is_main {
            let destructive = input
                .get("clear")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || input.get("remove_nodes").is_some_and(|value| !value.is_null())
                || input.get("remove_edges").is_some_and(|value| !value.is_null());
            if destructive {
                return Ok(ToolResult::error(
                    "subagents may only add or update nodes and edges (`title`, `nodes`, `edges`); `clear`, `remove_nodes` and `remove_edges` are reserved for the main agent.",
                ));
            }
        }

        let target = persistence_target(ctx);
        let result = match &target {
            Some((dir, session_id)) => topology::with_session_topology_lock(dir, session_id, || {
                apply_topology_update(&input, ctx, target.as_ref())
            }),
            None => apply_topology_update(&input, ctx, None),
        };
        let (parsed, empty) = match result {
            Ok(value) => value,
            Err(error) => return Ok(error),
        };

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
    fn update_topology_is_read_only_reflects_effective_mutation_semantics() {
        let tool = UpdateTopologyTool::new();
        // No-ops and inputs rejected before any write are read-only.
        for input in [
            json!({}),
            json!({"clear": false}),
            json!({"clear": null}),
            json!({"clear": "not-a-bool"}),
            json!({"nodes": []}),
            json!({"edges": []}),
            json!({"remove_nodes": []}),
            json!({"remove_edges": []}),
            json!({"nodes": "not-an-array"}),
            json!({"title": 5}),
            json!({"unknown": true}),
            json!([1, 2, 3]),
        ] {
            assert!(tool.is_read_only(&input), "expected read-only for {input}");
        }
        // Every effective mutation (including clearing the title or resetting the graph) is a write.
        for input in [
            json!({"clear": true}),
            json!({"title": "sec.lab"}),
            json!({"title": ""}),
            json!({"title": null}),
            json!({"nodes": [{"id": "host:a"}]}),
            json!({"edges": [{"from": "a", "to": "b"}]}),
            json!({"remove_nodes": ["host:a"]}),
            json!({"remove_edges": [{"from": "a", "to": "b"}]}),
            json!({"clear": false, "nodes": [{"id": "host:a"}]}),
        ] {
            assert!(!tool.is_read_only(&input), "expected write for {input}");
        }
    }

    #[test]
    fn update_topology_risk_assessment_gates_clear_and_removals() {
        let tool = UpdateTopologyTool::new();
        let ctx = ToolContext {
            caller_id: Some("main".into()),
            session_id: None,
            project_id: None,
            cwd: std::env::temp_dir(),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 1_000,
            tool_output_dir: std::env::temp_dir(),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        };
        // Pure additions / title / empty inputs are not gated.
        assert_eq!(tool.risk_assessment(&json!({"nodes": [{"id": "a"}]}), &ctx), None);
        assert_eq!(tool.risk_assessment(&json!({"title": "x"}), &ctx), None);
        assert_eq!(tool.risk_assessment(&json!({"clear": false}), &ctx), None);
        assert_eq!(tool.risk_assessment(&json!({"remove_nodes": []}), &ctx), None);
        assert_eq!(tool.risk_assessment(&json!({}), &ctx), None);
        // clear without a persisted topology (or with a complete replacement node list) is
        // not destructive and does not prompt.
        assert_eq!(tool.risk_assessment(&json!({"clear": true}), &ctx), None);
        assert_eq!(
            tool.risk_assessment(&json!({"clear": true, "nodes": [{"id": "host:b"}]}), &ctx),
            None
        );
        // remove_nodes / remove_edges are medium deletions with distinct scopes.
        let nodes = tool.risk_assessment(&json!({"remove_nodes": ["a", "b"]}), &ctx).unwrap();
        assert_eq!(nodes.reason, "删除拓扑节点");
        assert_eq!(nodes.scope, "delete:remove_nodes");
        let edges = tool.risk_assessment(&json!({"remove_edges": [{"from": "a", "to": "b"}]}), &ctx).unwrap();
        assert_eq!(edges.reason, "删除拓扑边");
        assert_eq!(edges.scope, "delete:remove_edges");
        let both = tool
            .risk_assessment(&json!({"remove_nodes": ["a"], "remove_edges": [{"from": "a", "to": "b"}]}), &ctx)
            .unwrap();
        assert_eq!(both.reason, "删除拓扑节点和边");
        assert_eq!(both.scope, "delete:remove_nodes_edges");

        // When the session already has a persisted topology, clear prompts unless the
        // request also supplies a complete replacement node list.
        let dir = TempDir::new("topo-risk-clear");
        let sessions = dir.path().join("sessions");
        let existing: SessionTopology =
            serde_json::from_value(json!({"nodes": [{"id": "host:a"}]})).unwrap();
        topology::save_topology(&sessions, "sess-1", &existing).unwrap();
        let persisted_ctx = base_ctx(Some("main"), None, Some(parent_state(dir.path(), "sess-1", 0)));
        let clear = tool.risk_assessment(&json!({"clear": true}), &persisted_ctx).unwrap();
        assert_eq!(clear.level, crate::tools::risk::RiskLevel::Medium);
        assert_eq!(clear.category, crate::tools::risk::RiskCategory::Delete);
        assert_eq!(clear.reason, "清空拓扑图");
        assert_eq!(clear.scope, "delete:clear");
        assert_eq!(
            tool.risk_assessment(&json!({"clear": true, "nodes": [{"id": "host:b"}]}), &persisted_ctx),
            None
        );
        // clear with an empty node list is still a destructive clear.
        assert!(tool.risk_assessment(&json!({"clear": true, "nodes": []}), &persisted_ctx).is_some());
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
        assert!(tool.is_read_only(&json!({"clear": false})));
        assert!(tool.is_read_only(&json!({"nodes": []})));
        assert!(!tool.is_concurrency_safe(&json!({})));
        assert!(!tool.should_defer());
        assert!(tool.description().contains("WriteOwner"));
        assert!(tool.description().contains("S4U2Proxy"));
        assert!(tool.description().contains("including subagents"));
        assert!(tool.description().contains("only the main agent may"));
        assert!(!tool.description().contains("Main agent only"));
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
    async fn update_topology_rejects_invalid_input_and_subagent_clear_or_remove() {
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

        // Subagents may add/update nodes and edges, but clear/remove is main-agent only.
        for input in [
            json!({"clear": true}),
            json!({"remove_nodes": ["a"]}),
            json!({"remove_edges": [{"from": "a", "to": "a"}]}),
        ] {
            let result = tool
                .call(input, &base_ctx(Some("a123456"), Some(tx.clone()), None))
                .await
                .unwrap();
            assert!(result.is_error, "{}", result.content);
            assert!(
                result.content.contains("subagents may only add or update nodes and edges"),
                "{}",
                result.content
            );
            assert!(result.content.contains("reserved for the main agent"), "{}", result.content);
            assert!(rx.try_recv().is_err(), "rejected subagent calls must not emit events");
        }

        // Depth > 0 is a subagent even when the caller id says "main": adding works, clearing is
        // rejected and leaves the persisted graph untouched.
        let dir = TempDir::new("topology-subagent");
        let depth_parent = parent_state(dir.path(), "sess-1", 1);
        let result = tool
            .call(
                json!({"nodes": [{"id": "a", "label": "A", "kind": "host"}]}),
                &base_ctx(Some("main"), Some(tx.clone()), Some(Arc::clone(&depth_parent))),
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("- [host/unknown] A (a)"));
        match rx.try_recv().expect("subagent topology event") {
            AgentEvent::TopologyUpdate { topology } => {
                assert_eq!(topology.nodes.len(), 1);
                assert_eq!(topology.nodes[0].id, "a");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        let stored = topology::load_topology(&dir.path().join("sessions"), "sess-1")
            .expect("subagent topology persisted");
        assert_eq!(stored.nodes.len(), 1);

        let result = tool
            .call(
                json!({"clear": true}),
                &base_ctx(Some("main"), Some(tx), Some(depth_parent)),
            )
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("reserved for the main agent"), "{}", result.content);
        assert!(rx.try_recv().is_err());
        assert!(
            topology::load_topology(&dir.path().join("sessions"), "sess-1").is_some(),
            "rejected clear must not delete the persisted topology"
        );
    }

    #[tokio::test]
    async fn update_topology_subagent_can_add_nodes_and_edges() {
        let dir = TempDir::new("topology-subagent-add");
        let parent = parent_state(dir.path(), "sess-sub", 1);
        let tool = UpdateTopologyTool::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let result = tool
            .call(
                json!({
                    "title": "sec.lab",
                    "nodes": [
                        {"id": "host:web01", "label": "WEB01", "kind": "host", "ip": "10.0.0.5", "status": "discovered"},
                        {"id": "cred:web01", "label": "WEB01 admin hash", "kind": "credential"}
                    ],
                    "edges": [
                        {"from": "host:web01", "to": "cred:web01", "label": "dump-lsass", "kind": "attack"}
                    ]
                }),
                &base_ctx(Some("a123456"), Some(tx), Some(Arc::clone(&parent))),
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("网络拓扑已更新（共 2 个节点，1 条关系）："));
        match rx.try_recv().expect("subagent topology event") {
            AgentEvent::TopologyUpdate { topology } => {
                assert_eq!(topology.title.as_deref(), Some("sec.lab"));
                assert_eq!(topology.nodes.len(), 2);
                assert_eq!(topology.edges.len(), 1);
                assert_eq!(topology.edges[0].from, "host:web01");
                assert_eq!(topology.edges[0].to, "cred:web01");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        let stored = topology::load_topology(&dir.path().join("sessions"), "sess-sub")
            .expect("subagent topology persisted");
        assert_eq!(stored.title.as_deref(), Some("sec.lab"));
        assert_eq!(stored.nodes.len(), 2);
        assert_eq!(stored.edges.len(), 1);

        // Incremental subagent upsert loads the persisted graph and keeps omitted fields.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let result = tool
            .call(
                json!({"nodes": [{"id": "host:web01", "status": "compromised"}]}),
                &base_ctx(Some("a123456"), Some(tx), Some(parent)),
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        let stored = topology::load_topology(&dir.path().join("sessions"), "sess-sub").unwrap();
        assert_eq!(stored.nodes.len(), 2);
        let web01 = stored.nodes.iter().find(|node| node.id == "host:web01").unwrap();
        assert_eq!(web01.status, topology::TopologyNodeStatus::Compromised);
        assert_eq!(web01.ip.as_deref(), Some("10.0.0.5"));
        match rx.try_recv().expect("subagent update event") {
            AgentEvent::TopologyUpdate { topology } => assert_eq!(topology.nodes.len(), 2),
            other => panic!("unexpected event: {other:?}"),
        }

        // Caller-id-only subagents (no parent snapshot) can also add nodes and emit events.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let result = tool
            .call(
                json!({"nodes": [{"id": "b", "label": "B", "kind": "host"}]}),
                &base_ctx(Some("a123456"), Some(tx), None),
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        match rx.try_recv().expect("caller-id subagent event") {
            AgentEvent::TopologyUpdate { topology } => {
                assert_eq!(topology.nodes.len(), 1);
                assert_eq!(topology.nodes[0].id, "b");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn update_topology_concurrent_subagent_updates_do_not_lose_nodes() {
        let dir = TempDir::new("topology-concurrent");
        let parent = parent_state(dir.path(), "sess-concurrent", 1);
        let tool = Arc::new(UpdateTopologyTool::new());
        let workers = 16usize;
        let mut handles = Vec::new();
        for index in 0..workers {
            let tool = Arc::clone(&tool);
            let parent = Arc::clone(&parent);
            handles.push(tokio::spawn(async move {
                let (tx, mut rx) = mpsc::unbounded_channel();
                let caller = format!("a-worker-{index}");
                let ctx = base_ctx(Some(&caller), Some(tx), Some(parent));
                let result = tool
                    .call(
                        json!({
                            "nodes": [
                                {"id": format!("host:{index}"), "label": format!("HOST{index}"), "kind": "host"},
                                {"id": format!("cred:{index}"), "label": format!("CRED{index}"), "kind": "credential"}
                            ],
                            "edges": [
                                {"from": format!("host:{index}"), "to": format!("cred:{index}"), "label": "owns"}
                            ]
                        }),
                        &ctx,
                    )
                    .await
                    .unwrap();
                assert!(!result.is_error, "{}", result.content);
                match rx.try_recv().expect("subagent event") {
                    AgentEvent::TopologyUpdate { topology } => {
                        assert!(topology.nodes.len() >= 2);
                        assert!(topology.edges.len() >= 1);
                        assert!(topology.nodes.iter().any(|node| node.id == format!("host:{index}")));
                        assert!(topology.nodes.iter().any(|node| node.id == format!("cred:{index}")));
                    }
                    other => panic!("unexpected event: {other:?}"),
                }
            }));
        }
        for handle in handles {
            handle.await.expect("concurrent worker task");
        }
        let stored = topology::load_topology(&dir.path().join("sessions"), "sess-concurrent")
            .expect("concurrent topology persisted");
        assert_eq!(
            stored.nodes.len(),
            workers * 2,
            "concurrent subagent updates must not lose nodes"
        );
        assert_eq!(
            stored.edges.len(),
            workers,
            "concurrent subagent updates must not lose edges"
        );
        for index in 0..workers {
            assert!(stored.nodes.iter().any(|node| node.id == format!("host:{index}")));
            assert!(stored.nodes.iter().any(|node| node.id == format!("cred:{index}")));
        }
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
