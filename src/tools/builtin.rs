//! Assembly of the built-in tool set.
//!
//! [`builtin_tools`] is the single source of truth for which tools ship with the agent and in
//! which order they are registered. The order is model-facing and part of the prompt-cache
//! prefix, so it must stay fixed: `bash`, `read`, `write`, `edit`, `glob`, `grep`, `agent`,
//! `skill`, `task_output`, `task_stop`, `send_message`, `browser`, the traffic tools
//! `traffic_query`, `traffic_get`, `traffic_replay`, then the memory tool `memory`, and finally
//! `web_search` and `web_fetch` (appended at the end in that order), then `site_map` (19th),
//! `traffic_annotate` (20th), `update_plan` (21st, the main agent's visible task plan),
//! `update_topology` (22nd, the main agent's network/attack topology graph), `blackboard`
//! (23rd, the session-wide shared findings board for the main agent and all subagents),
//! `coverage` (24th, the SRC-mode path coverage ledger), `js_analyze` (25th, JS
//! attack-surface intelligence extraction: endpoints -> sitemap, intel -> blackboard),
//! `asset_query` (26th, query the asset collection data layer), `domain_collect` (27th,
//! domain report: DNS / CT / Whois / status classification -> asset store), and
//! `company_query` (28th, Fengniao company info query), `domain_brute` (29th, domain
//! brute-force candidate generation/validation), `host_collide` (30th, virtual-host collision),
//! and `port_scan` (31st, naabu-based port scan import/verify).

use crate::assets::brute::DomainBruteTool;
use crate::assets::company_tool::CompanyQueryTool;
use crate::assets::due_diligence_tool::DueDiligenceTool;
use crate::assets::host_collide_tool::HostCollideTool;
use crate::assets::port_scan_tool::PortScanTool;
use crate::assets::tool::{AssetQueryTool, DomainCollectTool};
use crate::fetch::WebFetchTool;
use crate::search::WebSearchTool;
use crate::sitemap::SiteMapTool;
use crate::tools::bash::BashTool;
use crate::tools::blackboard::BlackboardTool;
use crate::tools::browser::BrowserTool;
use crate::tools::contract::Tool;
use crate::tools::coverage::CoverageTool;
use crate::tools::file_edit::EditTool;
use crate::tools::file_read::ReadTool;
use crate::tools::file_write::WriteTool;
use crate::tools::glob::GlobTool;
use crate::tools::grep::GrepTool;
use crate::tools::js_analyze::JsAnalyzeTool;
use crate::tools::memory::MemoryTool;
use crate::tools::send_message::SendMessageTool;
use crate::tools::skill::SkillTool;
use crate::tools::spawn_agent::SpawnAgentTool;
use crate::tools::task_output::TaskOutputTool;
use crate::tools::task_stop::TaskStopTool;
use crate::tools::traffic::{
    TrafficAnnotateTool, TrafficGetTool, TrafficQueryTool, TrafficReplayTool,
};
use crate::tools::update_plan::UpdatePlanTool;
use crate::tools::update_topology::UpdateTopologyTool;
use std::sync::Arc;

/// All built-in tools in their fixed registration order.
pub fn builtin_tools() -> Vec<Arc<dyn Tool>> {
    vec![
        Arc::new(BashTool::new()),
        Arc::new(ReadTool::new()),
        Arc::new(WriteTool::new()),
        Arc::new(EditTool::new()),
        Arc::new(GlobTool::new()),
        Arc::new(GrepTool::new()),
        Arc::new(SpawnAgentTool::new()),
        Arc::new(SkillTool::new()),
        Arc::new(TaskOutputTool::new()),
        Arc::new(TaskStopTool::new()),
        Arc::new(SendMessageTool::new()),
        Arc::new(BrowserTool::new()),
        Arc::new(TrafficQueryTool::new()),
        Arc::new(TrafficGetTool::new()),
        Arc::new(TrafficReplayTool::new()),
        Arc::new(MemoryTool::new()),
        Arc::new(WebSearchTool::new()),
        Arc::new(WebFetchTool::new()),
        Arc::new(SiteMapTool::new()),
        Arc::new(TrafficAnnotateTool::new()),
        Arc::new(UpdatePlanTool::new()),
        Arc::new(UpdateTopologyTool::new()),
        Arc::new(BlackboardTool::new()),
        Arc::new(CoverageTool::new()),
        Arc::new(JsAnalyzeTool::new()),
        Arc::new(AssetQueryTool::new()),
        Arc::new(DomainCollectTool::new()),
        Arc::new(CompanyQueryTool::new()),
        Arc::new(DomainBruteTool::new()),
        Arc::new(HostCollideTool::new()),
        Arc::new(PortScanTool::new()),
        Arc::new(DueDiligenceTool::new()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::registry::ToolRegistry;
    use serde_json::json;

    #[test]
    fn builtin_tools_have_fixed_order_and_unique_names() {
        let tools = builtin_tools();
        let names: Vec<&str> = tools.iter().map(|t| t.name()).collect();
        let all_names = vec![
            "bash", "read", "write", "edit", "glob", "grep", "agent", "skill", "task_output",
            "task_stop", "send_message", "browser", "traffic_query", "traffic_get",
            "traffic_replay", "memory", "web_search", "web_fetch", "site_map",
            "traffic_annotate", "update_plan", "update_topology", "blackboard", "coverage",
            "js_analyze", "asset_query", "domain_collect", "company_query",
            "domain_brute", "host_collide", "port_scan", "due_diligence",
        ];
        assert_eq!(names, all_names);
        assert_eq!(tools.len(), 32);

        let mut registry = ToolRegistry::new();
        for tool in tools {
            registry.register(tool);
        }
        assert_eq!(registry.names(), all_names);
        assert!(!registry.is_empty());
        assert_eq!(registry.len(), 32);

        // Every tool converts to a valid SDK tool definition with an object schema.
        let sdk_tools = registry.to_sdk_tools();
        assert_eq!(sdk_tools.len(), 32);
        for tool in sdk_tools {
            let json = serde_json::to_value(&tool).unwrap();
            assert_eq!(json["input_schema"]["type"], "object", "{json}");
            assert!(!json["description"].as_str().unwrap_or("").is_empty(), "{json}");
        }
    }

    #[test]
    fn builtin_tool_flags_and_required_fields() {
        let tools = builtin_tools();
        let find = |name: &str| tools.iter().find(|t| t.name() == name).unwrap().clone();

        let input = json!({});
        let read = find("read");
        assert!(read.is_read_only(&input) && read.is_concurrency_safe(&input));
        let write = find("write");
        assert!(!write.is_read_only(&input) && !write.is_concurrency_safe(&input));
        let edit = find("edit");
        assert!(!edit.is_read_only(&input) && !edit.is_concurrency_safe(&input));
        let glob = find("glob");
        assert!(glob.is_read_only(&input) && glob.is_concurrency_safe(&input));
        let grep = find("grep");
        assert!(grep.is_read_only(&input) && grep.is_concurrency_safe(&input));
        let bash = find("bash");
        assert!(!bash.is_read_only(&input) && !bash.is_concurrency_safe(&input));
        let agent = find("agent");
        assert!(agent.is_read_only(&input) && agent.is_concurrency_safe(&input));
        let skill = find("skill");
        assert!(!skill.is_read_only(&input) && !skill.is_concurrency_safe(&input));
        let task_output = find("task_output");
        assert!(task_output.is_read_only(&input) && task_output.is_concurrency_safe(&input));
        let task_stop = find("task_stop");
        assert!(!task_stop.is_read_only(&input) && task_stop.is_concurrency_safe(&input));
        let send_message = find("send_message");
        assert!(!send_message.is_read_only(&input) && send_message.is_concurrency_safe(&input));
        let browser = find("browser");
        assert!(!browser.is_read_only(&input) && !browser.is_concurrency_safe(&input));
        assert!(!browser.should_defer());

        let required = |name: &str| find(name).input_schema()["required"].clone();
        assert_eq!(required("bash"), json!(["command"]));
        assert_eq!(required("read"), json!(["file_path"]));
        assert_eq!(required("write"), json!(["file_path", "content"]));
        assert_eq!(required("edit"), json!(["file_path", "old_string", "new_string"]));
        assert_eq!(required("glob"), json!(["pattern"]));
        assert_eq!(required("grep"), json!(["pattern"]));
        assert_eq!(required("agent"), json!(["description", "prompt"]));
        assert_eq!(required("skill"), json!(["name"]));
        assert_eq!(required("task_output"), json!(["task_id"]));
        assert_eq!(required("task_stop"), json!(["task_id"]));
        assert_eq!(required("send_message"), json!(["to", "message"]));
        assert_eq!(required("browser"), json!(["action"]));
        assert_eq!(required("traffic_query"), json!(null));
        assert_eq!(required("traffic_get"), json!(["id"]));
        assert_eq!(required("traffic_replay"), json!(null));
        assert_eq!(required("traffic_annotate"), json!(["category", "verdict"]));
        assert_eq!(required("memory"), json!(["action"]));
        assert_eq!(required("web_search"), json!(["query"]));
        assert_eq!(required("web_fetch"), json!(["url"]));
        assert_eq!(required("site_map"), json!(["action"]));
        let sm = find("site_map");
        assert!(sm.is_read_only(&input));
        assert_eq!(required("update_plan"), json!(["plan"]));
        let up = find("update_plan");
        assert!(up.is_read_only(&input) && !up.is_concurrency_safe(&input));
        assert!(!up.should_defer());
        assert_eq!(
            up.input_schema()["properties"]["plan"]["items"]["properties"]["status"]["enum"],
            json!(["pending", "in_progress", "completed"])
        );

        let ut = find("update_topology");
        assert!(ut.is_read_only(&input) && !ut.is_concurrency_safe(&input));
        assert!(!ut.should_defer());
        let ut_schema = ut.input_schema();
        assert_eq!(ut_schema["type"], "object");
        assert!(ut_schema.get("required").is_none());
        assert_eq!(
            ut_schema["properties"]["nodes"]["items"]["required"],
            json!(["id"])
        );
        assert_eq!(
            ut_schema["properties"]["edges"]["items"]["required"],
            json!(["from", "to"])
        );
        assert_eq!(
            ut_schema["properties"]["nodes"]["items"]["properties"]["kind"]["enum"],
            json!(["domain", "dc", "host", "network", "user", "group", "credential", "vuln", "flag", "other"])
        );
        assert_eq!(
            ut_schema["properties"]["nodes"]["items"]["properties"]["status"]["enum"],
            json!(["unknown", "discovered", "compromised", "controlled", "blocked"])
        );
        assert_eq!(
            ut_schema["properties"]["edges"]["items"]["properties"]["kind"]["enum"],
            json!(["attack", "network", "membership", "trust", "other"])
        );
        assert_eq!(
            ut_schema["properties"]["edges"]["items"]["properties"]["status"]["enum"],
            json!(["confirmed", "potential", "attempted", "failed"])
        );
        assert_eq!(ut_schema["properties"]["clear"]["type"], "boolean");

        let bb = find("blackboard");
        assert!(!bb.should_defer());
        assert_eq!(required("blackboard"), json!(["action"]));
        let bb_schema = bb.input_schema();
        assert_eq!(bb_schema["type"], "object");
        assert_eq!(
            bb_schema["properties"]["action"]["enum"],
            json!(["post", "read", "list", "search", "delete", "clear"])
        );
        assert_eq!(
            bb_schema["properties"]["kind"]["enum"],
            json!(["note", "finding", "host", "credential", "vuln", "flag", "task", "other"])
        );
        assert_eq!(bb_schema["properties"]["tags"]["type"], "array");
        assert_eq!(bb_schema["properties"]["limit"]["type"], "integer");
        assert_eq!(bb_schema["properties"]["full"]["type"], "boolean");
        assert_eq!(bb_schema["properties"]["since_version"]["type"], "integer");
        for action in ["list", "read", "search"] {
            let read_input = json!({"action": action});
            assert!(bb.is_read_only(&read_input) && bb.is_concurrency_safe(&read_input));
        }
        for action in ["post", "delete", "clear"] {
            let write_input = json!({"action": action});
            assert!(!bb.is_read_only(&write_input) && !bb.is_concurrency_safe(&write_input));
        }

        let cov = find("coverage");
        assert!(!cov.is_read_only(&input) && !cov.is_concurrency_safe(&input));
        assert!(!cov.should_defer());
        assert_eq!(required("coverage"), json!(["action"]));
        assert_eq!(
            cov.input_schema()["properties"]["action"]["enum"],
            json!(["overview", "next", "mark", "release", "reset"])
        );

        let js = find("js_analyze");
        assert!(!js.is_read_only(&input), "js_analyze writes sitemap/blackboard/topology");
        // BUG-28: writing sitemap/blackboard/topology makes concurrent execution unsafe.
        assert!(!js.is_concurrency_safe(&input), "js_analyze must run sequentially");
        assert!(!js.should_defer());
        assert_eq!(required("js_analyze"), json!(null));
        assert_eq!(
            js.input_schema()["properties"]["action"]["enum"],
            json!(["analyze", "extract_endpoints", "secrets", "fingerprints", "chunks", "favicon_hash", "batch"])
        );
        assert_eq!(js.input_schema()["properties"]["max_scripts"]["maximum"], 100);

        let aq = find("asset_query");
        assert!(aq.is_read_only(&input) && aq.is_concurrency_safe(&input));
        assert!(!aq.should_defer());
        assert_eq!(required("asset_query"), json!(null));
        assert_eq!(
            aq.input_schema()["properties"]["action"]["enum"],
            json!(["list", "summary"])
        );
        let dc = find("domain_collect");
        assert!(!dc.is_read_only(&input) && !dc.is_concurrency_safe(&input));
        assert!(!dc.should_defer());
        assert_eq!(required("domain_collect"), json!(["domain"]));
        assert_eq!(dc.input_schema()["required"], json!(["domain"]));
        let cq = find("company_query");
        assert!(!cq.is_read_only(&input) && !cq.is_concurrency_safe(&input));
        assert!(!cq.should_defer());
        assert_eq!(required("company_query"), json!(["action"]));
        let db = find("domain_brute");
        assert!(!db.is_read_only(&input) && !db.is_concurrency_safe(&input));
        assert!(!db.should_defer());
        assert_eq!(required("domain_brute"), json!(["domain"]));
        let hc = find("host_collide");
        assert!(!hc.is_read_only(&input) && !hc.is_concurrency_safe(&input));
        assert!(!hc.should_defer());
        assert_eq!(required("host_collide"), json!(["targets"]));
        let ps = find("port_scan");
        assert!(!ps.is_read_only(&input) && !ps.is_concurrency_safe(&input));
        assert!(!ps.should_defer());
        assert_eq!(required("port_scan"), json!(["mode"]));
        let dd = find("due_diligence");
        assert!(!dd.is_read_only(&input) && !dd.is_concurrency_safe(&input));
        assert!(!dd.should_defer());
        assert_eq!(required("due_diligence"), json!(["company"]));

        let tq = find("traffic_query");
        let tg = find("traffic_get");
        let tr = find("traffic_replay");
        let ta = find("traffic_annotate");
        assert!(tq.is_read_only(&input) && tq.is_concurrency_safe(&input));
        assert!(tg.is_read_only(&input) && tg.is_concurrency_safe(&input));
        assert!(!tr.is_read_only(&input) && !tr.is_concurrency_safe(&input));
        assert!(!ta.is_read_only(&input) && !ta.is_concurrency_safe(&input));
        assert!(!ta.should_defer());
        assert_eq!(ta.input_schema()["properties"]["category"]["enum"].as_array().unwrap().len(), 11);
        assert_eq!(ta.input_schema()["properties"]["verdict"]["enum"].as_array().unwrap().len(), 4);

        let memory = find("memory");
        assert!(!memory.is_read_only(&input) && !memory.is_concurrency_safe(&input));
        let memory_read = json!({"action": "read"});
        assert!(memory.is_read_only(&memory_read) && memory.is_concurrency_safe(&memory_read));
    }

    #[test]
    fn web_tools_flags_and_schemas() {
        let tools = builtin_tools();
        let find = |name: &str| tools.iter().find(|t| t.name() == name).unwrap().clone();

        let web_search = find("web_search");
        assert!(web_search.is_read_only(&json!({"query": "rust"})));
        assert!(web_search.is_concurrency_safe(&json!({"query": "rust"})));
        assert!(!web_search.should_defer());
        assert_eq!(web_search.permission_subject(&json!({"query": "rust"})), Some("rust".to_string()));
        assert_eq!(web_search.input_schema()["required"], json!(["query"]));

        let web_fetch = find("web_fetch");
        assert!(web_fetch.is_read_only(&json!({"url": "https://example.com"})));
        assert!(web_fetch.is_concurrency_safe(&json!({"url": "https://example.com"})));
        assert!(!web_fetch.should_defer());
        assert_eq!(
            web_fetch.permission_subject(&json!({"url": "https://example.com"})),
            Some("https://example.com".to_string())
        );
        assert_eq!(web_fetch.input_schema()["required"], json!(["url"]));
    }
}
