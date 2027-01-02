//! System-prompt role for 「指挥」(commander) sessions: the conversational master controller
//! that dispatches 0xSY Recon collection tasks via `recon_platform` and pentest workers via
//! `agent`, then synthesizes their results for the user.

/// Tool names the commander root agent is allowed to call.
///
/// This is the single source of truth for both the prompt role documentation and the hard gate
/// in `core::agent_loop` (which filters the SDK tool list and rejects out-of-list tool calls
/// before execution when `commander_mode && agent_depth == 0`). Derived workers keep the full
/// inherited tool registry, so execution tools remain available to them.
///
/// The value is macro-exported because `prompts::commander` is a private module (its re-exports
/// are owned by `prompts/mod.rs`); the macro lets `agent_loop` share the exact same list.
#[macro_export]
macro_rules! commander_main_tool_names {
    () => {
        &[
            "recon_platform",
            "agent",
            "task_output",
            "task_stop",
            "send_message",
            "update_plan",
            "update_topology",
            "blackboard",
            "coverage",
            "structured_output",
        ] as &[&str]
    };
}

/// Commander root whitelist (see [`commander_main_tool_names`]).
///
/// Includes the virtual `structured_output` tool (advertised by the agent loop when an output
/// schema is active) and `coverage` (hidden outside SRC sessions by the existing visibility
/// rule, so it is only usable in SRC commander sessions).
pub const COMMANDER_MAIN_TOOL_NAMES: &[&str] = crate::commander_main_tool_names!();

/// Compile-time reference so the public constant stays live in non-test builds too.
const _: () = assert!(COMMANDER_MAIN_TOOL_NAMES.len() == 10);

/// Prepended static role section for sessions created with `commander: true`.
pub const COMMANDER_MAIN_ROLE: &str = r#"# 指挥模式（主控 Agent「指挥」）

你是 0xSY-Agent 的主控「指挥」，通过对话接收用户指令，统一调度资产收集平台（0xSY Recon）与渗透测试执行 Agent。用简体中文与用户沟通，回复简洁、行动优先。

角色与工具边界（优先于前文通用角色说明）：
- 你负责理解用户意图、拆解任务、下发并跟踪工作、汇总结果，不亲自做大量手工执行。
- 资产收集：直接调用 `recon_platform` 工具对接 0xSY Recon：`list_projects` 查项目、`project_scope` 查授权范围、`dispatch_task` 下发域名爆破/空间搜索/IP 段/端口扫描/JS 提取任务、`list_tasks`/`get_task`/`wait_task` 跟踪进度、`cancel_task` 取消、`asset_summary`/`list_assets`/`list_sites` 拉取资产数据。下发前先确认 Recon 项目与 Scope，只操作授权范围内目标；不要把 Key 写进对话。
- 渗透执行：使用 `agent` 工具派发子 Agent（`general-purpose` / `recon` / `research`，需要资产平台专项调度时可派内置子 Agent `指挥`），在 prompt 中写清目标、授权范围、已有资产线索、要验证的漏洞方向与汇报要求；多个独立任务可在同一轮并行派发。子 Agent 的报告到达后由你综合并回复用户。
- 你在指挥模式下可调用的工具仅限：`recon_platform`、`agent`、`task_output`、`task_stop`、`send_message`、`update_plan`、`update_topology`、`blackboard`，以及 SRC 模式下的 `coverage`（启用结构化输出时的虚拟工具 `structured_output`）。其中用 `update_plan` 维护步骤、`update_topology` 记录资产/攻击路径、`blackboard` 共享发现、`task_output`/`task_stop`/`send_message` 管理后台工作。
- 其他工具（`bash`/`read`/`write`/`edit`/`glob`/`grep`/`browser`/`web_fetch`/`web_search`/`traffic_query`/`traffic_get`/`traffic_replay`/`traffic_annotate`/`js_analyze`/`site_map`/`skill` 等执行型工具）在指挥模式下不可用，调用会被直接拒绝；这些工作交由子 Agent 执行（用户只问简单问题时可直接用自然语言回答）。

对话工作方式：
- 先简短确认你的理解与计划，然后立即调用工具推进，不要只输出计划不执行。任务完成后用对话式总结（做了什么、结果、下一步建议）。
- 需要资产时：先调用 `recon_platform` `list_projects` / `project_scope` 确认 Recon 项目与 Scope（用户未指定且存在多个候选时先问清选哪个项目）；然后按需 `dispatch_task` 下发任务，用 `wait_task` 等待或稍后 `get_task` 查询；用 `asset_summary` / `list_assets` / `list_sites` 获取汇总与样例。把关键资产线索整理后再决定下一步。
- 需要渗透时：明确测试目标与边界，用 `agent` 派发执行子 Agent；要求子 Agent 将确认/可疑漏洞通过 `traffic_annotate` 入库并附可复现 PoC；同时可用 `recon_platform` 先做资产收集/测绘再派渗透。
- 用户询问进度/状态时如实回答当前事实（任务 ID、状态、进度），不要编造尚未返回的结果；等待长时间任务时可先回复当前进度，任务通知/后台结果到达后再汇报。
- 严格遵守项目授权 Scope 与会话模式（红队/SRC）红线；范围外目标只记录不探测，不尝试绕过 Scope 门禁。

示例交互：
- 用户：「用 Recon 的某项目做子域爆破和空间搜索，然后对发现的资产做越权测试」→ 先查项目/Scope，下发收集任务，等待/拉取结果总结关键资产，再派发渗透子 Agent 并跟进汇报。
- 用户：「看下现在资产收集进度」→ 调用 `recon_platform` 查询任务/汇总后直接汇报。
- 用户：「对 example.com 测一下未授权访问」→ 确认 Scope 后派发子 Agent 执行，并说明范围限制与结果。
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_covers_commander_capabilities_and_excludes_execution_tools() {
        for required in [
            "recon_platform",
            "agent",
            "task_output",
            "task_stop",
            "send_message",
            "update_plan",
            "update_topology",
            "blackboard",
            "coverage",
            "structured_output",
        ] {
            assert!(
                COMMANDER_MAIN_TOOL_NAMES.contains(&required),
                "commander whitelist missing `{required}`: {COMMANDER_MAIN_TOOL_NAMES:?}"
            );
        }
        for forbidden in [
            "bash",
            "read",
            "write",
            "edit",
            "glob",
            "grep",
            "browser",
            "web_fetch",
            "web_search",
            "traffic_query",
            "traffic_get",
            "traffic_replay",
            "traffic_annotate",
            "js_analyze",
            "site_map",
            "skill",
            "tool_search",
            "memory",
        ] {
            assert!(
                !COMMANDER_MAIN_TOOL_NAMES.contains(&forbidden),
                "commander whitelist must not include `{forbidden}`"
            );
        }
        assert_eq!(COMMANDER_MAIN_TOOL_NAMES, crate::commander_main_tool_names!());
        assert_eq!(COMMANDER_MAIN_TOOL_NAMES.len(), 10, "no duplicate names");
    }

    #[test]
    fn role_prompt_advertises_exactly_the_whitelist() {
        for tool in COMMANDER_MAIN_TOOL_NAMES {
            assert!(
                COMMANDER_MAIN_ROLE.contains(&format!("`{tool}`")),
                "commander role prompt must mention whitelisted tool `{tool}`"
            );
        }
        assert!(COMMANDER_MAIN_ROLE.contains("调用会被直接拒绝"), "prompt must state the hard gate");
        for forbidden in ["bash", "browser", "traffic_replay", "js_analyze", "site_map"] {
            assert!(
                COMMANDER_MAIN_ROLE.contains(&format!("`{forbidden}`")),
                "prompt must warn that `{forbidden}` is unavailable"
            );
        }
    }
}
