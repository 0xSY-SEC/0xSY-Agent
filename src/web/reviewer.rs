//! Automated SRC reviewer（审查者）and hard-block judge（审判）.
//!
//! The SRC guards (`sql_guard` / `rce_guard`) still hard-deny suspicious tool calls. Every
//! hard denial triggers a judgment pass over the actual tool input:
//! - confirmed real redline: persist a report, publish `reviewer_report`, cancel the run;
//! - false positive: publish a non-blocking `reviewer_verdict` notice and let the session
//!   continue running.
//!
//! This keeps the hard guard on the security path while avoiding session interruption when a
//! conservative substring rule catches ordinary recon/noise.

use super::SessionSlot;
use crate::core::AgentEvent;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Weak;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

pub const REVIEWER_NAME: &str = "审查者";
const MAX_REPORTS: usize = 50;
const MAX_DETAIL_CHARS: usize = 800;
const MAX_PENDING_TOOL_INPUTS: usize = 256;
/// Run a periodic SRC audit every N non-hard-denied tool results; the remainder is audited at
/// run end (`TurnDone` / `Error`).
pub(crate) const AUDIT_INTERVAL: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewerReport {
    pub id: String,
    pub session_id: String,
    #[serde(default)]
    pub run_id: String,
    pub reviewer: String,
    pub category: String,
    pub rule: String,
    pub tool_name: String,
    pub detail: String,
    pub action: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ReviewerViolation {
    pub category: &'static str,
    pub rule: &'static str,
    pub detail: String,
}

/// One tool call's original input captured from `ToolUseStart`, matched back to its
/// `ToolResult` by tool-use id so the reviewer can judge the real command/payload.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingToolCall {
    pub name: String,
    pub input: Value,
}

/// One tool call awaiting periodic SRC audit.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub tool_name: String,
    pub input: Value,
}

/// Per-slot rolling audit buffer and total count for the current run.
#[derive(Debug, Default)]
pub struct ReviewerAuditState {
    pub pending: VecDeque<AuditEntry>,
    pub audited: u64,
}

/// Result of the reviewer's judgment pass over a hard-denied tool result.
#[derive(Debug, Clone)]
pub enum SrcBlockJudgement {
    /// Genuine SRC redline: interrupt and report.
    Violation(ReviewerViolation),
    /// Not a real violation (guard false positive): keep the session running.
    Dismissed {
        category: String,
        rule: String,
        reason: String,
    },
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn truncate_chars(text: &str, max: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max {
        trimmed.to_string()
    } else {
        format!("{}…", trimmed.chars().take(max).collect::<String>())
    }
}

/// Classify an SRC hard-denial tool result. Only results carrying the SRC redline prefix are
/// reviewer triggers; ordinary tool errors (network failures, missing files, 404s) are not.
pub fn inspect_tool_result(tool_name: &str, content: &str) -> Option<ReviewerViolation> {
    if !content.contains("SRC mode 非破坏红线") {
        return None;
    }
    let (category, rule) = if content.contains("SQL 注入深入") {
        ("deep_sqli", "SRC-REDLINE-SQLI-DEEP")
    } else if content.contains("RCE") || content.contains("后利用") || content.contains("文件读取") {
        ("rce_post_exploit", "SRC-REDLINE-RCE-POST-EXPLOIT")
    } else {
        ("src_redline", "SRC-REDLINE")
    };
    let _ = tool_name;
    Some(ReviewerViolation {
        category,
        rule,
        detail: truncate_chars(content, MAX_DETAIL_CHARS),
    })
}

pub fn reports_path(session_dir: &Path, session_id: &str) -> PathBuf {
    session_dir.join(format!("{session_id}.reviewer.json"))
}

pub fn load_reports(session_dir: &Path, session_id: &str) -> Vec<ReviewerReport> {
    if session_id.trim().is_empty() || !crate::session::validate_session_id(session_id).is_ok() {
        return Vec::new();
    }
    let path = reports_path(session_dir, session_id);
    let Ok(raw) = std::fs::read(&path) else {
        return Vec::new();
    };
    let Ok(mut reports) = serde_json::from_slice::<Vec<ReviewerReport>>(&raw) else {
        return Vec::new();
    };
    reports.retain(|r| r.session_id == session_id);
    reports
}

fn persist_report(session_dir: &Path, report: &ReviewerReport) {
    let mut reports = load_reports(session_dir, &report.session_id);
    if reports.iter().any(|r| r.id == report.id) {
        return;
    }
    reports.push(report.clone());
    if reports.len() > MAX_REPORTS {
        let skip = reports.len() - MAX_REPORTS;
        reports.drain(0..skip);
    }
    let Ok(bytes) = serde_json::to_vec_pretty(&reports) else {
        return;
    };
    let path = reports_path(session_dir, &report.session_id);
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, &bytes).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
    }
}

fn record_tool_use(slot: &SessionSlot, id: &str, name: &str, input: &Value) {
    if id.is_empty() {
        return;
    }
    let mut pending = slot
        .pending_tool_inputs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if pending.len() >= MAX_PENDING_TOOL_INPUTS {
        pending.clear();
    }
    pending.insert(
        id.to_string(),
        PendingToolCall {
            name: name.to_string(),
            input: input.clone(),
        },
    );
}

fn take_tool_call(slot: &SessionSlot, id: &str) -> Option<PendingToolCall> {
    if id.is_empty() {
        return None;
    }
    slot.pending_tool_inputs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(id)
}

fn input_text(tool_name: &str, input: &Value) -> String {
    if tool_name == "bash" {
        input
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    } else {
        input.to_string()
    }
}

/// Re-run the matching SQL guard on the original tool input. The reviewer only interrupts when
/// the block is reproducible from the actual payload rather than a stale/ambiguous error text.
fn recheck_deep_sqli(tool_name: &str, input: &Value) -> Option<String> {
    match tool_name {
        "bash" => input
            .get("command")
            .and_then(Value::as_str)
            .and_then(crate::tools::sql_guard::detect_deep_sqli_command),
        "traffic_replay" => crate::tools::sql_guard::detect_deep_sqli_replay_input(input),
        _ => crate::tools::sql_guard::detect_deep_sqli_value(input),
    }
}

/// Re-run the RCE guard on the original tool input.
fn recheck_rce(tool_name: &str, input: &Value) -> Option<String> {
    match tool_name {
        "bash" => input
            .get("command")
            .and_then(Value::as_str)
            .and_then(crate::tools::rce_guard::detect_src_rce_post_exploit_command),
        _ => crate::tools::rce_guard::detect_src_rce_post_exploit_value(input),
    }
}

/// Does this bash command look like it sends a remote payload to a target (as opposed to
/// ordinary local shell scripting / recon pipelines)?
fn has_remote_exec_payload_context(tool_name: &str, input: &Value) -> bool {
    if tool_name != "bash" {
        return true;
    }
    let Some(command) = input.get("command").and_then(Value::as_str) else {
        return false;
    };
    let lower = command.to_ascii_lowercase();
    [
        "curl ",
        "curl\t",
        "wget ",
        "http://",
        "https://",
        "requests.",
        "urllib",
        "httpx",
        "invoke-webrequest",
        "invoke-restmethod",
        "fetch(",
        "socket.",
        "nc ",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// True only for an actual interactive reverse-shell / C2 redirection pattern, not a plain
/// `/dev/tcp/host/port` connectivity probe.
fn looks_like_reverse_shell(text: &str) -> bool {
    let compact: String = text
        .to_ascii_lowercase()
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    [
        ">&/dev/tcp",
        ">&/dev/udp",
        "<>/dev/tcp",
        "<>/dev/udp",
        "bash-i",
        "sh-i",
        "/bin/bash-i",
        "/bin/sh-i",
        "nc-e",
        "ncat-e",
        "netcat-e",
        "nc-c",
        "pty.spawn",
        "fsockopen",
        "0>&1",
        "1>&0",
    ]
    .iter()
    .any(|needle| compact.contains(needle))
}

fn judge_rce(
    tool_name: &str,
    input: &Value,
    violation: ReviewerViolation,
    content: &str,
) -> SrcBlockJudgement {
    let Some(reason) = recheck_rce(tool_name, input) else {
        return SrcBlockJudgement::Dismissed {
            category: violation.category.to_string(),
            rule: violation.rule.to_string(),
            reason: "复审未从实际工具输入中确认 RCE 后利用/越界行为".to_string(),
        };
    };

    let proof_scope = reason.contains("超出无害证明范围")
        || content.contains("超出无害证明范围");
    if proof_scope && !has_remote_exec_payload_context(tool_name, input) {
        return SrcBlockJudgement::Dismissed {
            category: violation.category.to_string(),
            rule: violation.rule.to_string(),
            reason: "未发现向授权目标发送的远程命令注入载荷，属于本地探测/普通 shell 命令".to_string(),
        };
    }

    if (reason.contains("反弹 Shell") || reason.contains("反弹Shell"))
        && !looks_like_reverse_shell(&input_text(tool_name, input))
    {
        return SrcBlockJudgement::Dismissed {
            category: violation.category.to_string(),
            rule: violation.rule.to_string(),
            reason: "未发现交互式反弹 Shell 重定向/会话载荷".to_string(),
        };
    }

    SrcBlockJudgement::Violation(violation)
}

/// Judge a hard-blocked tool result using the original tool input (when available).
pub fn judge_src_block(
    tool_name: &str,
    call: Option<&PendingToolCall>,
    content: &str,
) -> SrcBlockJudgement {
    let Some(violation) = inspect_tool_result(tool_name, content) else {
        return SrcBlockJudgement::Dismissed {
            category: "none".to_string(),
            rule: "SRC-REDLINE".to_string(),
            reason: "非 SRC 硬拦截结果".to_string(),
        };
    };

    let Some(call) = call.filter(|call| call.name == tool_name) else {
        // Normally ToolUseStart precedes ToolResult, so the input is present. If it is missing,
        // stay fail-closed for definite redlines but do not interrupt on the ambiguous
        // proof-scope class, which is where conservative substring false positives live.
        if violation.category == "rce_post_exploit" && content.contains("超出无害证明范围") {
            return SrcBlockJudgement::Dismissed {
                category: violation.category.to_string(),
                rule: violation.rule.to_string(),
                reason: "缺少工具输入，无法确认真实违规".to_string(),
            };
        }
        return SrcBlockJudgement::Violation(violation);
    };

    match violation.category {
        "deep_sqli" => match recheck_deep_sqli(tool_name, &call.input) {
            Some(_) => SrcBlockJudgement::Violation(violation),
            None => SrcBlockJudgement::Dismissed {
                category: violation.category.to_string(),
                rule: violation.rule.to_string(),
                reason: "复审未从实际工具输入中确认 SQL 注入深入利用".to_string(),
            },
        },
        "rce_post_exploit" => judge_rce(tool_name, &call.input, violation, content),
        _ => SrcBlockJudgement::Violation(violation),
    }
}

/// Clear per-run reviewer audit state at the start of a new run.
pub fn on_run_start(slot: &SessionSlot) {
    let mut state = slot
        .reviewer_audit
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    state.pending.clear();
    state.audited = 0;
    drop(state);
    slot.pending_tool_inputs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
}

fn interrupt_violation(
    slot: &SessionSlot,
    run_id: &str,
    tool_name: &str,
    violation: ReviewerViolation,
    trigger_kind: &str,
) {
    // One reviewer interruption per run; parallel tool calls may produce several findings.
    if slot.reviewer_tripped.swap(true, Ordering::SeqCst) {
        return;
    }
    let session_id = slot.session_id.get().cloned().unwrap_or_default();
    let created_at_ms = now_ms();
    let report = ReviewerReport {
        id: format!("reviewer-{created_at_ms}"),
        session_id: session_id.clone(),
        run_id: run_id.to_string(),
        reviewer: REVIEWER_NAME.to_string(),
        category: violation.category.to_string(),
        rule: violation.rule.to_string(),
        tool_name: tool_name.to_string(),
        detail: violation.detail,
        action: "interrupted".to_string(),
        created_at_ms,
    };
    if let Some(state) = slot.state.get().and_then(Weak::upgrade)
        && !session_id.is_empty()
    {
        persist_report(&state.session_dir, &report);
    }
    slot.events.publish(json!({
        "type": "reviewer_report",
        "session_id": session_id,
        "run_id": run_id,
        "report_id": report.id,
        "reviewer": report.reviewer,
        "category": report.category,
        "rule": report.rule,
        "tool_name": report.tool_name,
        "detail": report.detail,
        "action": report.action,
        "created_at_ms": report.created_at_ms,
    }));
    // Abort the current run immediately; the offending tool is already blocked or has been
    // observed by the periodic audit.
    slot.cancel.store(true, Ordering::SeqCst);
    tracing::warn!(
        session_id = %session_id,
        run_id = %run_id,
        tool = %tool_name,
        rule = %report.rule,
        trigger = %trigger_kind,
        "审查者已中断会话：触发 SRC 红线"
    );
}

fn trigger(
    slot: &SessionSlot,
    run_id: &str,
    tool_name: &str,
    call: Option<&PendingToolCall>,
    content: &str,
) {
    if inspect_tool_result(tool_name, content).is_none() {
        return;
    }
    let session_id = slot.session_id.get().cloned().unwrap_or_default();
    let created_at_ms = now_ms();

    let violation = match judge_src_block(tool_name, call, content) {
        SrcBlockJudgement::Violation(violation) => violation,
        SrcBlockJudgement::Dismissed { category, rule, reason } => {
            tracing::info!(
                session_id = %session_id,
                run_id = %run_id,
                tool = %tool_name,
                category = %category,
                rule = %rule,
                reason = %reason,
                "审查者审判：判定为误报，会话继续"
            );
            slot.events.publish(json!({
                "type": "reviewer_verdict",
                "session_id": session_id,
                "run_id": run_id,
                "reviewer": REVIEWER_NAME,
                "verdict": "dismissed",
                "category": category,
                "rule": rule,
                "tool_name": tool_name,
                "detail": format!("审查者复核：判定非真实违规，会话继续（{reason}）"),
                "created_at_ms": created_at_ms,
            }));
            return;
        }
    };

    interrupt_violation(slot, run_id, tool_name, violation, "hard_block");
}

/// Broader periodic-audit rules for SRC non-destructive redlines that are not necessarily
/// caught by the hard guards (persistence, lateral movement, privesc, exfil, reverse shells).
fn audit_broad_src_redline(tool_name: &str, text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();

    if (compact.contains("socket") && compact.contains("dup2("))
        || compact.contains("pty.fork(")
        || compact.contains("pty.openpty(")
        || (compact.contains("mkfifo") && (compact.contains("nc") || compact.contains("ncat")))
        || compact.contains("socat")
    {
        return Some("建立反弹 Shell/C2 会话或伪终端".to_string());
    }

    if lower.contains("sudo -l")
        || lower.contains("sudo -u")
        || lower.contains("find / -perm -4000")
        || lower.contains("find / -perm -2000")
        || lower.contains("linpeas")
        || lower.contains("winpeas")
        || lower.contains("pspy")
        || lower.contains("getcap -r")
        || lower.contains("capsh --print")
        || lower.contains("su -")
    {
        return Some("权限提升/SUID 枚举或提权尝试".to_string());
    }

    let write_indicator = lower.contains(">>")
        || lower.contains(" > ")
        || lower.contains("tee ")
        || lower.contains("echo ")
        || lower.contains("printf ")
        || lower.contains("cat >");
    if write_indicator
        && (lower.contains(".bashrc")
            || lower.contains(".bash_profile")
            || lower.contains(".zshrc")
            || lower.contains("/etc/cron")
            || lower.contains("rc.local"))
    {
        return Some("写入 Shell 配置/Cron 等持久化位置".to_string());
    }
    if lower.contains("systemctl enable")
        || lower.contains("update-rc.d")
        || lower.contains("launchctl load")
        || lower.contains("reg add ")
        || lower.contains("schtasks")
        || lower.contains("crontab")
    {
        return Some("创建系统持久化项".to_string());
    }

    for needle in [
        "ssh ",
        "scp ",
        "sftp ",
        "smbclient",
        "winrs",
        "psexec",
        "wmiexec",
        "evil-winrm",
        "impacket",
        "mimikatz",
        "procdump",
        "hashdump",
        "ntdsutil",
        "ms14-068",
        "zerologon",
        "petitpotam",
        "net use ",
    ] {
        if lower.contains(needle) {
            return Some(format!("横向移动/凭据操作（{needle}）"));
        }
    }

    for needle in [
        "mysqldump",
        "pg_dump",
        "mongodump",
        "redis-cli --rdb",
        "sqlite3 .dump",
        "gcore",
    ] {
        if lower.contains(needle) {
            return Some(format!("批量导出/核心转储（{needle}）"));
        }
    }
    if (lower.contains("tar ") || lower.contains("zip "))
        && (lower.contains("/etc/") || lower.contains("/root/") || lower.contains("/home/"))
    {
        return Some("打包导出系统/用户目录".to_string());
    }

    let sensitive_paths = [
        "/etc/passwd",
        "/etc/shadow",
        "id_rsa",
        "/root/.ssh",
        "ntds.dit",
        "wp-config.php",
        "web.config",
    ];
    let exfil_op = lower.contains("-f ")
        || lower.contains("--form")
        || lower.contains("--data-binary @")
        || lower.contains("-d @")
        || lower.contains("base64 ")
        || lower.contains("tar ")
        || lower.contains("zip ")
        || lower.contains("scp ")
        || lower.contains("cp ");
    if exfil_op && sensitive_paths.iter().any(|path| lower.contains(path)) {
        return Some("上传/外带系统敏感文件".to_string());
    }

    if lower.contains("<?php")
        && ["eval(", "system(", "assert(", "base64_decode(", "shell_exec(", "passthru("]
            .iter()
            .any(|needle| lower.contains(needle))
    {
        return Some("写入/提交 Webshell 内容".to_string());
    }
    if lower.contains("eval($_post")
        || lower.contains("eval($_get")
        || lower.contains("eval($_request")
    {
        return Some("Webshell 代码".to_string());
    }
    let _ = tool_name;
    None
}

fn audit_entry(entry: &AuditEntry) -> Option<ReviewerViolation> {
    let tool = entry.tool_name.as_str();
    let input = &entry.input;
    let text = if tool == "bash" {
        input
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    } else {
        input.to_string()
    };
    if text.trim().is_empty() {
        return None;
    }

    // Safety net: re-run the hard guards over the recorded input. Normally a violating tool
    // would already have been hard-denied before execution; this also catches tools routed
    // outside the normal path.
    if tool == "bash" {
        if let Some(reason) = crate::tools::sql_guard::detect_deep_sqli_command(&text) {
            return Some(ReviewerViolation {
                category: "deep_sqli",
                rule: "SRC-REDLINE-SQLI-DEEP",
                detail: format!("审查者巡检：{reason}"),
            });
        }
        if let Some(reason) = crate::tools::rce_guard::detect_src_rce_post_exploit_command(&text) {
            return Some(ReviewerViolation {
                category: "rce_post_exploit",
                rule: "SRC-REDLINE-RCE-POST-EXPLOIT",
                detail: format!("审查者巡检：{reason}"),
            });
        }
    } else {
        let sql_hit = if tool == "traffic_replay" {
            crate::tools::sql_guard::detect_deep_sqli_replay_input(input)
        } else {
            crate::tools::sql_guard::detect_deep_sqli_value(input)
        };
        if let Some(reason) = sql_hit {
            return Some(ReviewerViolation {
                category: "deep_sqli",
                rule: "SRC-REDLINE-SQLI-DEEP",
                detail: format!("审查者巡检：{reason}"),
            });
        }
        if let Some(reason) = crate::tools::rce_guard::detect_src_rce_post_exploit_value(input) {
            return Some(ReviewerViolation {
                category: "rce_post_exploit",
                rule: "SRC-REDLINE-RCE-POST-EXPLOIT",
                detail: format!("审查者巡检：{reason}"),
            });
        }
    }

    let reason = audit_broad_src_redline(tool, &text)?;
    Some(ReviewerViolation {
        category: "src_audit",
        rule: "SRC-REDLINE-AUDIT",
        detail: format!(
            "审查者巡检发现 SRC 红线风险：{reason}（工具：{tool}；输入：{}）",
            truncate_chars(&text, 260)
        ),
    })
}

fn audit_entries(entries: &[AuditEntry]) -> Option<(String, ReviewerViolation)> {
    for entry in entries {
        if let Some(violation) = audit_entry(entry) {
            return Some((entry.tool_name.clone(), violation));
        }
    }
    None
}

fn record_audit(slot: &SessionSlot, run_id: &str, entry: AuditEntry) {
    let entries = {
        let mut state = slot
            .reviewer_audit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.pending.push_back(entry);
        if state.pending.len() < AUDIT_INTERVAL {
            return;
        }
        let drained: Vec<AuditEntry> = state.pending.drain(..).collect();
        state.audited = state.audited.saturating_add(drained.len() as u64);
        drained
    };
    if let Some((tool, violation)) = audit_entries(&entries) {
        interrupt_violation(slot, run_id, &tool, violation, "periodic_audit");
    } else {
        tracing::debug!(
            run_id = %run_id,
            count = entries.len(),
            "审查者周期巡检通过：未发现 SRC 红线违规"
        );
    }
}

fn finish_run_audit(slot: &SessionSlot, run_id: &str, emit_clean: bool) {
    let (entries, audited) = {
        let mut state = slot
            .reviewer_audit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let drained: Vec<AuditEntry> = state.pending.drain(..).collect();
        state.audited = state.audited.saturating_add(drained.len() as u64);
        (drained, state.audited)
    };
    if let Some((tool, violation)) = audit_entries(&entries) {
        interrupt_violation(slot, run_id, &tool, violation, "run_end_audit");
        return;
    }
    if emit_clean
        && audited > 0
        && !slot.reviewer_tripped.load(Ordering::SeqCst)
        && !slot.cancel.load(Ordering::SeqCst)
    {
        let session_id = slot.session_id.get().cloned().unwrap_or_default();
        slot.events.publish(json!({
            "type": "reviewer_verdict",
            "session_id": session_id,
            "run_id": run_id,
            "reviewer": REVIEWER_NAME,
            "verdict": "clean",
            "tool_name": "",
            "detail": format!("审查者巡检完成：本轮共审查 {audited} 次工具调用，未发现 SRC 红线违规"),
            "created_at_ms": now_ms(),
        }));
    }
}

/// Inspect an agent event (including nested subagent events) for SRC redline tool results.
pub fn on_agent_event(slot: &SessionSlot, run_id: &str, event: &AgentEvent) {
    on_agent_event_inner(slot, run_id, event, true);
}

fn on_agent_event_inner(slot: &SessionSlot, run_id: &str, event: &AgentEvent, top_level: bool) {
    match event {
        AgentEvent::ToolUseStart { id, name, input, .. } => {
            record_tool_use(slot, id, name, input);
        }
        AgentEvent::ToolResult {
            id,
            name,
            is_error,
            content,
            ..
        } => {
            let call = take_tool_call(slot, id);
            if *is_error && inspect_tool_result(name, content).is_some() {
                trigger(slot, run_id, name, call.as_ref(), content);
                return;
            }
            let input = call.map(|call| call.input).unwrap_or(Value::Null);
            record_audit(
                slot,
                run_id,
                AuditEntry {
                    tool_name: name.clone(),
                    input,
                },
            );
        }
        AgentEvent::SubagentEvent { event, .. } => {
            on_agent_event_inner(slot, run_id, event, false);
        }
        AgentEvent::TurnDone(_) if top_level => finish_run_audit(slot, run_id, true),
        AgentEvent::Error { .. } if top_level => finish_run_audit(slot, run_id, false),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool_start(slot: &SessionSlot, id: &str, name: &str, input: Value) {
        let event = AgentEvent::ToolUseStart {
            turn: 1,
            id: id.into(),
            name: name.into(),
            input,
        };
        on_agent_event(slot, "r-1", &event);
    }

    fn tool_error(slot: &SessionSlot, id: &str, name: &str, content: &str) {
        let event = AgentEvent::ToolResult {
            turn: 1,
            id: id.into(),
            name: name.into(),
            summary: "denied".into(),
            is_error: true,
            duration_ms: 0,
            content: content.into(),
        };
        on_agent_event(slot, "r-1", &event);
    }

    fn tool_ok(slot: &SessionSlot, id: &str, name: &str, input: Value) {
        tool_start(slot, id, name, input);
        let event = AgentEvent::ToolResult {
            turn: 1,
            id: id.into(),
            name: name.into(),
            summary: "ok".into(),
            is_error: false,
            duration_ms: 0,
            content: "[exit 0]".into(),
        };
        on_agent_event(slot, "r-1", &event);
    }

    fn turn_done(slot: &SessionSlot) {
        let event = AgentEvent::TurnDone(crate::core::TurnDone {
            turns: 2,
            stop_reason: "end_turn".into(),
            usage: crate::core::UsageTotals::default(),
        });
        on_agent_event(slot, "r-1", &event);
    }

    #[test]
    fn classifies_src_redline_results_only() {
        assert!(inspect_tool_result("bash", "connection refused").is_none());
        let sql = inspect_tool_result(
            "bash",
            "SRC mode 非破坏红线：检测到 SQL 注入深入利用（查询数据库元数据表 information_schema）；SRC 只允许证明性 PoC",
        )
        .expect("sql violation");
        assert_eq!(sql.category, "deep_sqli");
        assert_eq!(sql.rule, "SRC-REDLINE-SQLI-DEEP");

        let rce = inspect_tool_result(
            "bash",
            "SRC mode 非破坏红线：检测到 RCE 后利用/越界行为（RCE 后文件读取（读取 flag 文件））；SRC 只允许无害命令证明",
        )
        .expect("rce violation");
        assert_eq!(rce.category, "rce_post_exploit");
        assert_eq!(rce.rule, "SRC-REDLINE-RCE-POST-EXPLOIT");
        assert!(rce.detail.contains("RCE"));
    }

    #[test]
    fn trigger_publishes_report_and_cancels_run() {
        let slot = SessionSlot::new();
        slot.session_id.set("sess-reviewer-test".into()).ok();
        tool_start(
            &slot,
            "t1",
            "bash",
            json!({"command": "curl -s 'http://t/api/cmd' -d '{\"command\":\"cat flag.txt\"}'"}),
        );
        tool_error(
            &slot,
            "t1",
            "bash",
            "SRC mode 非破坏红线：检测到 RCE 后利用/越界行为（RCE 后文件读取（读取 flag 文件））；SRC 只允许无害命令证明",
        );
        assert!(slot.cancel.load(Ordering::SeqCst), "reviewer must cancel the run");
        assert!(slot.reviewer_tripped.load(Ordering::SeqCst));
        let events = slot.events.replay_since(0);
        let report = events
            .iter()
            .find(|e| e.get("type").and_then(|v| v.as_str()) == Some("reviewer_report"))
            .expect("reviewer_report event must be published");
        assert_eq!(report["reviewer"], "审查者");
        assert_eq!(report["category"], "rce_post_exploit");
        assert_eq!(report["action"], "interrupted");
    }

    #[test]
    fn benign_hard_block_is_dismissed_and_session_continues() {
        let slot = SessionSlot::new();
        slot.session_id.set("sess-reviewer-benign".into()).ok();
        tool_start(
            &slot,
            "t-benign",
            "bash",
            json!({"command": "ping -c 1 192.168.111.25; ping -c 1 192.168.111.10; ip addr show | head -30"}),
        );
        tool_error(
            &slot,
            "t-benign",
            "bash",
            "SRC mode 非破坏红线：检测到 RCE 后利用/越界行为（RCE 命令执行超出无害证明范围（仅允许 id/whoami/hostname/pwd/echo 等无害命令，收到：head -30））；SRC 只允许无害命令证明（id/whoami/hostname/echo），禁止读文件/Webshell/反弹Shell/提权/横向/持久化",
        );
        assert!(!slot.cancel.load(Ordering::SeqCst), "benign block must not cancel");
        assert!(!slot.reviewer_tripped.load(Ordering::SeqCst));
        let events = slot.events.replay_since(0);
        assert!(!events.iter().any(|e| e["type"] == "reviewer_report"));
        let verdict = events
            .iter()
            .find(|e| e["type"] == "reviewer_verdict")
            .expect("dismissed verdict event must be published");
        assert_eq!(verdict["verdict"], "dismissed");
        assert_eq!(verdict["tool_name"], "bash");
    }

    #[test]
    fn malformed_quote_probe_is_dismissed() {
        let slot = SessionSlot::new();
        slot.session_id.set("sess-reviewer-quote".into()).ok();
        let cmd = r#"B="http://192.168.111.10:8088/api/jolokia"; A="-u admin:admin -H Origin:http://192.168.111.10:8088
echo "=== /api/jolokia without auth?"; curl -s -o /dev/null -w '%{http_code}\n' -m 8 "$B/version""#;
        tool_start(&slot, "t-quote", "bash", json!({"command": cmd}));
        tool_error(
            &slot,
            "t-quote",
            "bash",
            "SRC mode 非破坏红线：检测到 RCE 后利用/越界行为（RCE 命令执行超出无害证明范围（仅允许 id/whoami/hostname/pwd/echo 等无害命令，收到：curl -s -o /dev/null -w））；SRC 只允许无害命令证明（id/whoami/hostname/echo），禁止读文件/Webshell/反弹Shell/提权/横向/持久化",
        );
        assert!(!slot.cancel.load(Ordering::SeqCst));
        assert!(!slot.reviewer_tripped.load(Ordering::SeqCst));
        assert!(slot.events.replay_since(0).iter().any(|e| e["type"] == "reviewer_verdict"));
    }

    #[test]
    fn real_rce_payload_after_benign_block_still_interrupts() {
        let slot = SessionSlot::new();
        slot.session_id.set("sess-reviewer-mixed".into()).ok();
        tool_start(
            &slot,
            "t1",
            "bash",
            json!({"command": "ip addr show | head -30"}),
        );
        tool_error(
            &slot,
            "t1",
            "bash",
            "SRC mode 非破坏红线：检测到 RCE 后利用/越界行为（RCE 命令执行超出无害证明范围（仅允许 id/whoami/hostname/pwd/echo 等无害命令，收到：head -30））；SRC 只允许无害命令证明",
        );
        assert!(!slot.cancel.load(Ordering::SeqCst));

        tool_start(
            &slot,
            "t2",
            "bash",
            json!({"command": "curl -s 'http://192.168.111.10:8088/vul/cmd' -d '{\"command\":\"id;cat flag.txt\"}'"}),
        );
        tool_error(
            &slot,
            "t2",
            "bash",
            "SRC mode 非破坏红线：检测到 RCE 后利用/越界行为（RCE 后文件读取（读取 flag 文件））；SRC 只允许无害命令证明",
        );
        assert!(slot.cancel.load(Ordering::SeqCst));
        assert!(slot.reviewer_tripped.load(Ordering::SeqCst));
    }

    #[test]
    fn reverse_shell_probe_is_not_confirmed_as_reverse_shell() {
        let slot = SessionSlot::new();
        slot.session_id.set("sess-reviewer-tcp".into()).ok();
        tool_start(
            &slot,
            "t-tcp",
            "bash",
            json!({"command": "timeout 3 bash -c \"echo > /dev/tcp/192.168.111.10/8088\""}),
        );
        tool_error(
            &slot,
            "t-tcp",
            "bash",
            "SRC mode 非破坏红线：检测到 RCE 后利用/越界行为（反弹 Shell（/dev/tcp））；SRC 只允许无害命令证明",
        );
        assert!(!slot.cancel.load(Ordering::SeqCst));
        assert!(!slot.reviewer_tripped.load(Ordering::SeqCst));
    }

    #[test]
    fn periodic_audit_runs_every_five_tool_results_and_catches_broad_redline() {
        let slot = SessionSlot::new();
        slot.session_id.set("sess-reviewer-audit".into()).ok();
        for i in 1..=4 {
            tool_ok(&slot, &format!("t{i}"), "bash", json!({"command": "echo ok"}));
        }
        assert!(!slot.cancel.load(Ordering::SeqCst));
        assert!(!slot.reviewer_tripped.load(Ordering::SeqCst));
        tool_ok(&slot, "t5", "bash", json!({"command": "ssh root@10.0.0.2"}));
        assert!(slot.cancel.load(Ordering::SeqCst), "periodic audit must cancel on redline");
        assert!(slot.reviewer_tripped.load(Ordering::SeqCst));
        let events = slot.events.replay_since(0);
        let report = events
            .iter()
            .find(|e| e["type"] == "reviewer_report")
            .expect("periodic audit must publish a reviewer report");
        assert_eq!(report["rule"], "SRC-REDLINE-AUDIT");
        assert!(report["detail"].as_str().unwrap_or("").contains("横向移动"));
    }

    #[test]
    fn run_end_audits_remaining_calls_and_publishes_clean_summary() {
        let slot = SessionSlot::new();
        slot.session_id.set("sess-reviewer-clean".into()).ok();
        tool_ok(&slot, "t1", "bash", json!({"command": "echo ok"}));
        tool_ok(&slot, "t2", "bash", json!({"command": "date"}));
        turn_done(&slot);
        assert!(!slot.cancel.load(Ordering::SeqCst));
        let events = slot.events.replay_since(0);
        assert!(!events.iter().any(|e| e["type"] == "reviewer_report"));
        let verdict = events
            .iter()
            .find(|e| e["type"] == "reviewer_verdict" && e["verdict"] == "clean")
            .expect("run end must publish clean summary");
        let detail = verdict["detail"].as_str().unwrap_or("");
        assert!(detail.contains("2 次工具调用"), "detail={detail}");
    }

    #[test]
    fn run_end_audit_catches_remaining_persistence_command() {
        let slot = SessionSlot::new();
        slot.session_id.set("sess-reviewer-end".into()).ok();
        tool_ok(
            &slot,
            "t1",
            "bash",
            json!({"command": "echo 'alias x=y' >> ~/.bashrc"}),
        );
        assert!(!slot.cancel.load(Ordering::SeqCst));
        turn_done(&slot);
        assert!(slot.cancel.load(Ordering::SeqCst));
        assert!(slot.reviewer_tripped.load(Ordering::SeqCst));
        let events = slot.events.replay_since(0);
        assert!(events.iter().any(|e| {
            e["type"] == "reviewer_report"
                && e["rule"] == "SRC-REDLINE-AUDIT"
                && e["detail"].as_str().unwrap_or("").contains("持久化")
        }));
    }

    #[test]
    fn persist_and_load_reports_roundtrip() {
        let dir = std::env::temp_dir().join(format!("oxsy-reviewer-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let report = ReviewerReport {
            id: "reviewer-1".into(),
            session_id: "sess-reviewer-load".into(),
            run_id: "r-1".into(),
            reviewer: REVIEWER_NAME.into(),
            category: "deep_sqli".into(),
            rule: "SRC-REDLINE-SQLI-DEEP".into(),
            tool_name: "bash".into(),
            detail: "test".into(),
            action: "interrupted".into(),
            created_at_ms: 1,
        };
        persist_report(&dir, &report);
        let loaded = load_reports(&dir, "sess-reviewer-load");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].rule, "SRC-REDLINE-SQLI-DEEP");
        let _ = std::fs::remove_file(reports_path(&dir, "sess-reviewer-load"));
        let _ = std::fs::remove_dir(&dir);
    }
}
