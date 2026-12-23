//! Background task registry and the `<task-notification>` protocol (design doc §2.2.3,
//! §2.6, §2.7).
//!
//! A background subagent is registered here as a [`TaskState`] keyed by its agent id. The
//! registry is shared (`Arc`) between the main agent, its subagents and the tools
//! (`task_output`, `task_stop`, `send_message`) through [`crate::core::AgentContext`] and
//! [`crate::tools::ToolContext`].
//!
//! * **Version notification** — every state change bumps a `watch` version channel so
//!   [`TaskRegistry::wait_for_terminal`] can block a caller (`task_output(block=true)` or the
//!   main loop at `end_turn`) without polling.
//! * **Notification dedup** — [`TaskRegistry::complete`], [`fail`](TaskRegistry::fail) and
//!   [`kill`](TaskRegistry::kill) atomically flip `notified` from `false` to `true` and
//!   enqueue exactly one `<task-notification>` string before waking waiters. A task that was
//!   already stopped by `task_stop` never emits a second notification when its runner exits.
//! * **Inbox** — `send_message` queues user messages into a task's `pending_messages` and its
//!   shared `inbox`; the running agent loop drains the inbox at the start of its next round.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as AsyncMutex, watch};

/// Current time in milliseconds since the UNIX epoch (0 if the clock is before the epoch).
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Lifecycle status of a background task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Pending,
    Running,
    Completed,
    Failed,
    Killed,
}

impl TaskStatus {
    /// Whether no further transitions are possible (`Completed` / `Failed` / `Killed`).
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Killed)
    }

    /// Lower-case label used in notifications and tool output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Killed => "killed",
        }
    }
}

impl fmt::Display for TaskStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What kind of work a task represents (a background subagent or a background shell command).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Agent,
    Bash,
}

impl TaskKind {
    /// Lower-case label (`"agent"` or `"bash"`), matching the serde representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Bash => "bash",
        }
    }
}

/// State of one background task.
#[derive(Debug, Clone)]
pub struct TaskState {
    /// Task id (equal to the subagent's `agentId`).
    pub id: String,
    pub kind: TaskKind,
    pub status: TaskStatus,
    /// Short human-readable description (from the `agent` tool call).
    pub description: String,
    /// Subagent type name (`general-purpose`, `explore`, custom).
    pub agent_type: String,
    /// Model used by the subagent.
    pub model: String,
    /// Path of the subagent's JSONL transcript (also used to resume it).
    pub output_file: PathBuf,
    /// Start time in milliseconds since the UNIX epoch.
    pub start_time: u64,
    /// End time in milliseconds since the UNIX epoch (set on terminal transitions).
    pub end_time: Option<u64>,
    /// Whether the `<task-notification>` for this run has already been enqueued.
    pub notified: bool,
    /// Final assistant text (or partial text when stopped/failed).
    pub result: Option<String>,
    /// Error message when the task failed.
    pub error: Option<String>,
    /// Messages queued through `send_message` (mirrors the inbox until drained).
    pub pending_messages: Vec<String>,
    /// Turns consumed so far / at completion.
    pub turns: u32,
    /// Accumulated input tokens at completion.
    pub input_tokens: i64,
    /// Accumulated output tokens at completion.
    pub output_tokens: i64,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Cooperative cancel flag shared with the running agent loop (`task_stop` sets it).
    pub cancel_flag: Option<Arc<AtomicBool>>,
    /// Inbox shared with the running agent loop (`send_message` pushes into it).
    pub inbox: Option<Arc<AsyncMutex<Vec<String>>>>,
    /// Shell command line (Bash tasks only).
    pub command: Option<String>,
    /// Working directory the shell command runs in (Bash tasks only).
    pub cwd: Option<PathBuf>,
    /// Child process / process-group id of the shell (Bash tasks only).
    pub pid: Option<u32>,
    /// Process exit code once known (Bash tasks).
    pub exit_code: Option<i32>,
    /// Session that launched the task (when known), persisted in shell manifests.
    pub session_id: Option<String>,
}

impl TaskState {
    /// A fresh agent task in `Pending` status starting now.
    pub fn new_agent(
        id: impl Into<String>,
        description: impl Into<String>,
        agent_type: impl Into<String>,
        model: impl Into<String>,
        output_file: PathBuf,
    ) -> Self {
        Self {
            id: id.into(),
            kind: TaskKind::Agent,
            status: TaskStatus::Pending,
            description: description.into(),
            agent_type: agent_type.into(),
            model: model.into(),
            output_file,
            start_time: now_ms(),
            end_time: None,
            notified: false,
            result: None,
            error: None,
            pending_messages: Vec::new(),
            turns: 0,
            input_tokens: 0,
            output_tokens: 0,
            duration_ms: 0,
            cancel_flag: None,
            inbox: None,
            command: None,
            cwd: None,
            pid: None,
            exit_code: None,
            session_id: None,
        }
    }

    /// A fresh background shell task in `Pending` status starting now. `output_file` is the
    /// merged stdout/stderr log file (`<tasks_dir>/<id>.log`).
    pub fn new_bash(
        id: impl Into<String>,
        command: impl Into<String>,
        cwd: impl Into<PathBuf>,
        description: impl Into<String>,
        log_file: impl Into<PathBuf>,
    ) -> Self {
        Self {
            id: id.into(),
            kind: TaskKind::Bash,
            status: TaskStatus::Pending,
            description: description.into(),
            agent_type: "bash".to_string(),
            model: String::new(),
            output_file: log_file.into(),
            start_time: now_ms(),
            end_time: None,
            notified: false,
            result: None,
            error: None,
            pending_messages: Vec::new(),
            turns: 0,
            input_tokens: 0,
            output_tokens: 0,
            duration_ms: 0,
            cancel_flag: None,
            inbox: None,
            command: Some(command.into()),
            cwd: Some(cwd.into()),
            pid: None,
            exit_code: None,
            session_id: None,
        }
    }

    /// Wall-clock elapsed time in milliseconds (`end_time - start_time`, or until now while
    /// the task is still active).
    pub fn elapsed_ms(&self) -> u64 {
        let end = self.end_time.unwrap_or_else(now_ms);
        end.saturating_sub(self.start_time)
    }
}

/// Render the `<task-notification>` XML injected into the parent conversation when a task
/// reaches a terminal state.
pub fn format_task_notification(task: &TaskState) -> String {
    let status = task.status.as_str();
    let (summary, result) = match task.kind {
        TaskKind::Agent => {
            let summary = match task.status {
                TaskStatus::Completed => format!("Agent \"{}\" completed", task.description),
                TaskStatus::Failed => format!(
                    "Agent \"{}\" failed: {}",
                    task.description,
                    task.error.as_deref().unwrap_or("unknown error")
                ),
                TaskStatus::Killed => format!("Agent \"{}\" was stopped", task.description),
                _ => format!("Agent \"{}\" is {status}", task.description),
            };
            (summary, task.result.as_deref().unwrap_or("").to_string())
        }
        TaskKind::Bash => {
            let summary = match task.status {
                TaskStatus::Completed => {
                    format!("Background command \"{}\" completed (exit 0)", task.description)
                }
                TaskStatus::Failed => format!(
                    "Background command \"{}\" failed: {}",
                    task.description,
                    task.error.as_deref().unwrap_or("unknown error")
                ),
                TaskStatus::Killed => {
                    format!("Background command \"{}\" was stopped", task.description)
                }
                _ => format!("Background command \"{}\" is {status}", task.description),
            };
            let body = task
                .result
                .as_deref()
                .or(task.error.as_deref())
                .unwrap_or("");
            (summary, body.to_string())
        }
    };
    format!(
        "<task-notification>\n\
         <task-id>{}</task-id>\n\
         <status>{}</status>\n\
         <summary>{}</summary>\n\
         <result>{}</result>\n\
         <usage>turns: {}, input_tokens: {}, output_tokens: {}, duration_ms: {}</usage>\n\
         </task-notification>",
        task.id,
        status,
        summary,
        result,
        task.turns,
        task.input_tokens,
        task.output_tokens,
        task.duration_ms,
    )
}

// ---------------------------------------------------------------------------
// On-disk shell task manifests (`<OXSY_HOME>/tasks/<task_id>.json`)
// ---------------------------------------------------------------------------

/// Maximum number of recent shell manifests read back from disk when aggregating tasks.
pub const MAX_DISK_MANIFESTS: usize = 200;

/// Directory holding background shell logs (`<id>.log`) and manifests (`<id>.json`):
/// `<oxsy_home>/tasks`, or `<temp>/oxsy-tasks` when no home directory can be determined.
pub fn bash_tasks_dir() -> PathBuf {
    match crate::config::oxsy_home_dir() {
        Some(home) => home.join("tasks"),
        None => std::env::temp_dir().join("oxsy-tasks"),
    }
}

/// Whether `id` is safe to use as a manifest / log file stem (no path separators).
pub(crate) fn is_valid_task_file_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// JSON shape of `<tasks_dir>/<task_id>.json`. Every field has a serde default so older or
/// partially written manifests still deserialize.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct InnerManifest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub start_time: u64,
    #[serde(default)]
    pub end_time: Option<u64>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub result: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub log_file: Option<PathBuf>,
}

impl InnerManifest {
    fn from_task(task: &TaskState) -> Self {
        Self {
            id: task.id.clone(),
            command: task.command.clone(),
            cwd: task.cwd.clone(),
            description: task.description.clone(),
            session_id: task.session_id.clone(),
            start_time: task.start_time,
            end_time: task.end_time,
            duration_ms: if task.status.is_terminal() && task.duration_ms == 0 {
                task.elapsed_ms()
            } else {
                task.duration_ms
            },
            status: task.status.as_str().to_string(),
            exit_code: task.exit_code,
            error: task.error.clone(),
            result: task.result.clone(),
            pid: task.pid,
            log_file: Some(task.output_file.clone()),
        }
    }

    /// Reconstruct a [`TaskState`] view of this manifest (for `/api/tasks` merging).
    /// `interrupted` marks manifests that were still active on disk but have no live monitor
    /// in this process (server restarted while the command was running).
    pub(crate) fn to_task_state(&self, interrupted: bool) -> TaskState {
        let log_file = self
            .log_file
            .clone()
            .unwrap_or_else(|| bash_tasks_dir().join(format!("{}.log", self.id)));
        let mut task = TaskState::new_bash(
            self.id.clone(),
            self.command.clone().unwrap_or_default(),
            self.cwd.clone().unwrap_or_default(),
            self.description.clone(),
            log_file,
        );
        task.command = self.command.clone();
        task.cwd = self.cwd.clone();
        task.session_id = self.session_id.clone();
        task.pid = self.pid;
        task.exit_code = self.exit_code;
        task.start_time = self.start_time;
        task.notified = true;
        task.result = self.result.clone();
        task.status = if interrupted { TaskStatus::Failed } else { parse_manifest_status(&self.status) };
        if interrupted {
            task.error = Some("interrupted by server restart".to_string());
        } else {
            task.error = self.error.clone();
        }
        task.end_time = if task.status.is_terminal() {
            Some(self.end_time.unwrap_or_else(now_ms))
        } else {
            self.end_time
        };
        task.duration_ms = if task.status.is_terminal() {
            if self.duration_ms > 0 {
                self.duration_ms
            } else {
                task.end_time.unwrap_or_else(now_ms).saturating_sub(self.start_time)
            }
        } else {
            self.duration_ms
        };
        task
    }
}

fn parse_manifest_status(raw: &str) -> TaskStatus {
    match raw {
        "pending" => TaskStatus::Pending,
        "running" => TaskStatus::Running,
        "completed" => TaskStatus::Completed,
        "failed" => TaskStatus::Failed,
        "killed" => TaskStatus::Killed,
        _ => TaskStatus::Failed,
    }
}

fn manifest_path(id: &str) -> Option<PathBuf> {
    if !is_valid_task_file_id(id) {
        return None;
    }
    Some(bash_tasks_dir().join(format!("{id}.json")))
}

/// Best-effort atomic write of a Bash task's manifest to `<tasks_dir>/<id>.json`.
/// Never fails the registry transition (I/O errors are logged at debug level only).
pub(crate) fn persist_bash_manifest(task: &TaskState) {
    if task.kind != TaskKind::Bash {
        return;
    }
    let Some(path) = manifest_path(&task.id) else { return };
    let Some(dir) = path.parent() else { return };
    if let Err(err) = std::fs::create_dir_all(dir) {
        tracing::debug!(%err, dir = %dir.display(), "failed to create tasks dir for manifest");
        return;
    }
    let manifest = InnerManifest::from_task(task);
    let Ok(bytes) = serde_json::to_vec(&manifest) else { return };
    let tmp = dir.join(format!(".{}.json.tmp-{}", task.id, std::process::id()));
    match std::fs::write(&tmp, &bytes) {
        Ok(()) => {
            if let Err(err) = std::fs::rename(&tmp, &path) {
                tracing::debug!(%err, path = %path.display(), "failed to rename task manifest");
                let _ = std::fs::remove_file(&tmp);
            }
        }
        Err(err) => {
            tracing::debug!(%err, path = %tmp.display(), "failed to write task manifest");
        }
    }
}

/// Read up to [`MAX_DISK_MANIFESTS`] most recent manifests from `<tasks_dir>` (sorted by
/// `start_time` descending). Unreadable or malformed files are skipped.
pub(crate) fn load_bash_manifests() -> Vec<InnerManifest> {
    load_bash_manifests_from(&bash_tasks_dir())
}

pub(crate) fn load_bash_manifests_from(dir: &std::path::Path) -> Vec<InnerManifest> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut manifests: Vec<InnerManifest> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .filter_map(|path| std::fs::read(&path).ok())
        .filter_map(|bytes| serde_json::from_slice::<InnerManifest>(&bytes).ok())
        .filter(|m| !m.id.is_empty())
        .collect();
    manifests.sort_by(|a, b| b.start_time.cmp(&a.start_time).then_with(|| a.id.cmp(&b.id)));
    manifests.truncate(MAX_DISK_MANIFESTS);
    manifests
}

#[derive(Default)]
struct Inner {
    tasks: HashMap<String, TaskState>,
    order: Vec<String>,
    notifications: Vec<String>,
    /// Mid-run `<subagent-message>` updates sent by children via `respond_to_parent`; drained
    /// into the main agent's history alongside `<task-notification>` injections.
    parent_messages: Vec<String>,
    version: u64,
}

/// Shared registry of background tasks, their notification queue and a change version.
pub struct TaskRegistry {
    inner: Mutex<Inner>,
    version_tx: watch::Sender<u64>,
}

impl Default for TaskRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for TaskRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.lock();
        f.debug_struct("TaskRegistry")
            .field("tasks", &inner.tasks.len())
            .field("notifications", &inner.notifications.len())
            .field("parent_messages", &inner.parent_messages.len())
            .field("version", &inner.version)
            .finish()
    }
}

impl TaskRegistry {
    pub fn new() -> Self {
        let (version_tx, _rx) = watch::channel(0u64);
        Self { inner: Mutex::new(Inner::default()), version_tx }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn bump(&self, inner: &mut Inner) {
        inner.version = inner.version.wrapping_add(1);
        self.version_tx.send_replace(inner.version);
    }

    /// Insert (or replace) a task. Replacing keeps the original registration position, so a
    /// resumed agent keeps its slot in [`TaskRegistry::list`].
    pub fn register(&self, task: TaskState) -> TaskState {
        let mut inner = self.lock();
        let id = task.id.clone();
        if let Some(existing) = inner.tasks.get_mut(&id) {
            *existing = task.clone();
        } else {
            inner.order.push(id.clone());
            inner.tasks.insert(id, task.clone());
        }
        self.bump(&mut inner);
        drop(inner);
        if task.kind == TaskKind::Bash {
            persist_bash_manifest(&task);
        }
        task
    }

    /// Mutate a task's fields in place. Returns the updated state (or `None` for an unknown
    /// id). Does not change `notified` or enqueue notifications.
    pub fn update<F>(&self, id: &str, f: F) -> Option<TaskState>
    where
        F: FnOnce(&mut TaskState),
    {
        let mut inner = self.lock();
        let Some(state) = inner.tasks.get_mut(id) else { return None };
        f(state);
        let updated = state.clone();
        self.bump(&mut inner);
        Some(updated)
    }

    /// Look up a task by id.
    pub fn get(&self, id: &str) -> Option<TaskState> {
        self.lock().tasks.get(id).cloned()
    }

    /// All tasks in registration order.
    pub fn list(&self) -> Vec<TaskState> {
        let inner = self.lock();
        inner.order.iter().filter_map(|id| inner.tasks.get(id).cloned()).collect()
    }

    /// Unconditionally set a task's status (used for `Pending -> Running` bookkeeping). A
    /// terminal status cannot be overwritten by this method; it stays terminal. Terminal
    /// transitions through this method do not enqueue notifications — use
    /// [`complete`](Self::complete), [`fail`](Self::fail) or [`kill`](Self::kill) for that.
    pub fn set_status(&self, id: &str, status: TaskStatus) -> Option<TaskState> {
        let mut inner = self.lock();
        let state = inner.tasks.get_mut(id)?;
        if !state.status.is_terminal() {
            state.status = status;
            if status.is_terminal() {
                let now = now_ms();
                state.end_time.get_or_insert(now);
                if state.duration_ms == 0 {
                    state.duration_ms = now.saturating_sub(state.start_time);
                }
            }
        }
        let updated = state.clone();
        self.bump(&mut inner);
        drop(inner);
        if updated.kind == TaskKind::Bash {
            persist_bash_manifest(&updated);
        }
        Some(updated)
    }

    /// Transition a non-terminal task to `Completed` with `result`. Atomically marks
    /// `notified` and enqueues the `<task-notification>` the first time. Returns `None` when
    /// the task is unknown or already terminal (in particular, already `Killed`).
    pub fn complete(&self, id: &str, result: impl Into<String>) -> Option<TaskState> {
        let mut inner = self.lock();
        let updated = {
            let Inner { tasks, notifications, version, .. } = &mut *inner;
            let state = tasks.get_mut(id)?;
            if state.status.is_terminal() {
                return None;
            }
            let now = now_ms();
            state.status = TaskStatus::Completed;
            state.result = Some(result.into());
            state.end_time.get_or_insert(now);
            if state.duration_ms == 0 {
                state.duration_ms = now.saturating_sub(state.start_time);
            }
            if !state.notified {
                state.notified = true;
                notifications.push(format_task_notification(state));
            }
            let updated = state.clone();
            *version = version.wrapping_add(1);
            self.version_tx.send_replace(*version);
            updated
        };
        drop(inner);
        if updated.kind == TaskKind::Bash {
            persist_bash_manifest(&updated);
        }
        Some(updated)
    }

    /// Transition a non-terminal task to `Failed` with `error`. Like [`complete`], enqueues
    /// the notification once. Returns `None` when unknown or already terminal.
    pub fn fail(&self, id: &str, error: impl Into<String>) -> Option<TaskState> {
        let mut inner = self.lock();
        let updated = {
            let Inner { tasks, notifications, version, .. } = &mut *inner;
            let state = tasks.get_mut(id)?;
            if state.status.is_terminal() {
                return None;
            }
            let now = now_ms();
            state.status = TaskStatus::Failed;
            state.error = Some(error.into());
            state.end_time.get_or_insert(now);
            if state.duration_ms == 0 {
                state.duration_ms = now.saturating_sub(state.start_time);
            }
            if !state.notified {
                state.notified = true;
                notifications.push(format_task_notification(state));
            }
            let updated = state.clone();
            *version = version.wrapping_add(1);
            self.version_tx.send_replace(*version);
            updated
        };
        drop(inner);
        if updated.kind == TaskKind::Bash {
            persist_bash_manifest(&updated);
        }
        Some(updated)
    }

    /// Transition a pending/running task to `Killed`, setting its cancel flag. Atomically
    /// marks `notified` and enqueues the "was stopped" notification the first time. Returns
    /// `None` when the task is unknown or already terminal (nothing was changed, no
    /// notification is emitted).
    pub fn kill(&self, id: &str) -> Option<TaskState> {
        let mut inner = self.lock();
        let updated = {
            let Inner { tasks, notifications, version, .. } = &mut *inner;
            let state = tasks.get_mut(id)?;
            // Ask the running agent loop to stop even if the task already raced into a terminal
            // state (harmless no-op then).
            if let Some(flag) = &state.cancel_flag {
                flag.store(true, Ordering::SeqCst);
            }
            if state.status.is_terminal() {
                return None;
            }
            let now = now_ms();
            state.status = TaskStatus::Killed;
            state.end_time.get_or_insert(now);
            if state.duration_ms == 0 {
                state.duration_ms = now.saturating_sub(state.start_time);
            }
            if !state.notified {
                state.notified = true;
                notifications.push(format_task_notification(state));
            }
            let updated = state.clone();
            *version = version.wrapping_add(1);
            self.version_tx.send_replace(*version);
            updated
        };
        drop(inner);
        if updated.kind == TaskKind::Bash {
            persist_bash_manifest(&updated);
        }
        Some(updated)
    }

    /// Atomically flip `notified` from `false` to `true`. Returns `true` only for the first
    /// caller.
    pub fn mark_notified(&self, id: &str) -> bool {
        let mut inner = self.lock();
        let Some(state) = inner.tasks.get_mut(id) else { return false };
        if state.notified {
            return false;
        }
        state.notified = true;
        self.bump(&mut inner);
        true
    }

    /// Mark the task notified and enqueue `text` only if it has not been notified yet.
    pub fn notify_once(&self, id: &str, text: String) -> bool {
        let mut inner = self.lock();
        let Inner { tasks, notifications, version, .. } = &mut *inner;
        let Some(state) = tasks.get_mut(id) else { return false };
        if state.notified {
            return false;
        }
        state.notified = true;
        notifications.push(text);
        *version = version.wrapping_add(1);
        self.version_tx.send_replace(*version);
        true
    }

    /// Append raw notification text to the queue (delivered to the main agent on its next
    /// loop iteration).
    pub fn push_notification(&self, text: String) {
        let mut inner = self.lock();
        inner.notifications.push(text);
        self.bump(&mut inner);
    }

    /// Take every queued notification, in order.
    pub fn drain_notifications(&self) -> Vec<String> {
        let mut inner = self.lock();
        std::mem::take(&mut inner.notifications)
    }

    /// Queue a `<subagent-message>` update from a child (`respond_to_parent`) for delivery to
    /// the main agent at its next model step / auto-continue wake.
    pub fn push_parent_message(&self, text: String) {
        let mut inner = self.lock();
        inner.parent_messages.push(text);
        self.bump(&mut inner);
    }

    /// Take every queued `<subagent-message>` update, in order.
    pub fn drain_parent_messages(&self) -> Vec<String> {
        let mut inner = self.lock();
        std::mem::take(&mut inner.parent_messages)
    }

    /// Whether any notification is waiting to be drained.
    pub fn has_pending_notifications(&self) -> bool {
        !self.lock().notifications.is_empty()
    }

    /// Whether any `<subagent-message>` update is waiting to be drained.
    pub fn has_pending_parent_messages(&self) -> bool {
        !self.lock().parent_messages.is_empty()
    }

    /// Whether the main agent has any model-only message (task notification or subagent
    /// message) waiting to be injected.
    pub fn has_pending_model_messages(&self) -> bool {
        let inner = self.lock();
        !inner.notifications.is_empty() || !inner.parent_messages.is_empty()
    }

    /// Number of tasks that are still active (`Pending` or `Running`).
    pub fn running_count(&self) -> usize {
        self.lock().tasks.values().filter(|t| !t.status.is_terminal()).count()
    }

    /// Ids of all active (`Pending` or `Running`) tasks in registration order.
    pub fn active_ids(&self) -> Vec<String> {
        let inner = self.lock();
        inner
            .order
            .iter()
            .filter(|id| inner.tasks.get(*id).is_some_and(|t| !t.status.is_terminal()))
            .cloned()
            .collect()
    }

    /// Queue `message` for delivery to task `id`: pushes into the task's shared inbox (when
    /// present) and records it in `pending_messages`. Returns `None` for an unknown id.
    pub async fn push_message(&self, id: &str, message: impl Into<String>) -> Option<usize> {
        let message = message.into();
        let inbox = {
            let inner = self.lock();
            let state = inner.tasks.get(id)?;
            state.inbox.clone()
        };
        if let Some(inbox) = inbox {
            inbox.lock().await.push(message.clone());
        }
        let mut inner = self.lock();
        let state = inner.tasks.get_mut(id)?;
        state.pending_messages.push(message);
        let count = state.pending_messages.len();
        self.bump(&mut inner);
        Some(count)
    }

    /// Clear a task's recorded pending messages (called by the agent loop after it drained
    /// its inbox).
    pub fn clear_pending_messages(&self, id: &str) {
        let mut inner = self.lock();
        if let Some(state) = inner.tasks.get_mut(id) {
            if !state.pending_messages.is_empty() {
                state.pending_messages.clear();
                self.bump(&mut inner);
            }
        }
    }

    /// Subscribe to task-registry version bumps (used by the web session watcher to publish
    /// task snapshots and wake the supervisor when a background task completes).
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.version_tx.subscribe()
    }

    /// Wait until task `id` reaches a terminal status or `timeout` elapses.
    ///
    /// Returns the task's latest state (`None` for an unknown id). Check
    /// [`TaskStatus::is_terminal`] on the returned state to tell whether the task finished or
    /// the wait timed out. Wakes immediately on every registry change instead of polling.
    pub async fn wait_for_terminal(&self, id: &str, timeout: Duration) -> Option<TaskState> {
        let mut rx = self.version_tx.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            {
                let inner = self.lock();
                let state = inner.tasks.get(id)?;
                if state.status.is_terminal() {
                    return Some(state.clone());
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return self.get(id);
            }
            match tokio::time::timeout(remaining, rx.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => return self.get(id),
                Err(_) => return self.get(id),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent_task(id: &str, description: &str) -> TaskState {
        let mut state = TaskState::new_agent(
            id,
            description,
            "general-purpose",
            "test-model",
            PathBuf::from(format!("/tmp/agents/{id}.jsonl")),
        );
        state.status = TaskStatus::Running;
        state
    }

    #[test]
    fn status_labels_and_terminal_classification() {
        assert_eq!(TaskStatus::Pending.as_str(), "pending");
        assert_eq!(TaskStatus::Running.to_string(), "running");
        assert_eq!(TaskStatus::Completed.to_string(), "completed");
        assert!(!TaskStatus::Pending.is_terminal());
        assert!(!TaskStatus::Running.is_terminal());
        assert!(TaskStatus::Completed.is_terminal());
        assert!(TaskStatus::Failed.is_terminal());
        assert!(TaskStatus::Killed.is_terminal());
    }

    #[test]
    fn register_update_get_list_and_ordering() {
        let registry = TaskRegistry::new();
        registry.register(agent_task("a1", "first"));
        registry.register(agent_task("a2", "second"));
        assert_eq!(registry.running_count(), 2);
        assert_eq!(registry.active_ids(), vec!["a1", "a2"]);
        assert_eq!(registry.list().iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), vec!["a1", "a2"]);

        let updated = registry.update("a1", |task| task.turns = 3).expect("known task");
        assert_eq!(updated.turns, 3);
        assert_eq!(registry.get("a1").unwrap().turns, 3);
        assert!(registry.update("missing", |task| task.turns = 1).is_none());
        assert!(registry.get("missing").is_none());

        // Replacing an id keeps its position in the list.
        let mut a1 = agent_task("a1", "first again");
        a1.turns = 5;
        registry.register(a1);
        let list = registry.list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, "a1");
        assert_eq!(list[0].turns, 5);
        assert_eq!(list[1].id, "a2");
    }

    #[test]
    fn pending_to_running_via_set_status_and_terminal_is_sticky() {
        let registry = TaskRegistry::new();
        let mut task = agent_task("a1", "work");
        task.status = TaskStatus::Pending;
        registry.register(task);
        assert_eq!(registry.running_count(), 1, "pending tasks count as active");
        assert!(registry.get("a1").unwrap().end_time.is_none());

        let running = registry.set_status("a1", TaskStatus::Running).unwrap();
        assert_eq!(running.status, TaskStatus::Running);

        let completed = registry.complete("a1", "all done").unwrap();
        assert_eq!(completed.status, TaskStatus::Completed);
        assert_eq!(completed.result.as_deref(), Some("all done"));
        assert!(completed.end_time.is_some());
        assert!(completed.notified);
        assert_eq!(registry.running_count(), 0);
        assert!(registry.active_ids().is_empty());

        // Terminal statuses are sticky for set_status/complete/fail/kill.
        let unchanged = registry.set_status("a1", TaskStatus::Running).unwrap();
        assert_eq!(unchanged.status, TaskStatus::Completed);
        assert!(registry.complete("a1", "again").is_none());
        assert!(registry.fail("a1", "nope").is_none());
        assert!(registry.kill("a1").is_none());
        assert_eq!(registry.get("a1").unwrap().status, TaskStatus::Completed);
        assert_eq!(registry.drain_notifications().len(), 1, "no duplicate notification");
    }

    #[test]
    fn complete_enqueues_notification_xml_exactly_once() {
        let registry = TaskRegistry::new();
        registry.register(agent_task("a1", "run tests"));
        registry.update("a1", |task| {
            task.turns = 2;
            task.input_tokens = 24;
            task.output_tokens = 14;
            task.duration_ms = 1500;
        });

        let before = now_ms();
        let completed = registry.complete("a1", "bg-ok").unwrap();
        assert_eq!(completed.status, TaskStatus::Completed);
        assert!(completed.notified);
        assert!(completed.end_time.unwrap() >= before);
        assert_eq!(registry.running_count(), 0);

        assert!(registry.has_pending_notifications());
        let notifications = registry.drain_notifications();
        assert_eq!(notifications.len(), 1);
        let xml = &notifications[0];
        assert!(xml.starts_with("<task-notification>\n"), "{xml}");
        assert!(xml.contains("<task-id>a1</task-id>"), "{xml}");
        assert!(xml.contains("<status>completed</status>"), "{xml}");
        assert!(xml.contains("<summary>Agent \"run tests\" completed</summary>"), "{xml}");
        assert!(xml.contains("<result>bg-ok</result>"), "{xml}");
        assert!(
            xml.contains("<usage>turns: 2, input_tokens: 24, output_tokens: 14, duration_ms: 1500</usage>"),
            "{xml}"
        );
        assert!(xml.trim_end().ends_with("</task-notification>"), "{xml}");

        // Queue is empty and a second completion can never notify again.
        assert!(!registry.has_pending_notifications());
        assert!(registry.complete("a1", "again").is_none());
        assert!(registry.drain_notifications().is_empty());
        assert!(!registry.mark_notified("a1"), "already notified");
    }

    #[test]
    fn parent_messages_are_queued_drained_and_count_as_model_messages() {
        let registry = TaskRegistry::new();
        assert!(!registry.has_pending_parent_messages());
        assert!(!registry.has_pending_model_messages());
        let before = *registry.version_tx.borrow();
        registry.push_parent_message("<subagent-message>A</subagent-message>".into());
        registry.push_parent_message("<subagent-message>B</subagent-message>".into());
        assert!(*registry.version_tx.borrow() > before, "pushing wakes watchers");
        assert!(registry.has_pending_parent_messages());
        assert!(registry.has_pending_model_messages());
        assert!(!registry.has_pending_notifications());

        let drained = registry.drain_parent_messages();
        assert_eq!(drained.len(), 2);
        assert!(drained[0].contains(">A<"));
        assert!(drained[1].contains(">B<"));
        assert!(!registry.has_pending_parent_messages());
        assert!(!registry.has_pending_model_messages());

        // Notifications also count as model messages.
        registry.push_notification("<task-notification>x</task-notification>".into());
        assert!(registry.has_pending_model_messages());
        let _ = registry.drain_notifications();
        assert!(!registry.has_pending_model_messages());
    }

    #[test]
    fn fail_records_error_and_emits_failed_notification() {
        let registry = TaskRegistry::new();
        registry.register(agent_task("a2", "flaky job"));
        let failed = registry.fail("a2", "gateway boom").unwrap();
        assert_eq!(failed.status, TaskStatus::Failed);
        assert_eq!(failed.error.as_deref(), Some("gateway boom"));
        assert!(failed.notified);
        let notifications = registry.drain_notifications();
        assert_eq!(notifications.len(), 1);
        assert!(notifications[0].contains("<status>failed</status>"), "{}", notifications[0]);
        assert!(notifications[0].contains("<summary>Agent \"flaky job\" failed: gateway boom</summary>"), "{}", notifications[0]);
        assert!(registry.fail("a2", "again").is_none());
        assert!(registry.drain_notifications().is_empty());
    }

    #[test]
    fn kill_sets_cancel_flag_and_notifies_once() {
        let registry = TaskRegistry::new();
        let mut task = agent_task("a3", "slow job");
        let flag = Arc::new(AtomicBool::new(false));
        task.cancel_flag = Some(Arc::clone(&flag));
        registry.register(task);

        let killed = registry.kill("a3").unwrap();
        assert_eq!(killed.status, TaskStatus::Killed);
        assert!(killed.notified);
        assert!(killed.end_time.is_some());
        assert!(flag.load(Ordering::SeqCst), "kill must set the cancel flag");

        let notifications = registry.drain_notifications();
        assert_eq!(notifications.len(), 1);
        assert!(notifications[0].contains("<status>killed</status>"), "{}", notifications[0]);
        assert!(notifications[0].contains("<summary>Agent \"slow job\" was stopped</summary>"), "{}", notifications[0]);

        // The runner finishing afterwards cannot change the status or emit a second notice.
        assert!(registry.complete("a3", "late result").is_none());
        assert!(registry.fail("a3", "late error").is_none());
        assert!(registry.kill("a3").is_none());
        assert!(registry.drain_notifications().is_empty());
        assert!(registry.kill("missing").is_none());
    }

    #[test]
    fn mark_notified_and_notify_once_dedup() {
        let registry = TaskRegistry::new();
        registry.register(agent_task("a4", "dedup"));

        assert!(registry.notify_once("a4", "first".into()));
        assert!(!registry.notify_once("a4", "second".into()));
        assert!(!registry.mark_notified("a4"));
        assert_eq!(registry.drain_notifications(), vec!["first".to_string()]);
        assert!(!registry.notify_once("missing", "x".into()));
        assert!(!registry.mark_notified("missing"));

        // Raw pushes bypass dedup and drain in order.
        registry.push_notification("raw-1".into());
        registry.push_notification("raw-2".into());
        assert!(registry.has_pending_notifications());
        assert_eq!(registry.drain_notifications(), vec!["raw-1".to_string(), "raw-2".to_string()]);
        assert!(registry.drain_notifications().is_empty());
    }

    #[tokio::test]
    async fn wait_for_terminal_wakes_when_task_completes() {
        let registry = Arc::new(TaskRegistry::new());
        registry.register(agent_task("a5", "eventually done"));

        let completer = Arc::clone(&registry);
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            completer.complete("a5", "woke up");
        });

        let started = tokio::time::Instant::now();
        let state = registry.wait_for_terminal("a5", Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Completed);
        assert_eq!(state.result.as_deref(), Some("woke up"));
        assert!(started.elapsed() < Duration::from_secs(5), "must wake on completion, not time out");
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn wait_for_terminal_returns_running_state_on_timeout_and_none_when_unknown() {
        let registry = TaskRegistry::new();
        registry.register(agent_task("a6", "never finishes"));

        let started = tokio::time::Instant::now();
        let state = registry.wait_for_terminal("a6", Duration::from_millis(40)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Running, "timeout returns the latest state");
        assert!(!state.status.is_terminal());
        assert!(started.elapsed() >= Duration::from_millis(30));

        assert!(registry.wait_for_terminal("missing", Duration::from_millis(10)).await.is_none());
        // Already terminal returns immediately.
        registry.kill("a6");
        let state = registry.wait_for_terminal("a6", Duration::from_millis(10)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Killed);
    }

    #[tokio::test]
    async fn wait_ignores_unrelated_updates_and_wakes_on_kill() {
        let registry = Arc::new(TaskRegistry::new());
        registry.register(agent_task("a7", "kill me"));

        let killer = Arc::clone(&registry);
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            killer.update("a7", |task| task.turns = 1); // unrelated update must not satisfy the wait
            tokio::time::sleep(Duration::from_millis(15)).await;
            killer.kill("a7");
        });

        let state = registry.wait_for_terminal("a7", Duration::from_secs(5)).await.unwrap();
        assert_eq!(state.status, TaskStatus::Killed);
        assert_eq!(state.turns, 1);
        handle.await.unwrap();
        assert_eq!(registry.drain_notifications().len(), 1, "kill notification emitted once");
    }

    #[tokio::test]
    async fn push_message_delivers_to_shared_inbox_and_records_pending() {
        let registry = TaskRegistry::new();
        let mut task = agent_task("a8", "chatty");
        let inbox = Arc::new(AsyncMutex::new(Vec::new()));
        task.inbox = Some(Arc::clone(&inbox));
        registry.register(task);

        let count = registry.push_message("a8", "hello").await.unwrap();
        assert_eq!(count, 1);
        assert_eq!(registry.get("a8").unwrap().pending_messages, vec!["hello".to_string()]);
        assert_eq!(inbox.lock().await.as_slice(), &["hello".to_string()]);

        // The agent loop drains the inbox itself, then clears the recorded pending list.
        let drained: Vec<String> = { let mut guard = inbox.lock().await; std::mem::take(&mut *guard) };
        assert_eq!(drained, vec!["hello".to_string()]);
        registry.clear_pending_messages("a8");
        assert!(registry.get("a8").unwrap().pending_messages.is_empty());

        assert!(registry.push_message("missing", "x").await.is_none());

        // Without a shared inbox, the message is still recorded.
        registry.register(agent_task("a9", "no inbox"));
        assert_eq!(registry.push_message("a9", "queued").await, Some(1));
        assert_eq!(registry.get("a9").unwrap().pending_messages, vec!["queued".to_string()]);
    }

    #[test]
    fn task_kind_and_status_serialize_for_the_web_api() {
        assert_eq!(serde_json::to_value(TaskKind::Agent).unwrap(), serde_json::json!("agent"));
        assert_eq!(serde_json::to_value(TaskKind::Bash).unwrap(), serde_json::json!("bash"));
        assert_eq!(TaskKind::Bash.as_str(), "bash");
        assert_eq!(TaskKind::Agent.as_str(), "agent");
        assert_eq!(serde_json::to_value(TaskStatus::Pending).unwrap(), serde_json::json!("pending"));
        assert_eq!(serde_json::to_value(TaskStatus::Running).unwrap(), serde_json::json!("running"));
        assert_eq!(serde_json::to_value(TaskStatus::Completed).unwrap(), serde_json::json!("completed"));
        assert_eq!(serde_json::to_value(TaskStatus::Failed).unwrap(), serde_json::json!("failed"));
        assert_eq!(serde_json::to_value(TaskStatus::Killed).unwrap(), serde_json::json!("killed"));
    }

    #[test]
    fn task_state_elapsed_and_duration_on_terminal() {
        let registry = TaskRegistry::new();
        let mut task = agent_task("a10", "timed");
        task.start_time = now_ms().saturating_sub(250);
        task.duration_ms = 0;
        registry.register(task);
        let completed = registry.complete("a10", "ok").unwrap();
        assert!(completed.duration_ms >= 200, "duration computed from start_time: {}", completed.duration_ms);
        assert!(completed.elapsed_ms() >= 200);
    }

    #[test]
    fn new_bash_metadata_and_notification_format() {
        let log = std::env::temp_dir().join(format!("oxsy-tasks-test-{}.log", uuid::Uuid::new_v4()));
        let task = TaskState::new_bash("b-test01", "echo 你好", "/tmp", "say hi in Chinese", &log);
        assert_eq!(task.kind, TaskKind::Bash);
        assert_eq!(task.status, TaskStatus::Pending);
        assert_eq!(task.command.as_deref(), Some("echo 你好"));
        assert_eq!(task.cwd.as_deref(), Some(std::path::Path::new("/tmp")));
        assert_eq!(task.output_file, log);
        assert_eq!(task.pid, None);
        assert_eq!(task.agent_type, "bash");
        assert!(task.start_time > 0);

        // Agent notification text is unchanged verbatim.
        let agent = agent_task("ag1", "run tests");
        assert_eq!(
            format_task_notification(&agent),
            "<task-notification>\n\
             <task-id>ag1</task-id>\n\
             <status>running</status>\n\
             <summary>Agent \"run tests\" is running</summary>\n\
             <result></result>\n\
             <usage>turns: 0, input_tokens: 0, output_tokens: 0, duration_ms: 0</usage>\n\
             </task-notification>"
        );

        let mut completed = task.clone();
        completed.status = TaskStatus::Completed;
        completed.result = Some("你好".to_string());
        completed.duration_ms = 1234;
        let xml = format_task_notification(&completed);
        assert!(xml.contains("<task-id>b-test01</task-id>"), "{xml}");
        assert!(xml.contains("<status>completed</status>"), "{xml}");
        assert!(
            xml.contains("<summary>Background command \"say hi in Chinese\" completed (exit 0)</summary>"),
            "{xml}"
        );
        assert!(xml.contains("<result>你好</result>"), "{xml}");
        assert!(xml.contains("<usage>") && xml.contains("duration_ms: 1234"), "{xml}");

        let mut failed = task.clone();
        failed.status = TaskStatus::Failed;
        failed.error = Some("exit code 3: boom".to_string());
        let xml = format_task_notification(&failed);
        assert!(xml.contains("<summary>Background command \"say hi in Chinese\" failed: exit code 3: boom</summary>"), "{xml}");
        assert!(xml.contains("<result>exit code 3: boom</result>"), "{xml}");

        let mut killed = task;
        killed.status = TaskStatus::Killed;
        let xml = format_task_notification(&killed);
        assert!(xml.contains("<status>killed</status>"), "{xml}");
        assert!(xml.contains("<summary>Background command \"say hi in Chinese\" was stopped</summary>"), "{xml}");
    }

    #[test]
    fn manifest_roundtrip_and_interrupted_detection() {
        let dir = std::env::temp_dir().join(format!("oxsy-manifest-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("b-mani01.log");
        let mut task = TaskState::new_bash("b-mani01", "sleep 30", dir.clone(), "sleep", &log);
        task.session_id = Some("sess-1".to_string());
        task.pid = Some(4242);
        task.status = TaskStatus::Running;

        // Write manifests via InnerManifest directly into an isolated dir.
        let m = InnerManifest::from_task(&task);
        std::fs::write(dir.join("b-mani01.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        // Partial old manifest with only id + status + start_time also deserializes.
        std::fs::write(dir.join("b-old.json"), b"{\"id\":\"b-old\",\"status\":\"completed\",\"start_time\":5}").unwrap();

        let loaded = load_bash_manifests_from(&dir);
        assert_eq!(loaded.len(), 2);
        let first = &loaded[0]; // start_time newer first
        assert_eq!(first.id, "b-mani01");
        let st = first.to_task_state(true);
        assert_eq!(st.status, TaskStatus::Failed);
        assert_eq!(st.error.as_deref(), Some("interrupted by server restart"));
        assert_eq!(st.session_id.as_deref(), Some("sess-1"));
        assert_eq!(st.command.as_deref(), Some("sleep 30"));

        let st_ok = loaded[1].to_task_state(false);
        assert_eq!(st_ok.id, "b-old");
        assert_eq!(st_ok.status, TaskStatus::Completed);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
