//! Newline-delimited JSON (`JSON Lines`, UTF-8) stdio client for the Python browser sidecar.
//!
//! Protocol (one JSON object per line on child stdout; stderr is free-form logs):
//! * Request:  `{"id": <u64>, "method": "...", "params": {...}}`
//! * Response: `{"id": <u64>, "result": {...}}` or `{"id": <u64>, "error": {"message": "..."}}`
//! * Notification (no `id`): `{"method": "traffic", "params": {...}}`
//!
//! * stdin writes are serialized by an async mutex and flushed per line.
//! * stdout is read on a background task; responses are matched to pending `oneshot`
//!   senders by `id`, notifications are dispatched to `on_notification`.
//! * stderr is **always drained continuously** into a tracing debug sink + a bounded ring of
//!   recent lines for diagnostics, so a chatty sidecar can never block on a full stderr pipe.
//! * Child exit / EOF fails every pending request, marks the client not alive and invokes
//!   `on_exit` once. Dropping (or killing) the client kills the child and its process group.

use crate::browser::BrowserError;
use crate::tools::bash::{is_sensitive_env_var, kill_process_tree};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, oneshot};

/// Maximum number of stderr lines retained for crash/timeout diagnostics.
const STDERR_TAIL_MAX_LINES: usize = 40;
/// Maximum characters kept per stderr line in the diagnostic tail.
const STDERR_TAIL_LINE_CHARS: usize = 500;

type PendingMap = Arc<StdMutex<HashMap<u64, oneshot::Sender<Result<Value, BrowserError>>>>>;

/// Parameters used to spawn a sidecar child process.
#[derive(Clone)]
pub struct SidecarLaunch {
    /// Program to execute (normally `python_bin`).
    pub program: PathBuf,
    /// Command-line arguments (normally `["-m", "oxsy_browser"]`).
    pub args: Vec<String>,
    /// Working directory for the child (`None` -> inherit current dir).
    pub cwd: Option<PathBuf>,
    /// Extra environment variables applied after filtering sensitive `KEY`/`SECRET`/`TOKEN` vars.
    pub extra_env: Vec<(String, String)>,
    /// Directory prepended to `PYTHONPATH` (lets `-m oxsy_browser` resolve from a checkout).
    pub python_path_prepend: Option<PathBuf>,
}

impl std::fmt::Debug for SidecarLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SidecarLaunch")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field("python_path_prepend", &self.python_path_prepend)
            .finish()
    }
}

/// Live stdio connection to one sidecar process. Thread-safe; `request` may be called
/// concurrently (responses are correlated by `id`).
pub struct SidecarClient {
    child: Arc<StdMutex<Option<Child>>>,
    stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    pending: PendingMap,
    next_id: AtomicU64,
    alive: Arc<AtomicBool>,
    exited_notified: Arc<AtomicBool>,
    stderr_tail: Arc<StdMutex<VecDeque<String>>>,
    on_exit: Arc<dyn Fn(&str) + Send + Sync>,
}

impl std::fmt::Debug for SidecarClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SidecarClient")
            .field("alive", &self.is_alive())
            .field("pid", &self.pid())
            .finish()
    }
}

impl SidecarClient {
    /// Spawn the child process and start stdout/stderr reader tasks.
    pub fn spawn(
        launch: &SidecarLaunch,
        on_notification: Arc<dyn Fn(&str, &Value) + Send + Sync>,
        on_exit: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Result<Arc<Self>, BrowserError> {
        let mut cmd = Command::new(&launch.program);
        cmd.args(&launch.args);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.kill_on_drop(true);
        if let Some(cwd) = &launch.cwd {
            if cwd.is_dir() {
                cmd.current_dir(cwd);
            }
        }
        #[cfg(unix)]
        {
            // Own process group so Chrome (spawned by the sidecar) can be cleaned up with it
            // and timeouts/crashes do not leak orphaned grandchildren.
            cmd.process_group(0);
        }

        // Strip credentials/keys from inherited environment; keep PATH, HOME, etc.
        cmd.env_clear();
        for (name, value) in std::env::vars_os() {
            if name.to_str().is_some_and(is_sensitive_env_var) {
                continue;
            }
            if name.to_str() == Some("PYTHONPATH") {
                continue;
            }
            cmd.env(name, value);
        }
        if let Some(dir) = &launch.python_path_prepend {
            // Prepend `browser_dir` so `-m oxsy_browser` also resolves from an uninstalled checkout.
            let sep = if cfg!(windows) { ";" } else { ":" };
            let final_pp = match std::env::var("PYTHONPATH").ok().filter(|s| !s.trim().is_empty()) {
                Some(rest) => format!("{}{}{rest}", dir.display(), sep),
                None => dir.display().to_string(),
            };
            cmd.env("PYTHONPATH", final_pp);
        }
        cmd.env("PYTHONUNBUFFERED", "1");
        for (k, v) in &launch.extra_env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().map_err(|err| {
            BrowserError::Transport(format!(
                "failed to spawn browser sidecar `{}` {}: {err}",
                launch.program.display(),
                launch.args.join(" ")
            ))
        })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            BrowserError::Transport("browser sidecar stdin pipe unavailable".to_string())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            BrowserError::Transport("browser sidecar stdout pipe unavailable".to_string())
        })?;
        let stderr = child.stderr.take();
        let pid = child.id();

        let pending: PendingMap = Arc::new(StdMutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let exited_notified = Arc::new(AtomicBool::new(false));
        let stderr_tail = Arc::new(StdMutex::new(VecDeque::new()));

        if let Some(stderr) = stderr {
            let tail = Arc::clone(&stderr_tail);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                loop {
                    match lines.next_line().await {
                        Ok(Some(line)) => {
                            tracing::debug!(target: "oxsy::browser::sidecar", pid = ?pid, "sidecar stderr: {line}");
                            let snippet: String = line.chars().take(STDERR_TAIL_LINE_CHARS).collect();
                            let mut guard = tail.lock().unwrap_or_else(|p| p.into_inner());
                            if guard.len() >= STDERR_TAIL_MAX_LINES {
                                guard.pop_front();
                            }
                            guard.push_back(snippet);
                        }
                        Ok(None) => break,
                        Err(err) => {
                            tracing::debug!(target: "oxsy::browser::sidecar", %err, "sidecar stderr read error");
                            break;
                        }
                    }
                }
            });
        }

        // stdout protocol reader.
        {
            let pending = Arc::clone(&pending);
            let alive = Arc::clone(&alive);
            let exited_notified = Arc::clone(&exited_notified);
            let tail = Arc::clone(&stderr_tail);
            let on_exit = Arc::clone(&on_exit);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                loop {
                    match lines.next_line().await {
                        Ok(Some(line)) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            match serde_json::from_str::<Value>(trimmed) {
                                Ok(val) => {
                                    if let Some(id) = val.get("id").and_then(Value::as_u64) {
                                        let tx = pending
                                            .lock()
                                            .unwrap_or_else(|p| p.into_inner())
                                            .remove(&id);
                                        if let Some(tx) = tx {
                                            match val.get("error").filter(|e| !e.is_null()) {
                                                Some(err) => {
                                                    let msg = err
                                                        .get("message")
                                                        .and_then(Value::as_str)
                                                        .map(str::to_string)
                                                        .unwrap_or_else(|| err.to_string());
                                                    let _ = tx.send(Err(BrowserError::Rpc(msg)));
                                                }
                                                None => {
                                                    let result =
                                                        val.get("result").cloned().unwrap_or(Value::Null);
                                                    let _ = tx.send(Ok(result));
                                                }
                                            }
                                        }
                                    } else if let Some(method) = val.get("method").and_then(Value::as_str)
                                    {
                                        let params = val.get("params").cloned().unwrap_or(Value::Null);
                                        on_notification(method, &params);
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        target: "oxsy::browser::sidecar",
                                        %err,
                                        "ignoring non-JSON line on sidecar stdout"
                                    );
                                }
                            }
                        }
                        Ok(None) => {
                            alive.store(false, Ordering::SeqCst);
                            // Give the stderr reader task a moment to drain final crash output so
                            // diagnostics include the real cause instead of only startup lines.
                            tokio::time::sleep(Duration::from_millis(150)).await;
                            let tail_str = format_tail(&tail);
                            let reason = if tail_str.is_empty() {
                                "browser sidecar closed stdout (sidecar process exited)".to_string()
                            } else {
                                format!("browser sidecar closed stdout (sidecar process exited); recent stderr:\n{tail_str}")
                            };
                            tracing::warn!(target: "oxsy::browser::sidecar", reason = %reason, "browser sidecar exited");
                            fail_all_pending(&pending, &reason);
                            notify_exit_once(&exited_notified, &on_exit, &reason);
                            break;
                        }
                        Err(err) => {
                            alive.store(false, Ordering::SeqCst);
                            let reason = format!("error reading browser sidecar stdout: {err}");
                            fail_all_pending(&pending, &reason);
                            notify_exit_once(&exited_notified, &on_exit, &reason);
                            break;
                        }
                    }
                }
            });
        }

        Ok(Arc::new(Self {
            child: Arc::new(StdMutex::new(Some(child))),
            stdin: Arc::new(AsyncMutex::new(Some(stdin))),
            pending,
            next_id: AtomicU64::new(1),
            alive,
            exited_notified,
            stderr_tail,
            on_exit,
        }))
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.lock().unwrap_or_else(|p| p.into_inner()).as_ref().and_then(Child::id)
    }

    /// Send one JSON Lines request and await its matching response (by `id`).
    ///
    /// On timeout the child is killed and marked not alive so a wedged sidecar cannot block
    /// subsequent calls (the manager restarts it cleanly on the next call).
    pub async fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, BrowserError> {
        self.request_cancellable(method, params, timeout, None, None).await
    }

    /// Like [`Self::request`], but races the write/response against a cooperative `cancel`
    /// flag. When the flag is set before the sidecar answers, the pending entry is removed,
    /// a best-effort `cancel` RPC naming this request id (and optional owner) is sent so the
    /// sidecar stops the in-flight operation without killing Chrome or affecting other tabs,
    /// and [`BrowserError::Cancelled`] is returned promptly.
    pub async fn request_cancellable(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
        cancel: Option<Arc<AtomicBool>>,
        owner: Option<&str>,
    ) -> Result<Value, BrowserError> {
        if crate::browser::cancel_requested(cancel.as_ref()) {
            return Err(BrowserError::Cancelled);
        }
        if !self.is_alive() {
            return Err(BrowserError::Transport(format!(
                "browser sidecar is not running{}",
                self.stderr_suffix()
            )));
        }
        let timeout_ms = timeout.as_millis() as u64;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, tx);

        let message = json!({"id": id, "method": method, "params": params});
        let mut line = serde_json::to_string(&message).map_err(|err| {
            self.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
            BrowserError::Protocol(format!("failed to encode sidecar request `{method}`: {err}"))
        })?;
        line.push('\n');
        let line_bytes = line.into_bytes();

        let write_timeout = timeout.min(Duration::from_secs(15)).max(Duration::from_millis(1));
        let write_future = tokio::time::timeout(write_timeout, async {
            let mut guard = self.stdin.lock().await;
            match guard.as_mut() {
                Some(stdin) => {
                    stdin.write_all(&line_bytes).await?;
                    stdin.flush().await
                }
                None => Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "stdin closed")),
            }
        });
        tokio::pin!(write_future);
        let write_result = match cancel.as_ref() {
            Some(flag) => {
                tokio::select! {
                    biased;
                    _ = crate::providers::llm::wait_for_cancel(Arc::clone(flag)) => {
                        self.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                        self.send_cancel_best_effort(id, owner).await;
                        return Err(BrowserError::Cancelled);
                    }
                    result = &mut write_future => result,
                }
            }
            None => write_future.await,
        };

        match write_result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                self.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                let reason = format!(
                    "failed to write `{method}` to browser sidecar stdin: {err}{}",
                    self.stderr_suffix()
                );
                self.mark_dead_and_kill(&reason);
                return Err(BrowserError::Transport(reason));
            }
            Err(_) => {
                self.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                self.mark_dead_and_kill("browser sidecar stdin write timed out");
                return Err(BrowserError::Timeout { method: method.to_string(), timeout_ms });
            }
        }

        let response_future = tokio::time::timeout(timeout, rx);
        tokio::pin!(response_future);
        let response = match cancel.as_ref() {
            Some(flag) => {
                tokio::select! {
                    biased;
                    _ = crate::providers::llm::wait_for_cancel(Arc::clone(flag)) => {
                        self.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                        self.send_cancel_best_effort(id, owner).await;
                        return Err(BrowserError::Cancelled);
                    }
                    result = &mut response_future => result,
                }
            }
            None => response_future.await,
        };
        let result = match response {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => {
                self.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                Err(BrowserError::Transport(format!(
                    "browser sidecar connection closed while awaiting `{method}`{}",
                    self.stderr_suffix()
                )))
            }
            Err(_) => {
                self.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
                let err = BrowserError::Timeout { method: method.to_string(), timeout_ms };
                if is_soft_timeout_method(method) {
                    // Ordinary control/view RPC timeouts must not kill the sidecar (and with it
                    // the whole Chrome instance shared by every owner). The sidecar enforces its
                    // own RPC deadline; the manager issues a best-effort `cancel` (stopLoading)
                    // and keeps the browser alive.
                    return Err(err);
                }
                self.terminate(&format!("{err} (shutting down hung sidecar)"), Duration::from_secs(4))
                    .await;
                Err(err)
            }
        };
        if crate::browser::cancel_requested(cancel.as_ref())
            && matches!(&result, Err(BrowserError::Rpc(message)) if message.to_ascii_lowercase().contains("cancel"))
        {
            return Err(BrowserError::Cancelled);
        }
        result
    }

    /// Send a best-effort `cancel` RPC targeting one in-flight request id (with the owning
    /// agent when known). The response is intentionally not awaited (the new id has no
    /// pending waiter); failures are ignored so cancellation always returns promptly.
    async fn send_cancel_best_effort(&self, request_id: u64, owner: Option<&str>) {
        if !self.is_alive() {
            return;
        }
        let cancel_id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let mut params = json!({ "request_id": request_id });
        if let Some(owner) = owner.map(str::trim).filter(|value| !value.is_empty()) {
            params["owner"] = json!(owner);
        }
        let message = json!({"id": cancel_id, "method": "cancel", "params": params});
        let Ok(mut line) = serde_json::to_string(&message) else {
            return;
        };
        line.push('\n');
        let line_bytes = line.into_bytes();
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            let mut guard = self.stdin.lock().await;
            if let Some(stdin) = guard.as_mut() {
                let _ = stdin.write_all(&line_bytes).await;
                let _ = stdin.flush().await;
            }
        })
        .await;
    }

    /// Graceful-first teardown: close stdin (EOF triggers sidecar cleanup), send SIGTERM on
    /// Unix (sidecar handler cancels current work and kills Chrome's process group), wait up
    /// to `grace`, then SIGKILL the sidecar process group as a last resort. Never leaves Chrome
    /// orphaned when the sidecar is responsive to SIGTERM.
    pub async fn terminate(&self, reason: &str, grace: Duration) {
        self.alive.store(false, Ordering::SeqCst);
        {
            let mut stdin_guard = self.stdin.lock().await;
            stdin_guard.take(); // close pipe -> sidecar sees EOF
        }
        let child_opt = self
            .child
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(mut child) = child_opt {
            if let Some(pid) = child.id() {
                send_sigterm(pid);
            }
            if tokio::time::timeout(grace, child.wait()).await.is_err() {
                kill_process_tree(&mut child);
            }
            drop(child);
        }
        fail_all_pending(&self.pending, reason);
        notify_exit_once(&self.exited_notified, &self.on_exit, reason);
    }

    /// Kill the child process (and its process group on Unix) and fail pending requests.
    pub fn kill(&self, reason: &str) {
        self.mark_dead_and_kill(reason);
    }

    fn mark_dead_and_kill(&self, reason: &str) {
        self.alive.store(false, Ordering::SeqCst);
        fail_all_pending(&self.pending, reason);
        if let Some(child) = self
            .child
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_mut()
        {
            kill_process_tree(child);
        }
        notify_exit_once(&self.exited_notified, &self.on_exit, reason);
    }

    fn stderr_suffix(&self) -> String {
        let tail = format_tail(&self.stderr_tail);
        if tail.is_empty() { String::new() } else { format!("; recent stderr:\n{tail}") }
    }
}

impl Drop for SidecarClient {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
        fail_all_pending(&self.pending, "browser sidecar client dropped");
        // Close stdin so the sidecar sees EOF and runs its graceful teardown (kills Chrome),
        // then send SIGTERM. A detached thread escalates to SIGKILL if it has not exited.
        if let Ok(mut g) = self.stdin.try_lock() {
            g.take();
        }
        let child = self
            .child
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(mut child) = child {
            if let Some(pid) = child.id() {
                send_sigterm(pid);
            }
            std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(4);
                while std::time::Instant::now() < deadline {
                    match child.try_wait() {
                        Ok(Some(_)) | Err(_) => return,
                        Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
                kill_process_tree(&mut child);
            });
        }
    }
}

/// Whether a timed-out RPC should leave the sidecar/Chrome running (view/input/cancel control
/// RPCs) instead of killing it. Long data/action RPCs (`act`, `state`, `start`, ...) keep the
/// hard-kill behaviour so a wedged action can be recovered by a clean restart.
pub fn is_soft_timeout_method(method: &str) -> bool {
    matches!(method, "view" | "input" | "cancel")
}

#[cfg(unix)]
fn send_sigterm(pid: u32) {
    let p = nix::unistd::Pid::from_raw(pid as i32);
    let _ = nix::sys::signal::kill(p, nix::sys::signal::Signal::SIGTERM);
}

#[cfg(windows)]
fn send_sigterm(_pid: u32) {}

fn fail_all_pending(pending: &PendingMap, reason: &str) {
    let senders: Vec<oneshot::Sender<Result<Value, BrowserError>>> = {
        let mut guard = pending.lock().unwrap_or_else(|p| p.into_inner());
        guard.drain().map(|(_, tx)| tx).collect()
    };
    for tx in senders {
        let _ = tx.send(Err(BrowserError::Transport(reason.to_string())));
    }
}

fn notify_exit_once(
    notified: &AtomicBool,
    on_exit: &Arc<dyn Fn(&str) + Send + Sync>,
    reason: &str,
) {
    if !notified.swap(true, Ordering::SeqCst) {
        on_exit(reason);
    }
}

fn format_tail(tail: &Arc<StdMutex<VecDeque<String>>>) -> String {
    tail.lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .cloned()
        .collect::<Vec<_>>()
        .join("\n")
}
