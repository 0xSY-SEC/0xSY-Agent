//! Background `docker build` for the project environment base image.

use super::{now_unix_ms, ProjectEnvError};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use uuid::Uuid;

pub const MAX_BUILD_OUTPUT_LINES: usize = 200;
/// Maximum characters kept per build output line (longer lines are truncated).
pub const MAX_BUILD_OUTPUT_LINE_CHARS: usize = 8192;
/// Maximum characters of the last output line kept in a build failure message.
pub const MAX_BUILD_ERROR_LAST_LINE_CHARS: usize = 1000;
/// Capacity of the bounded stdout/stderr -> collector channel (backpressure instead of unbounded
/// memory growth when the build prints very fast).
pub const BUILD_OUTPUT_CHANNEL_CAPACITY: usize = 256;

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    text.chars().take(max_chars).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildStatus {
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildTask {
    pub task_id: String,
    pub status: BuildStatus,
    pub output: Vec<String>,
    pub error: Option<String>,
    pub started_at_ms: u64,
    pub finished_at_ms: Option<u64>,
}

#[derive(Debug, Default)]
pub struct BuildManager {
    task: Mutex<Option<BuildTask>>,
}

impl BuildManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, task_id: &str) -> Option<BuildTask> {
        let guard = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .filter(|task| task.task_id == task_id)
            .cloned()
    }

    pub fn begin(
        self: &Arc<Self>,
        _image: &str,
        dockerfile: &Path,
        _context: &Path,
    ) -> Result<BuildTask, ProjectEnvError> {
        if !dockerfile.is_file() {
            // Do not disclose the server-side filesystem path; name only the missing file.
            return Err(ProjectEnvError::MissingDockerfile(
                "Dockerfile not found".to_string(),
            ));
        }
        let mut guard = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard
            .as_ref()
            .is_some_and(|task| task.status == BuildStatus::Running)
        {
            return Err(ProjectEnvError::BuildInProgress(
                "an image build is already in progress".to_string(),
            ));
        }
        let task = BuildTask {
            task_id: format!("build-{}", &Uuid::new_v4().to_string()[..8]),
            status: BuildStatus::Running,
            output: Vec::new(),
            error: None,
            started_at_ms: now_unix_ms(),
            finished_at_ms: None,
        };
        *guard = Some(task.clone());
        Ok(task)
    }

    fn append_line(&self, task_id: &str, line: String) {
        let line = truncate_chars(&line, MAX_BUILD_OUTPUT_LINE_CHARS);
        let mut guard = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(task) = guard.as_mut()
            && task.task_id == task_id
        {
            task.output.push(line);
            if task.output.len() > MAX_BUILD_OUTPUT_LINES {
                let excess = task.output.len() - MAX_BUILD_OUTPUT_LINES;
                task.output.drain(..excess);
            }
        }
    }

    fn finish(&self, task_id: &str, status: BuildStatus, error: Option<String>) {
        let mut guard = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(task) = guard.as_mut()
            && task.task_id == task_id
        {
            task.status = status;
            task.error = error;
            task.finished_at_ms = Some(now_unix_ms());
        }
    }

    pub fn last_line(&self, task_id: &str) -> Option<String> {
        let guard = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .filter(|task| task.task_id == task_id)
            .and_then(|task| task.output.last().cloned())
    }
}

async fn read_stream<R: AsyncRead + Unpin>(
    stream: R,
    tx: mpsc::Sender<String>,
) {
    let mut lines = BufReader::new(stream).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        // Bounded channel: await backpressure instead of buffering unbounded output in memory.
        if tx.send(line).await.is_err() {
            break;
        }
    }
}

/// Failure message for a non-zero docker build exit, keeping only the first
/// [`MAX_BUILD_ERROR_LAST_LINE_CHARS`] characters of the last output line.
fn build_failure_message(exit_code: Option<i32>, last_line: &str) -> String {
    let code = exit_code
        .map(|code| code.to_string())
        .unwrap_or_else(|| "signal".to_string());
    format!(
        "docker build exited with {code}: {}",
        truncate_chars(last_line, MAX_BUILD_ERROR_LAST_LINE_CHARS)
    )
}

/// Spawn the docker build worker for a task previously created with [`BuildManager::begin`].
pub fn spawn_build(
    manager: Arc<BuildManager>,
    task_id: String,
    docker_program: String,
    docker_config_dir: Option<PathBuf>,
    image: String,
    dockerfile: PathBuf,
    context: PathBuf,
) {
    tokio::spawn(async move {
        let mut cmd = Command::new(&docker_program);
        if let Some(dir) = docker_config_dir {
            cmd.env("DOCKER_CONFIG", dir);
        }
        cmd.arg("build")
            .arg("-f")
            .arg(&dockerfile)
            .arg("-t")
            .arg(&image)
            .arg(&context)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Brief ETXTBSY can occur on Unix right after writing an executable script when a
        // concurrently forked sibling still holds an inherited write fd (O_CLOEXEC closes it
        // only after the kernel's exec check). Retry for a short bounded window.
        const ETXTBSY: i32 = 26;
        let mut spawn_attempts = 0u32;
        let mut child = loop {
            match cmd.spawn() {
                Ok(child) => break child,
                Err(err)
                    if cfg!(unix)
                        && err.raw_os_error() == Some(ETXTBSY)
                        && spawn_attempts < 20 =>
                {
                    spawn_attempts += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                Err(err) => {
                    manager.finish(
                        &task_id,
                        BuildStatus::Failed,
                        Some(format!("failed to start docker build: {err}")),
                    );
                    return;
                }
            }
        };
        let (tx, mut rx) = mpsc::channel::<String>(BUILD_OUTPUT_CHANNEL_CAPACITY);
        let stdout_task = child
            .stdout
            .take()
            .map(|stdout| tokio::spawn(read_stream(stdout, tx.clone())));
        let stderr_task = child
            .stderr
            .take()
            .map(|stderr| tokio::spawn(read_stream(stderr, tx.clone())));
        drop(tx);
        let collector_manager = Arc::clone(&manager);
        let collector_task_id = task_id.clone();
        let collector = tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                collector_manager.append_line(&collector_task_id, line);
            }
        });
        let status = child.wait().await;
        if let Some(task) = stdout_task {
            let _ = task.await;
        }
        if let Some(task) = stderr_task {
            let _ = task.await;
        }
        let _ = collector.await;
        match status {
            Ok(exit) if exit.success() => {
                manager.finish(&task_id, BuildStatus::Succeeded, None);
            }
            Ok(exit) => {
                let last = manager
                    .last_line(&task_id)
                    .unwrap_or_else(|| "docker build failed".to_string());
                manager.finish(
                    &task_id,
                    BuildStatus::Failed,
                    Some(build_failure_message(exit.code(), &last)),
                );
            }
            Err(err) => {
                manager.finish(
                    &task_id,
                    BuildStatus::Failed,
                    Some(format!("failed to wait for docker build: {err}")),
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oxsy-build-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn append_line_truncates_to_max_chars_without_losing_task() {
        let dir = temp_dir("trunc");
        let dockerfile = dir.join("Dockerfile");
        std::fs::write(&dockerfile, "FROM scratch\n").unwrap();
        let manager = Arc::new(BuildManager::new());
        let task = manager.begin("img", &dockerfile, &dir).unwrap();
        let long = format!(
            "{}TAIL_MARKER",
            "字".repeat(MAX_BUILD_OUTPUT_LINE_CHARS + 50)
        );
        manager.append_line(&task.task_id, long);
        let stored = manager.get(&task.task_id).unwrap();
        assert_eq!(stored.output.len(), 1);
        assert_eq!(stored.output[0].chars().count(), MAX_BUILD_OUTPUT_LINE_CHARS);
        assert!(!stored.output[0].contains("TAIL_MARKER"));
        manager.append_line(&task.task_id, "short line".to_string());
        assert_eq!(manager.get(&task.task_id).unwrap().output[1], "short line");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_dockerfile_error_does_not_leak_full_path() {
        let dir = temp_dir("missing-dockerfile");
        let dockerfile = dir.join("secret-build-dir").join("Dockerfile");
        let manager = Arc::new(BuildManager::new());
        let err = manager
            .begin("img", &dockerfile, &dir)
            .expect_err("missing Dockerfile must fail");
        let msg = err.to_string();
        assert!(msg.contains("Dockerfile"), "{msg}");
        assert!(!msg.contains(&dir.to_string_lossy().to_string()), "{msg}");
        assert!(!msg.contains("secret-build-dir"), "{msg}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_failure_message_keeps_only_first_max_chars_of_last_line() {
        let long = format!(
            "{}TAIL_SECRET_MARKER",
            "x".repeat(MAX_BUILD_ERROR_LAST_LINE_CHARS + 100)
        );
        let msg = build_failure_message(Some(2), &long);
        assert!(msg.starts_with("docker build exited with 2: "), "{msg}");
        assert!(msg.contains(&"x".repeat(MAX_BUILD_ERROR_LAST_LINE_CHARS)), "{msg}");
        assert!(!msg.contains(&"x".repeat(MAX_BUILD_ERROR_LAST_LINE_CHARS + 1)), "{msg}");
        assert!(!msg.contains("TAIL_SECRET_MARKER"), "{msg}");
        assert_eq!(
            build_failure_message(None, "boom"),
            "docker build exited with signal: boom"
        );
    }

    #[tokio::test]
    async fn bounded_output_channel_delivers_lines_in_order() {
        use tokio::io::AsyncWriteExt;
        let (mut writer, reader) = tokio::io::duplex(256);
        let (tx, mut rx) = mpsc::channel::<String>(2);
        let reader_task = tokio::spawn(read_stream(reader, tx));
        let writer_task = tokio::spawn(async move {
            for i in 0..20 {
                writer.write_all(format!("line-{i}\n").as_bytes()).await.unwrap();
            }
            writer.shutdown().await.ok();
        });
        let mut received = Vec::new();
        while let Some(line) = rx.recv().await {
            received.push(line);
            tokio::task::yield_now().await;
        }
        writer_task.await.unwrap();
        reader_task.await.unwrap();
        let expected: Vec<String> = (0..20).map(|i| format!("line-{i}")).collect();
        assert_eq!(received, expected);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_build_truncates_long_lines_and_failing_last_line() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("spawn");
        let dockerfile = dir.join("Dockerfile");
        std::fs::write(&dockerfile, "FROM scratch\n").unwrap();
        let script = dir.join("fake-docker");
        // First invocation fails after printing a >1000-char last stderr line; the second
        // (marker file present) succeeds after printing 250 lines including one >8192 chars.
        std::fs::write(
            &script,
            "#!/bin/sh\nif [ -f \"$0.ok\" ]; then\n  awk 'BEGIN{for(i=0;i<250;i++)printf \"line-%d\\n\", i}'\n  awk 'BEGIN{for(i=0;i<9000;i++)printf \"y\"; print \"TAIL_OUTPUT_MARKER\"}'\n  exit 0\nfi\ntouch \"$0.ok\"\nawk 'BEGIN{for(i=0;i<1500;i++)printf \"z\"; print \"TAIL_ERROR_MARKER\"}' >&2\nexit 3\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let manager = Arc::new(BuildManager::new());
        let task = manager.begin("img", &dockerfile, &dir).unwrap();
        spawn_build(
            Arc::clone(&manager),
            task.task_id.clone(),
            script.to_string_lossy().into_owned(),
            None,
            "img".into(),
            dockerfile.clone(),
            dir.clone(),
        );
        let mut finished = manager.get(&task.task_id).unwrap();
        for _ in 0..200 {
            finished = manager.get(&task.task_id).unwrap();
            if finished.status != BuildStatus::Running {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(finished.status, BuildStatus::Failed, "{finished:?}");
        let err = finished.error.unwrap();
        let prefix = "docker build exited with 3: ";
        assert!(err.starts_with(prefix), "{err}");
        assert!(!err.contains("TAIL_ERROR_MARKER"), "{err}");
        assert_eq!(err.chars().count(), prefix.chars().count() + MAX_BUILD_ERROR_LAST_LINE_CHARS);
        assert!(finished.output.iter().all(|line| line.chars().count() <= MAX_BUILD_OUTPUT_LINE_CHARS));

        let manager2 = Arc::new(BuildManager::new());
        let task2 = manager2.begin("img", &dockerfile, &dir).unwrap();
        spawn_build(
            Arc::clone(&manager2),
            task2.task_id.clone(),
            script.to_string_lossy().into_owned(),
            None,
            "img".into(),
            dockerfile.clone(),
            dir.clone(),
        );
        let mut finished2 = manager2.get(&task2.task_id).unwrap();
        for _ in 0..300 {
            finished2 = manager2.get(&task2.task_id).unwrap();
            if finished2.status != BuildStatus::Running {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(finished2.status, BuildStatus::Succeeded, "{finished2:?}");
        assert!(finished2.output.len() <= MAX_BUILD_OUTPUT_LINES);
        assert!(finished2.output.iter().all(|line| line.chars().count() <= MAX_BUILD_OUTPUT_LINE_CHARS));
        assert!(finished2.output.iter().all(|line| !line.contains("TAIL_OUTPUT_MARKER")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
