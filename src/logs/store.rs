//! 日志存储：内存环形缓冲（最近 2000 条）+ 按天按类别 JSONL 文件 + 实时订阅。
//!
//! 写入路径（[`LogStore::publish`]）只做内存追加和非阻塞入队：磁盘写入由独立后台线程
//! 完成，失败只记录到服务日志（`tracing::warn!`），不会阻塞请求/Agent 运行，也不会影响
//! 原操作。查询、导出与清空会合并内存与磁盘记录（按 id 去重），并按需读/改/写文件。

use super::redact;
use super::{LogCategory, LogLevel, LogRecord};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

/// 内存中保留的最近日志条数上限。
pub const MEMORY_CAPACITY: usize = 2000;

/// 后台写线程队列容量（写满时丢弃磁盘写入并记录服务日志，绝不阻塞调用方）。
const WRITER_QUEUE_CAPACITY: usize = 8_192;

/// 实时日志事件（供 `/api/logs/stream` 转发）。
#[derive(Debug, Clone)]
pub enum LogStoreEvent {
    New(LogRecord),
    /// Logs were cleared for this scope (`all` or project/session constraints).
    Clear {
        project_id: Option<String>,
        session_id: Option<String>,
        all: bool,
    },
}

/// 日志查询条件（字段均可选）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogFilter {
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub category: Option<LogCategory>,
    pub level: Option<LogLevel>,
    pub event: Option<String>,
    /// 大小写不敏感，匹配 `message` 与 `detail` 的 JSON 文本。
    pub q: Option<String>,
    /// 起始时间（毫秒时间戳，含）。
    pub since: Option<u64>,
    /// 结束时间（毫秒时间戳，含）。
    pub until: Option<u64>,
}

/// 查询结果页。
#[derive(Debug, Clone, Default)]
pub struct LogQueryPage {
    pub items: Vec<LogRecord>,
    pub total: usize,
}

enum WriterMsg {
    Line { path: PathBuf, line: String },
    Flush(std::sync::mpsc::SyncSender<()>),
    Clear {
        task: Box<dyn FnOnce() -> (HashSet<String>, usize) + Send>,
        ack: SyncSender<(HashSet<String>, usize)>,
    },
    Shutdown,
}

struct WriterHandle {
    tx: SyncSender<WriterMsg>,
    join: Option<JoinHandle<()>>,
}

struct MemoryInner {
    records: VecDeque<LogRecord>,
}

/// 日志存储。
pub struct LogStore {
    /// `None` 表示仅内存模式（单元测试默认使用，不写用户目录）。
    dir: Option<PathBuf>,
    inner: Mutex<MemoryInner>,
    subscribers: broadcast::Sender<LogStoreEvent>,
    writer: Mutex<Option<WriterHandle>>,
    dropped_writes: AtomicU64,
}

impl std::fmt::Debug for LogStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogStore")
            .field("dir", &self.dir)
            .field("memory_capacity", &MEMORY_CAPACITY)
            .finish_non_exhaustive()
    }
}

impl LogStore {
    /// 仅内存模式：不创建文件、不启动写线程（测试默认）。
    pub fn memory() -> Self {
        let (subscribers, _) = broadcast::channel(1024);
        Self {
            dir: None,
            inner: Mutex::new(MemoryInner { records: VecDeque::with_capacity(64) }),
            subscribers,
            writer: Mutex::new(None),
            dropped_writes: AtomicU64::new(0),
        }
    }

    /// 打开（或创建）日志目录，并启动后台写线程。
    pub fn open(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        if let Err(err) = fs::create_dir_all(&dir) {
            tracing::warn!(path = %dir.display(), %err, "failed to create log directory");
        }
        let (tx, rx) = sync_channel::<WriterMsg>(WRITER_QUEUE_CAPACITY);
        let join = std::thread::Builder::new()
            .name("oxsy-log-writer".to_string())
            .spawn(move || writer_loop(rx))
            .ok();
        let (subscribers, _) = broadcast::channel(1024);
        let writer = join.map(|join| WriterHandle { tx, join: Some(join) });
        Self {
            dir: Some(dir),
            inner: Mutex::new(MemoryInner { records: VecDeque::with_capacity(64) }),
            subscribers,
            writer: Mutex::new(writer),
            dropped_writes: AtomicU64::new(0),
        }
    }

    /// 日志目录（仅内存模式返回 `None`）。
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// 订阅实时日志事件。
    pub fn subscribe(&self) -> broadcast::Receiver<LogStoreEvent> {
        self.subscribers.subscribe()
    }

    /// 写入一条日志：先统一遮盖，再追加内存缓冲并异步落盘。即使磁盘写入失败，记录仍保留
    /// 在内存中供页面实时查看；本函数不会阻塞调用方。
    pub fn publish(&self, mut record: LogRecord) -> LogRecord {
        if record.id.trim().is_empty() {
            record.id = uuid::Uuid::new_v4().to_string();
        }
        if record.time == 0 {
            record.time = super::now_unix_ms();
        }
        redact::sanitize_record(&mut record);

        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if inner.records.len() >= MEMORY_CAPACITY {
                let overflow = inner.records.len() + 1 - MEMORY_CAPACITY;
                for _ in 0..overflow {
                    inner.records.pop_front();
                }
            }
            inner.records.push_back(record.clone());
        }
        let _ = self.subscribers.send(LogStoreEvent::New(record.clone()));

        if let Some(dir) = self.dir.as_deref() {
            let path = dir.join(log_file_name(record.category, record.time));
            match serde_json::to_string(&record) {
                Ok(line) => self.enqueue_line(path, line),
                Err(err) => {
                    tracing::warn!(%err, "failed to serialize log record for disk");
                }
            }
        }
        record
    }

    fn enqueue_line(&self, path: PathBuf, line: String) {
        let guard = self.writer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(handle) = guard.as_ref() else { return };
        match handle.tx.try_send(WriterMsg::Line { path, line }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                let dropped = self.dropped_writes.fetch_add(1, Ordering::Relaxed) + 1;
                if dropped == 1 || dropped % 100 == 0 {
                    tracing::warn!(dropped, "log writer queue is full; dropping disk log writes");
                }
            }
            Err(TrySendError::Disconnected(_)) => {
                let dropped = self.dropped_writes.fetch_add(1, Ordering::Relaxed) + 1;
                if dropped == 1 || dropped % 100 == 0 {
                    tracing::warn!(dropped, "log writer thread is unavailable; disk log writes dropped");
                }
            }
        }
    }

    /// 等待后台写线程处理完当前队列（测试与清空/导出前使用；不会影响正常写入路径）。
    pub fn flush(&self) {
        let ack = {
            let guard = self.writer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(handle) = guard.as_ref() else { return };
            let (ack_tx, ack_rx) = sync_channel::<()>(1);
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match handle.tx.try_send(WriterMsg::Flush(ack_tx.clone())) {
                    Ok(()) => break ack_rx,
                    Err(TrySendError::Full(_)) => {
                        if Instant::now() >= deadline {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(TrySendError::Disconnected(_)) => return,
                }
            }
        };
        let _ = ack.recv_timeout(Duration::from_secs(5));
    }

    /// 当前内存缓冲中的记录（旧到新）。
    pub fn recent(&self) -> Vec<LogRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .iter()
            .cloned()
            .collect()
    }

    /// 收集并过滤记录（合并磁盘与内存，按 id 去重），按时间倒序（新的在前）。
    fn collect_matching(
        &self,
        filter: &LogFilter,
        include: Option<&dyn Fn(&LogRecord) -> bool>,
    ) -> Vec<LogRecord> {
        let mut merged: HashMap<String, LogRecord> = HashMap::new();
        if let Some(dir) = self.dir.as_deref() {
            for record in read_records_from_dir(dir, filter) {
                merged.insert(record.id.clone(), record);
            }
        }
        let memory: Vec<LogRecord> = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .iter()
            .cloned()
            .collect();
        for record in memory {
            merged.insert(record.id.clone(), record);
        }
        let mut items: Vec<LogRecord> = merged
            .into_values()
            .filter(|record| record_matches(record, filter))
            .filter(|record| include.is_none_or(|predicate| predicate(record)))
            .collect();
        items.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| b.id.cmp(&a.id)));
        items
    }

    /// 分页查询。`include` 用于接口层附加的归属可见性判断。
    pub fn query(
        &self,
        filter: &LogFilter,
        offset: usize,
        limit: usize,
        include: Option<&dyn Fn(&LogRecord) -> bool>,
    ) -> LogQueryPage {
        let items = self.collect_matching(filter, include);
        let total = items.len();
        let page = items.into_iter().skip(offset).take(limit).collect();
        LogQueryPage { items: page, total }
    }

    /// 导出全部匹配记录（不分页，按时间倒序）。
    pub fn export(
        &self,
        filter: &LogFilter,
        include: Option<&dyn Fn(&LogRecord) -> bool>,
    ) -> Vec<LogRecord> {
        self.collect_matching(filter, include)
    }

    /// 事件名称分面（去重、排序），可选应用包含过滤与条件过滤。
    pub fn events(
        &self,
        filter: &LogFilter,
        include: Option<&dyn Fn(&LogRecord) -> bool>,
    ) -> Vec<String> {
        let mut events: Vec<String> = self
            .collect_matching(filter, include)
            .into_iter()
            .map(|record| record.event)
            .collect();
        events.sort();
        events.dedup();
        events
    }

    /// 清空匹配范围的日志（磁盘文件按行过滤重写，内存缓冲同步移除），返回删除条数。
    /// 调用方必须保证 `all` 或至少一个 `project_id`/`session_id` 已给出。
    pub fn clear(&self, all: bool, project_id: Option<&str>, session_id: Option<&str>) -> usize {
        let matches = |record: &LogRecord| -> bool {
            if all {
                return true;
            }
            let project_ok = match project_id {
                Some(pid) => record.project_id.as_deref() == Some(pid),
                None => true,
            };
            let session_ok = match session_id {
                Some(sid) => record.session_id.as_deref() == Some(sid),
                None => true,
            };
            project_ok && session_ok
        };

        let mut removed_ids: HashSet<String> = HashSet::new();
        let mut removed_unparsed: usize = 0;

        if let Some(dir) = self.dir.as_deref() {
            let task_dir = dir.to_path_buf();
            let task_project = project_id.map(str::to_string);
            let task_session = session_id.map(str::to_string);
            let outcome = self.run_clear_on_writer(move || {
                clear_disk_files(
                    &task_dir,
                    all,
                    task_project.as_deref(),
                    task_session.as_deref(),
                )
            });
            let (ids, unparsed) = match outcome {
                Some(outcome) => outcome,
                None => clear_disk_files(dir, all, project_id, session_id),
            };
            removed_ids = ids;
            removed_unparsed = unparsed;
        }

        let mut memory_removed = 0usize;
        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let before = inner.records.len();
            inner.records.retain(|record| {
                if matches(record) {
                    // Records already counted from disk are deduplicated by id below.
                    if removed_ids.insert(record.id.clone()) {
                        memory_removed += 1;
                    }
                    false
                } else {
                    true
                }
            });
            let _ = before;
        }
        let _ = self.subscribers.send(LogStoreEvent::Clear {
            project_id: project_id.map(str::to_string),
            session_id: session_id.map(str::to_string),
            all,
        });
        removed_ids.len() + removed_unparsed
    }

    /// Run a clear task on the writer thread so the currently-open log file is flushed and
    /// closed before disk rewriting/removal, and subsequent `Line` messages reopen fresh files
    /// (avoids writing into a deleted/replaced inode, especially on Windows).
    fn run_clear_on_writer<F>(&self, task: F) -> Option<(HashSet<String>, usize)>
    where
        F: FnOnce() -> (HashSet<String>, usize) + Send + 'static,
    {
        let tx = {
            let guard = self
                .writer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.as_ref().map(|handle| handle.tx.clone())
        }?;
        let (ack_tx, ack_rx) = sync_channel::<(HashSet<String>, usize)>(1);
        if tx
            .send(WriterMsg::Clear {
                task: Box::new(task),
                ack: ack_tx,
            })
            .is_err()
        {
            return None;
        }
        ack_rx.recv().ok()
    }

    /// 清理早于保留期限的日志文件，返回删除的文件数。
    pub fn cleanup_expired(&self, retention_days: u32, now_ms: u64) -> usize {
        let Some(dir) = self.dir.as_deref() else { return 0 };
        cleanup_expired_files(dir, retention_days, now_ms)
    }
}

impl Drop for LogStore {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.writer.lock() {
            if let Some(mut handle) = guard.take() {
                let _ = handle.tx.send(WriterMsg::Shutdown);
                if let Some(join) = handle.join.take() {
                    let _ = join.join();
                }
            }
        }
    }
}

fn clear_disk_files(
    dir: &Path,
    all: bool,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> (HashSet<String>, usize) {
    let matches = |record: &LogRecord| -> bool {
        if all {
            return true;
        }
        let project_ok = match project_id {
            Some(pid) => record.project_id.as_deref() == Some(pid),
            None => true,
        };
        let session_ok = match session_id {
            Some(sid) => record.session_id.as_deref() == Some(sid),
            None => true,
        };
        project_ok && session_ok
    };
    let mut removed_ids: HashSet<String> = HashSet::new();
    let mut removed_unparsed: usize = 0;
    if let Ok(entries) = fs::read_dir(dir) {
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| parse_log_file_name(name).is_some())
            })
            .collect();
        paths.sort();
        for path in paths {
            let Ok(text) = fs::read_to_string(&path) else { continue };
            let mut kept_lines: Vec<String> = Vec::new();
            let mut removed_here = false;
            for line in text.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<LogRecord>(line) {
                    Ok(record) => {
                        if matches(&record) {
                            removed_here = true;
                            removed_ids.insert(record.id.clone());
                        } else {
                            kept_lines.push(line.to_string());
                        }
                    }
                    Err(_) => {
                        if all {
                            removed_here = true;
                            removed_unparsed += 1;
                        } else {
                            kept_lines.push(line.to_string());
                        }
                    }
                }
            }
            if !removed_here {
                continue;
            }
            if kept_lines.is_empty() {
                if let Err(err) = fs::remove_file(&path) {
                    tracing::warn!(path = %path.display(), %err, "failed to remove cleared log file");
                }
            } else {
                let mut content = kept_lines.join("\n");
                content.push('\n');
                if let Err(err) = atomic_rewrite(&path, content.as_bytes()) {
                    tracing::warn!(path = %path.display(), %err, "failed to rewrite cleared log file");
                }
            }
        }
    }
    (removed_ids, removed_unparsed)
}

fn writer_loop(rx: Receiver<WriterMsg>) {
    let mut current_path: Option<PathBuf> = None;
    let mut current_file: Option<File> = None;
    while let Ok(msg) = rx.recv() {
        match msg {
            WriterMsg::Line { path, line } => {
                if current_path.as_deref() != Some(path.as_path()) {
                    current_path = None;
                    current_file = None;
                    if let Some(parent) = path.parent()
                        && let Err(err) = fs::create_dir_all(parent)
                    {
                        tracing::warn!(path = %parent.display(), %err, "failed to create log directory");
                        continue;
                    }
                    match OpenOptions::new().create(true).append(true).open(&path) {
                        Ok(file) => {
                            current_path = Some(path.clone());
                            current_file = Some(file);
                        }
                        Err(err) => {
                            tracing::warn!(path = %path.display(), %err, "failed to open log file");
                            continue;
                        }
                    }
                }
                if let Some(file) = current_file.as_mut() {
                    let write_result = file
                        .write_all(line.as_bytes())
                        .and_then(|_| file.write_all(b"\n"));
                    if let Err(err) = write_result {
                        tracing::warn!(path = %path.display(), %err, "failed to write log record");
                        current_path = None;
                        current_file = None;
                    }
                }
            }
            WriterMsg::Flush(ack) => {
                if let Some(file) = current_file.as_mut() {
                    let _ = file.flush();
                }
                let _ = ack.send(());
            }
            WriterMsg::Clear { task, ack } => {
                if let Some(file) = current_file.as_mut() {
                    let _ = file.flush();
                }
                current_path = None;
                current_file = None;
                let outcome = task();
                let _ = ack.send(outcome);
            }
            WriterMsg::Shutdown => {
                if let Some(file) = current_file.as_mut() {
                    let _ = file.flush();
                }
                break;
            }
        }
    }
}

fn atomic_rewrite(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("logs.jsonl");
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}", uuid::Uuid::new_v4().simple()));
    if let Err(err) = fs::write(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            Err(err)
        }
    }
}

/// 日志文件名：`<category>-YYYY-MM-DD.jsonl`（UTC 日期）。
pub fn log_file_name(category: LogCategory, time_ms: u64) -> String {
    format!("{}-{}.jsonl", category.as_str(), utc_date_string(time_ms))
}

/// 解析日志文件名，返回（类别，`YYYY-MM-DD`）。不符合命名规则的文件返回 `None`。
pub fn parse_log_file_name(name: &str) -> Option<(LogCategory, String)> {
    let stem = name.strip_suffix(".jsonl")?;
    let (category_part, date_part) = stem.split_once('-')?;
    let category = LogCategory::parse(category_part)?;
    if is_valid_date(date_part) {
        Some((category, date_part.to_string()))
    } else {
        None
    }
}

fn is_valid_date(date: &str) -> bool {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let digits_ok = bytes
        .iter()
        .enumerate()
        .all(|(idx, b)| idx == 4 || idx == 7 || b.is_ascii_digit());
    if !digits_ok {
        return false;
    }
    let month: u32 = date[5..7].parse().unwrap_or(0);
    let day: u32 = date[8..10].parse().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

/// 毫秒时间戳转为 UTC 日期字符串 `YYYY-MM-DD`。
pub fn utc_date_string(time_ms: u64) -> String {
    let days = (time_ms / 86_400_000) as i64;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Howard Hinnant's civil_from_days（UTC 天数自 1970-01-01 起）。
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// 读取目录中与过滤条件相关的日志文件并解析记录（解析失败的行跳过）。
fn read_records_from_dir(dir: &Path, filter: &LogFilter) -> Vec<LogRecord> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let since_date = filter.since.map(utc_date_string);
    let until_date = filter.until.map(utc_date_string);
    let mut files: Vec<(LogCategory, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else { continue };
        let Some((category, date)) = parse_log_file_name(name) else { continue };
        if filter.category.is_some_and(|wanted| wanted != category) {
            continue;
        }
        if let Some(since) = &since_date
            && date.as_str() < since.as_str()
        {
            continue;
        }
        if let Some(until) = &until_date
            && date.as_str() > until.as_str()
        {
            continue;
        }
        files.push((category, date, path));
    }
    files.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
    let mut records = Vec::new();
    for (_, _, path) in files {
        let Ok(text) = fs::read_to_string(&path) else { continue };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(mut record) = serde_json::from_str::<LogRecord>(line) {
                redact::sanitize_record(&mut record);
                records.push(record);
            }
        }
    }
    records
}

/// 记录是否满足过滤条件（不含接口层归属可见性）。
pub fn record_matches(record: &LogRecord, filter: &LogFilter) -> bool {
    if let Some(pid) = filter.project_id.as_deref()
        && record.project_id.as_deref() != Some(pid)
    {
        return false;
    }
    if let Some(sid) = filter.session_id.as_deref()
        && record.session_id.as_deref() != Some(sid)
    {
        return false;
    }
    if let Some(tid) = filter.task_id.as_deref()
        && record.task_id.as_deref() != Some(tid)
    {
        return false;
    }
    if let Some(category) = filter.category
        && record.category != category
    {
        return false;
    }
    if let Some(level) = filter.level
        && record.level != level
    {
        return false;
    }
    if let Some(event) = filter.event.as_deref()
        && record.event != event
    {
        return false;
    }
    if let Some(since) = filter.since
        && record.time < since
    {
        return false;
    }
    if let Some(until) = filter.until
        && record.time > until
    {
        return false;
    }
    if let Some(q) = filter.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        let needle = q.to_lowercase();
        let message_match = record.message.to_lowercase().contains(&needle);
        if !message_match {
            let detail_text = serde_json::to_string(&record.detail).unwrap_or_default();
            if !detail_text.to_lowercase().contains(&needle) {
                return false;
            }
        }
    }
    true
}

/// 清理早于保留期限的日志文件：删除文件名日期早于 `now - retention_days` 对应日期的
/// `<category>-YYYY-MM-DD.jsonl` 文件，返回删除的文件数。其它文件不受影响。
pub fn cleanup_expired_files(dir: &Path, retention_days: u32, now_ms: u64) -> usize {
    let retention_ms = u64::from(retention_days).saturating_mul(86_400_000);
    let cutoff_date = utc_date_string(now_ms.saturating_sub(retention_ms));
    let Ok(entries) = fs::read_dir(dir) else { return 0 };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else { continue };
        let Some((_, date)) = parse_log_file_name(name) else { continue };
        if date.as_str() < cutoff_date.as_str() {
            match fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(err) => {
                    tracing::warn!(path = %path.display(), %err, "failed to remove expired log file");
                }
            }
        }
    }
    removed
}

/// 默认日志目录：`<OXSY_HOME>/logs`（`OXSY_HOME` 不可用时退回系统临时目录）。
pub fn default_logs_dir() -> PathBuf {
    match crate::config::oxsy_home_dir() {
        Some(home) => home.join("logs"),
        None => std::env::temp_dir().join("oxsy-logs"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::{LogLevel};
    use serde_json::json;

    fn record(id: &str, time: u64, category: LogCategory, project: Option<&str>) -> LogRecord {
        LogRecord {
            id: id.to_string(),
            time,
            category,
            level: LogLevel::Info,
            event: "test_event".to_string(),
            message: format!("message {id}"),
            project_id: project.map(str::to_string),
            session_id: None,
            task_id: None,
            detail: json!({"id": id}),
        }
    }

    #[test]
    fn publish_sanitizes_before_memory_and_disk() {
        let dir = tempfile_dir("log-store-sanitize");
        let store = LogStore::open(&dir);
        let rec = LogRecord {
            id: "sec-1".into(),
            time: 1_700_000_000_000,
            category: LogCategory::Pentest,
            level: LogLevel::Info,
            event: "source_query".into(),
            message: "query https://x.test/?apikey=PLACEHOLDER_QUERY_SECRET".into(),
            project_id: None,
            session_id: None,
            task_id: None,
            detail: json!({
                "fofa_key": "PLACEHOLDER_FOFA_SECRET",
                "fengniao_key": "PLACEHOLDER_FN_SECRET",
                "headers": {"Authorization": "Bearer PLACEHOLDER_AUTH_SECRET"}
            }),
        };
        let published = store.publish(rec);
        store.flush();
        let memory_text = serde_json::to_string(&published).unwrap();
        let file = dir.join(log_file_name(LogCategory::Pentest, 1_700_000_000_000));
        let disk_text = fs::read_to_string(&file).unwrap();
        for raw in [
            "PLACEHOLDER_QUERY_SECRET",
            "PLACEHOLDER_FOFA_SECRET",
            "PLACEHOLDER_FN_SECRET",
            "PLACEHOLDER_AUTH_SECRET",
        ] {
            assert!(!memory_text.contains(raw), "{raw} in memory");
            assert!(!disk_text.contains(raw), "{raw} on disk");
        }
        assert!(disk_text.contains("fofa_key"), "{disk_text}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daily_files_are_split_by_category_and_memory_is_bounded() {
        let dir = tempfile_dir("log-store-files");
        let store = LogStore::open(&dir);
        let t1 = 1_700_000_000_000; // 2023-11-14 UTC
        let t2 = t1 + 86_400_000; // next day
        store.publish(record("a1", t1, LogCategory::Pentest, None));
        store.publish(record("m1", t1, LogCategory::Model, None));
        store.publish(record("a2", t2, LogCategory::Pentest, None));
        store.flush();
        assert!(dir.join(log_file_name(LogCategory::Pentest, t1)).is_file());
        assert!(dir.join(log_file_name(LogCategory::Model, t1)).is_file());
        assert!(dir.join(log_file_name(LogCategory::Pentest, t2)).is_file());
        assert_eq!(fs::read_to_string(dir.join(log_file_name(LogCategory::Pentest, t1))).unwrap().lines().count(), 1);

        for i in 0..(MEMORY_CAPACITY + 25) {
            store.publish(record(&format!("mem-{i}"), t1 + i as u64, LogCategory::System, None));
        }
        assert_eq!(store.recent().len(), MEMORY_CAPACITY);
        assert_eq!(store.recent().first().unwrap().id, "mem-25");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_filters_and_merges_memory_with_disk() {
        let dir = tempfile_dir("log-store-query");
        let store = LogStore::open(&dir);
        let t = 1_700_000_000_000;
        let mut r1 = record("r1", t, LogCategory::Pentest, Some("p1"));
        r1.event = "source_query".into();
        r1.message = "查询 example.com 返回 5 条".into();
        r1.detail = json!({"source": "fofa", "query": "domain=\"example.com\""});
        let mut r2 = record("r2", t + 10, LogCategory::Pentest, Some("p2"));
        r2.level = LogLevel::Warn;
        r2.message = "tool_call bash failed".into();
        r2.session_id = Some("s2".into());
        r2.detail = json!({"tool": "bash", "params": {"command": "curl example.com"}});
        store.publish(r1);
        store.publish(r2);
        store.flush();

        // Read back through a fresh store (disk only).
        let reopened = LogStore::open(&dir);
        let all = reopened.query(&LogFilter::default(), 0, 100, None);
        assert_eq!(all.total, 2);
        assert_eq!(all.items[0].id, "r2", "newest first");
        // q matches detail text.
        let by_q = reopened.query(
            &LogFilter { q: Some("EXAMPLE.COM".into()), ..Default::default() },
            0,
            100,
            None,
        );
        assert_eq!(by_q.total, 2);
        let by_detail = reopened.query(
            &LogFilter { q: Some("source_query".into()), ..Default::default() },
            0,
            100,
            None,
        );
        let _ = by_detail; // event is not part of q; only message/detail
        let by_q_event = reopened.query(
            &LogFilter { q: Some("\"source\":\"fofa\"".into()), ..Default::default() },
            0,
            100,
            None,
        );
        assert_eq!(by_q_event.total, 1);
        let by_scope = reopened.query(
            &LogFilter { project_id: Some("p1".into()), category: Some(LogCategory::Pentest), ..Default::default() },
            0,
            100,
            None,
        );
        assert_eq!(by_scope.total, 1);
        assert_eq!(by_scope.items[0].id, "r1");
        let paged = reopened.query(&LogFilter::default(), 1, 1, None);
        assert_eq!(paged.total, 2);
        assert_eq!(paged.items.len(), 1);
        assert_eq!(paged.items[0].id, "r1");
        // Time bounds are inclusive.
        let bounded = reopened.query(
            &LogFilter { since: Some(t + 10), until: Some(t + 10), ..Default::default() },
            0,
            100,
            None,
        );
        assert_eq!(bounded.total, 1);
        assert_eq!(bounded.items[0].id, "r2");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clear_requires_scope_at_store_level_and_removes_only_matching() {
        let dir = tempfile_dir("log-store-clear");
        let store = LogStore::open(&dir);
        let t = 1_700_000_000_000;
        let mut a = record("a", t, LogCategory::Pentest, Some("p1"));
        a.session_id = Some("s1".into());
        let mut b = record("b", t, LogCategory::Pentest, Some("p2"));
        b.session_id = Some("s2".into());
        store.publish(a);
        store.publish(b);
        store.publish(record("sys", t, LogCategory::System, None));
        store.flush();

        let deleted = store.clear(false, Some("p1"), None);
        assert_eq!(deleted, 1);
        let left = store.query(&LogFilter::default(), 0, 100, None);
        let ids: Vec<&str> = left.items.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(left.total, 2);
        assert!(!ids.contains(&"a"));
        assert!(ids.contains(&"b"));
        assert!(ids.contains(&"sys"));
        // Disk rewrite kept non-matching records.
        let reopened = LogStore::open(&dir);
        assert_eq!(reopened.query(&LogFilter::default(), 0, 100, None).total, 2);

        // Session-scoped clear.
        let deleted = store.clear(false, None, Some("s2"));
        assert_eq!(deleted, 1);
        let left = store.query(&LogFilter::default(), 0, 100, None);
        assert_eq!(left.total, 1);
        assert_eq!(left.items[0].id, "sys");

        // Full clear removes everything.
        let deleted = store.clear(true, None, None);
        assert_eq!(deleted, 1);
        assert_eq!(store.query(&LogFilter::default(), 0, 100, None).total, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clear_closes_writer_handle_and_new_logs_persist_after_clear() {
        let dir = tempfile_dir("log-store-clear-reopen");
        let store = LogStore::open(&dir);
        let t = 1_700_000_000_000;
        store.publish(record("old", t, LogCategory::Pentest, Some("p1")));
        store.flush();
        assert_eq!(store.clear(true, None, None), 1);

        // Clear must close/reset the writer's cached file handle so subsequent lines create a
        // fresh file (otherwise they are written to the deleted/replaced old inode).
        store.publish(record("new", t + 1, LogCategory::Pentest, Some("p1")));
        store.flush();

        let reopened = LogStore::open(&dir);
        let page = reopened.query(&LogFilter::default(), 0, 100, None);
        assert_eq!(page.total, 1, "new log after clear must exist on disk");
        assert_eq!(page.items[0].id, "new");
        let file = dir.join(log_file_name(LogCategory::Pentest, t + 1));
        let text = fs::read_to_string(&file).unwrap();
        assert!(text.contains("\"id\":\"new\""), "{text}");
        assert!(!text.contains("\"id\":\"old\""), "{text}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_expired_removes_only_old_log_files() {
        let dir = tempfile_dir("log-store-cleanup");
        fs::create_dir_all(&dir).unwrap();
        let now = 1_735_689_600_000; // 2025-01-01 00:00:00 UTC
        let old = dir.join("pentest-2024-01-01.jsonl");
        let boundary_old = dir.join("model-2024-12-01.jsonl");
        let recent = dir.join("system-2024-12-31.jsonl");
        let other = dir.join("keep-me.txt");
        for path in [&old, &boundary_old, &recent, &other] {
            fs::write(path, "{}\n").unwrap();
        }
        // Default cutoff = now - 30 days = 2024-12-02: files older than that are removed.
        let removed = cleanup_expired_files(&dir, 30, now);
        assert_eq!(removed, 2, "old and boundary-old removed");
        assert!(!old.exists());
        assert!(!boundary_old.exists());
        assert!(recent.exists(), "recent log kept");
        assert!(other.exists(), "unrelated file untouched");
        // Non-existent directory is harmless.
        assert_eq!(cleanup_expired_files(&dir.join("missing"), 30, now), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn date_helpers_are_utc_and_parse_our_file_names() {
        assert_eq!(utc_date_string(0), "1970-01-01");
        assert_eq!(utc_date_string(1_700_000_000_000), "2023-11-14");
        assert_eq!(
            parse_log_file_name("pentest-2023-11-14.jsonl"),
            Some((LogCategory::Pentest, "2023-11-14".to_string()))
        );
        assert_eq!(parse_log_file_name("model-2023-11-14.jsonl").unwrap().0, LogCategory::Model);
        assert!(parse_log_file_name("other-2023-11-14.jsonl").is_none());
        assert!(parse_log_file_name("pentest-2023-13-40.jsonl").is_none());
        assert!(parse_log_file_name("pentest.jsonl").is_none());
    }

    fn tempfile_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oxsy-{label}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
