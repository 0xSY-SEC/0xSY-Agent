//! Session-level append-only event log with live broadcast (design doc §12.4 P1-3).
//!
//! Every event published gets a monotonic `seq` (starting at 1) inserted into its JSON
//! object, is kept in a bounded ring buffer for `?since=<seq>` replay, and is broadcast to
//! live SSE subscribers. Lagging subscribers receive a broadcast `Lagged` error and recover
//! from the ring buffer (or close the stream with a reset when control events were evicted).
//!
//! BUG-36: bulk text/thinking deltas and one-shot control events (`permission_request`,
//! `permission_resolved`, `plan`, `topology`, `run_start`, `done`, ...) share `seq` and the
//! ring, but when the ring is full **deltas are evicted first**. Deltas are retained only in
//! spare capacity: a delta arriving when the ring is full of control events is dropped, and
//! new control events always evict a retained delta before any control event. Control events
//! are evicted in FIFO order and tracked by `max_evicted_control_seq`, so a consumer whose
//! resume cursor is still at or past that watermark never loses a control event and never
//! triggers a spurious `hello {reset:true}` just because streamed deltas were dropped.
//! Memory stays bounded by `capacity` entries (deltas are small stream chunks; large complete
//! payloads such as `assistant_message` / `tool_result` are control-classified and retained).

use serde_json::Value;
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

/// Number of events retained for replay (`?since=`); older events are evicted.
pub const DEFAULT_EVENT_CAPACITY: usize = 4096;

fn is_delta_type(value: &Value) -> bool {
    matches!(
        value.get("type").and_then(Value::as_str),
        Some("text_delta" | "thinking_delta" | "tool_input_delta")
    )
}

/// Whether an event is a high-volume streaming delta (evictable before control events).
pub fn is_bulk_delta_event(value: &Value) -> bool {
    if is_delta_type(value) {
        return true;
    }
    if value.get("type").and_then(Value::as_str) == Some("subagent_event")
        && let Some(inner) = value.get("event")
    {
        return is_delta_type(inner);
    }
    false
}

/// Server process epoch (`<pid>-<start_ms>`), generated once per process and shared by every
/// session/SSE stream so clients can detect a server restart / sequence reset.
pub fn process_epoch() -> &'static str {
    static EPOCH: OnceLock<String> = OnceLock::new();
    EPOCH.get_or_init(|| {
        let start_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis())
            .unwrap_or(0);
        format!("{}-{}", std::process::id(), start_ms)
    })
}

struct BufferedEvent {
    seq: u64,
    is_delta: bool,
    value: Value,
}

struct EventLog {
    /// Sequence number assigned to the next published event (starts at 1).
    next_seq: u64,
    /// Retained events in ascending `seq` order (deltas may have gaps).
    buffer: VecDeque<BufferedEvent>,
    /// Highest `seq` among evicted non-delta (control) events. Because control events are
    /// evicted in FIFO order, every control event with `seq <= max_evicted_control_seq` has
    /// been evicted and every control event with `seq > max_evicted_control_seq` is retained.
    max_evicted_control_seq: u64,
}

/// Append-only ring buffer + broadcast channel of session events.
pub struct SessionEvents {
    capacity: usize,
    log: Mutex<EventLog>,
    tx: broadcast::Sender<Value>,
}

impl Default for SessionEvents {
    fn default() -> Self {
        Self::new(DEFAULT_EVENT_CAPACITY)
    }
}

impl SessionEvents {
    /// Create an event log retaining up to `capacity` events (minimum 1).
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let (tx, _rx) = broadcast::channel(capacity);
        Self {
            capacity,
            log: Mutex::new(EventLog {
                next_seq: 1,
                buffer: VecDeque::with_capacity(capacity.min(DEFAULT_EVENT_CAPACITY)),
                max_evicted_control_seq: 0,
            }),
            tx,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, EventLog> {
        self.log.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Publish an event, classifying bulk text/thinking deltas as evictable before control events.
    pub fn publish(&self, value: Value) -> u64 {
        let is_delta = is_bulk_delta_event(&value);
        self.publish_classified(value, is_delta)
    }

    /// Publish a control-plane event (`permission_request`, `plan`, `done`, ...). Control
    /// events are never evicted while a delta remains in the ring buffer.
    pub fn publish_control(&self, value: Value) -> u64 {
        self.publish_classified(value, false)
    }

    fn publish_classified(&self, mut value: Value, is_delta: bool) -> u64 {
        let mut log = self.lock();
        let seq = log.next_seq;
        log.next_seq += 1;
        if let Some(object) = value.as_object_mut() {
            object.insert("seq".to_string(), Value::from(seq));
        }
        log.buffer.push_back(BufferedEvent { seq, is_delta, value: value.clone() });
        while log.buffer.len() > self.capacity {
            match log.buffer.iter().position(|entry| entry.is_delta) {
                Some(index) => {
                    log.buffer.remove(index);
                }
                None => {
                    if let Some(front) = log.buffer.pop_front() {
                        log.max_evicted_control_seq = log.max_evicted_control_seq.max(front.seq);
                    } else {
                        break;
                    }
                }
            }
        }
        let _ = self.tx.send(value);
        seq
    }

    /// Subscribe to events published from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.tx.subscribe()
    }

    /// Buffered events with `seq > since`, in sequence order.
    pub fn replay_since(&self, since: u64) -> Vec<Value> {
        let log = self.lock();
        log.buffer
            .iter()
            .filter(|entry| entry.seq > since)
            .map(|entry| entry.value.clone())
            .collect()
    }

    /// Like [`SessionEvents::replay_since`], but also reports whether the returned events
    /// contain every retained control event after `since` (i.e. no **control** event after
    /// `since` was evicted; evicted streaming deltas do not count as a gap because assistant
    /// messages / snapshots carry complete turn text). `false` means control events in
    /// `(since, ..]` were evicted and the caller must signal a reset/close instead.
    pub fn replay_since_checked(&self, since: u64) -> (Vec<Value>, bool) {
        let log = self.lock();
        let events: Vec<Value> = log
            .buffer
            .iter()
            .filter(|entry| entry.seq > since)
            .map(|entry| entry.value.clone())
            .collect();
        let contiguous = since >= log.max_evicted_control_seq;
        (events, contiguous)
    }

    /// Number of events currently retained in the ring buffer.
    pub fn len(&self) -> usize {
        self.lock().buffer.len()
    }

    /// Snapshot the highest assigned sequence together with the buffered events with
    /// `seq > since` (`None` replays nothing) under one lock, so the reported `last_seq`
    /// and replay set are consistent.
    pub fn snapshot_since(&self, since: Option<u64>) -> (u64, Vec<Value>) {
        let (last_seq, events, _) = self.snapshot_since_checked(since);
        (last_seq, events)
    }

    /// Like [`SessionEvents::snapshot_since`], also returning whether the replay contains
    /// all control events after `since` (no unrecoverable control-plane gap).
    pub fn snapshot_since_checked(&self, since: Option<u64>) -> (u64, Vec<Value>, bool) {
        let log = self.lock();
        let last_seq = log.next_seq.saturating_sub(1);
        let events: Vec<Value> = match since {
            Some(since) => log
                .buffer
                .iter()
                .filter(|entry| entry.seq > since)
                .map(|entry| entry.value.clone())
                .collect(),
            None => Vec::new(),
        };
        let contiguous = match since {
            Some(since) => since >= log.max_evicted_control_seq,
            None => true,
        };
        (last_seq, events, contiguous)
    }

    /// Number of active broadcast subscribers (live SSE streams).
    pub fn subscriber_count(&self) -> usize {
        self.tx.receiver_count()
    }

    /// Whether no events have been published yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Highest sequence number assigned so far (0 before the first publish).
    pub fn last_seq(&self) -> u64 {
        self.lock().next_seq.saturating_sub(1)
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::sync::broadcast::error::RecvError;

    #[test]
    fn seq_starts_at_one_is_monotonic_and_added_to_each_event() {
        let events = SessionEvents::new(16);
        assert!(events.is_empty());
        assert_eq!(events.last_seq(), 0);

        let first = events.publish(json!({"type": "run_start", "run_id": "r-1"}));
        let second = events.publish(json!({"type": "done", "run_id": "r-1"}));
        assert_eq!(first, 1);
        assert_eq!(second, 2);
        assert_eq!(events.len(), 2);
        assert_eq!(events.last_seq(), 2);

        let buffered = events.replay_since(0);
        assert_eq!(buffered.len(), 2);
        assert_eq!(buffered[0], json!({"type": "run_start", "run_id": "r-1", "seq": 1}));
        assert_eq!(buffered[1], json!({"type": "done", "run_id": "r-1", "seq": 2}));
    }

    #[test]
    fn ring_buffer_evicts_oldest_events_and_replay_filters_by_since() {
        let events = SessionEvents::new(3);
        for n in 1..=6 {
            let seq = events.publish(json!({"type": "x", "n": n}));
            assert_eq!(seq, n as u64);
        }
        assert_eq!(events.len(), 3, "capacity is enforced");

        let buffered = events.replay_since(0);
        let seqs: Vec<u64> = buffered.iter().map(|v| v["seq"].as_u64().unwrap()).collect();
        let ns: Vec<u64> = buffered.iter().map(|v| v["n"].as_u64().unwrap()).collect();
        assert_eq!(seqs, vec![4, 5, 6]);
        assert_eq!(ns, vec![4, 5, 6]);
        assert_eq!(events.last_seq(), 6);

        let after_four = events.replay_since(4);
        let seqs: Vec<u64> = after_four.iter().map(|v| v["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, vec![5, 6]);
        assert!(events.replay_since(6).is_empty(), "since == last seq replays nothing");
        assert!(events.replay_since(99).is_empty());
    }

    #[test]
    fn capacity_is_at_least_one() {
        let events = SessionEvents::new(0);
        events.publish(json!({"type": "a"}));
        events.publish(json!({"type": "b"}));
        assert_eq!(events.len(), 1);
        assert_eq!(events.replay_since(0)[0]["seq"], 2);
    }

    #[tokio::test]
    async fn subscribers_receive_live_events_in_order() {
        let events = SessionEvents::new(8);
        let mut rx = events.subscribe();
        assert_eq!(events.publish(json!({"type": "a"})), 1);
        assert_eq!(events.publish(json!({"type": "b"})), 2);

        let first = rx.recv().await.unwrap();
        let second = rx.recv().await.unwrap();
        assert_eq!(first, json!({"type": "a", "seq": 1}));
        assert_eq!(second, json!({"type": "b", "seq": 2}));
    }

    #[tokio::test]
    async fn lagging_subscriber_observes_lagged_error() {
        let events = SessionEvents::new(2);
        let mut rx = events.subscribe();
        assert_eq!(events.publish(json!({"type": "a"})), 1);
        assert_eq!(events.publish(json!({"type": "b"})), 2);
        // Do not read: publishing beyond the broadcast capacity makes the receiver lag.
        for n in 0..4 {
            events.publish(json!({"type": "x", "n": n}));
        }
        match rx.recv().await {
            Err(RecvError::Lagged(skipped)) => assert!(skipped >= 1, "skipped {skipped}"),
            other => panic!("expected Lagged, got {other:?}"),
        }
    }

    #[test]
    fn replay_since_checked_reports_whether_evicted_events_created_a_gap() {
        let events = SessionEvents::new(3);
        for n in 1..=6 {
            events.publish(json!({"type": "x", "n": n}));
        }
        // Buffer retains seq 4..=6.
        let (replay, contiguous) = events.replay_since_checked(0);
        let seqs: Vec<u64> = replay.iter().map(|v| v["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, vec![4, 5, 6]);
        assert!(!contiguous, "since=0 missed events 1..=3 that were evicted");

        let (replay, contiguous) = events.replay_since_checked(3);
        let seqs: Vec<u64> = replay.iter().map(|v| v["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, vec![4, 5, 6]);
        assert!(contiguous, "since=3 is exactly adjacent to the oldest retained event");

        let (replay, contiguous) = events.replay_since_checked(6);
        assert!(replay.is_empty());
        assert!(contiguous, "at the tip nothing is missing");

        let (replay, contiguous) = events.replay_since_checked(9);
        assert!(replay.is_empty());
        assert!(contiguous, "ahead of the tip is handled by the hello reset path");
    }

    #[test]
    fn snapshot_since_returns_consistent_last_seq_and_replay() {
        let events = SessionEvents::new(8);
        assert_eq!(events.snapshot_since(None), (0, vec![]));
        events.publish(json!({"type": "a"}));
        events.publish(json!({"type": "b"}));
        events.publish(json!({"type": "c"}));

        let (last_seq, replay) = events.snapshot_since(Some(1));
        assert_eq!(last_seq, 3);
        let seqs: Vec<u64> = replay.iter().map(|v| v["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, vec![2, 3]);

        let (last_seq, live_only) = events.snapshot_since(None);
        assert_eq!(last_seq, 3);
        assert!(live_only.is_empty());
    }

    #[test]
    fn process_epoch_is_stable_non_empty_and_identifies_the_process() {
        let first = process_epoch();
        let second = process_epoch();
        assert_eq!(first, second, "epoch is generated once per process");
        assert!(first.starts_with(&std::process::id().to_string()), "{first}");
        assert!(first.len() > std::process::id().to_string().len(), "{first}");
    }

    #[test]
    fn subscriber_count_tracks_live_receivers() {
        let events = SessionEvents::new(4);
        assert_eq!(events.subscriber_count(), 0);
        let rx = events.subscribe();
        assert_eq!(events.subscriber_count(), 1);
        let rx2 = events.subscribe();
        assert_eq!(events.subscriber_count(), 2);
        drop(rx2);
        assert_eq!(events.subscriber_count(), 1);
        drop(rx);
        assert_eq!(events.subscriber_count(), 0);
    }

    #[test]
    fn deltas_never_evict_control_events_when_the_ring_is_full_of_controls() {
        let events = SessionEvents::new(4);
        let control_seqs: Vec<u64> = (1..=4)
            .map(|n| events.publish(json!({"type": "permission_request", "request_id": format!("r{n}")})))
            .collect();
        assert_eq!(events.len(), 4);
        for n in 0..1000 {
            events.publish(json!({"type": "text_delta", "text": format!("d{n}")}));
            events.publish(json!({
                "type": "subagent_event",
                "event": {"type": "text_delta", "text": "nested"}
            }));
        }
        assert_eq!(events.len(), 4, "ring size stays bounded");
        let retained = events.replay_since(0);
        let seqs: Vec<u64> = retained.iter().filter_map(|v| v["seq"].as_u64()).collect();
        assert_eq!(seqs, control_seqs, "deltas must be dropped instead of evicting controls: {retained:?}");
        assert!(
            events.replay_since_checked(0).1,
            "delta-only eviction must never flag an unrecoverable control gap"
        );
    }

    #[test]
    fn control_events_evict_deltas_before_older_controls() {
        let events = SessionEvents::new(4);
        let first = events.publish(json!({"type": "permission_request", "request_id": "r1"}));
        for n in 0..20 {
            events.publish(json!({"type": "text_delta", "text": format!("d{n}")}));
        }
        let retained = events.replay_since(0);
        assert!(
            retained.iter().any(|v| v["seq"].as_u64() == Some(first)),
            "first control must survive a full delta ring: {retained:?}"
        );

        // Adding another control into a ring that still holds deltas evicts a delta, not the
        // oldest control, and the watermark still only advances for evicted controls.
        let second = events.publish_control(json!({"type": "done", "run_id": "r1"}));
        let (retained, contiguous) = events.replay_since_checked(0);
        assert!(contiguous, "no control event was evicted");
        let seqs: Vec<u64> = retained.iter().filter_map(|v| v["seq"].as_u64()).collect();
        assert!(seqs.contains(&first), "older control retained: {seqs:?}");
        assert!(seqs.contains(&second), "new control retained: {seqs:?}");
        assert_eq!(events.len(), 4);
    }

    #[test]
    fn permission_request_survives_delta_flood_without_reset() {
        let events = SessionEvents::new(8);
        let permission_seq = events.publish(json!({
            "type": "permission_request",
            "session_id": "s1",
            "request_id": "req-1",
        }));
        // Publish 100 bulk deltas (and nested subagent deltas) — 12x the ring capacity.
        for n in 0..100 {
            events.publish(json!({"type": "text_delta", "text": format!("d{n}")}));
            events.publish(json!({
                "type": "subagent_event",
                "event": {"type": "thinking_delta", "text": "t"},
            }));
        }
        assert_eq!(events.len(), 8, "ring size stays bounded");

        let replay = events.replay_since(0);
        assert!(
            replay.iter().any(|v| v["type"] == "permission_request" && v["seq"] == permission_seq),
            "permission_request must not be evicted by deltas: {replay:?}"
        );
        let (checked_replay, contiguous) = events.replay_since_checked(0);
        assert!(contiguous, "delta-only eviction must not report an unrecoverable gap");
        assert!(checked_replay.iter().any(|v| v["request_id"] == "req-1"));

        let (last_seq, snapshot, snap_contiguous) = events.snapshot_since_checked(Some(0));
        assert_eq!(last_seq, events.last_seq());
        assert!(snap_contiguous);
        assert!(snapshot.iter().any(|v| v["type"] == "permission_request"));

        // Other control events (done, plan, topology) are also protected.
        events.publish_control(json!({"type": "done", "run_id": "r1"}));
        let retained = events.replay_since(0);
        assert!(retained.iter().any(|v| v["type"] == "done"));
        assert!(events.replay_since_checked(0).1);
    }

    #[test]
    fn control_watermark_still_detects_real_control_eviction() {
        let events = SessionEvents::new(3);
        for n in 1..=4u64 {
            events.publish_control(json!({"type": "permission_request", "request_id": format!("r{n}")}));
        }
        // Capacity 3: r1 (seq 1) was evicted; r2, r3, r4 (seq 2, 3, 4) remain.
        let (replay0, contiguous0) = events.replay_since_checked(0);
        assert!(!contiguous0, "client at seq 0 missed evicted control event seq 1");
        assert_eq!(replay0.len(), 3);

        // A client that already received seq 1 lost no control event it had not seen.
        let (replay1, contiguous1) = events.replay_since_checked(1);
        assert!(contiguous1, "client at seq 1 has seen all evicted control events");
        let seqs: Vec<u64> = replay1.iter().filter_map(|v| v["seq"].as_u64()).collect();
        assert_eq!(seqs, vec![2, 3, 4]);
        assert!(!events.snapshot_since_checked(Some(0)).2);
        assert!(events.snapshot_since_checked(Some(1)).2);
    }
}
