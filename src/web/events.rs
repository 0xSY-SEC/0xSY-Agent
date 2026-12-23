//! Session-level append-only event log with live broadcast (design doc §12.4 P1-3).
//!
//! Every event published gets a monotonic `seq` (starting at 1) inserted into its JSON
//! object, is kept in a bounded ring buffer for `?since=<seq>` replay, and is broadcast to
//! live SSE subscribers. Lagging subscribers receive a broadcast `Lagged` error and the SSE
//! endpoint closes the stream so the client can reconnect with `since=<lastSeq>`.

use serde_json::Value;
use std::collections::VecDeque;
use std::sync::Mutex;
use tokio::sync::broadcast;

/// Number of events retained for replay (`?since=`); older events are evicted.
pub const DEFAULT_EVENT_CAPACITY: usize = 4096;

struct EventLog {
    /// Sequence number assigned to the next published event (starts at 1).
    next_seq: u64,
    buffer: VecDeque<Value>,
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
            }),
            tx,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, EventLog> {
        self.log.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Insert `"seq": n` into `value`, append it to the ring buffer (evicting the oldest
    /// event when full) and broadcast it to live subscribers. Returns the assigned sequence.
    ///
    /// The broadcast happens while the log lock is held so live subscribers observe events in
    /// exactly the same order as their sequence numbers.
    pub fn publish(&self, mut value: Value) -> u64 {
        let mut log = self.lock();
        let seq = log.next_seq;
        log.next_seq += 1;
        if let Some(object) = value.as_object_mut() {
            object.insert("seq".to_string(), Value::from(seq));
        }
        if log.buffer.len() >= self.capacity {
            log.buffer.pop_front();
        }
        log.buffer.push_back(value.clone());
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
            .filter(|value| event_seq(value).is_some_and(|seq| seq > since))
            .cloned()
            .collect()
    }

    /// Number of events currently retained in the ring buffer.
    pub fn len(&self) -> usize {
        self.lock().buffer.len()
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

fn event_seq(value: &Value) -> Option<u64> {
    value.get("seq").and_then(Value::as_u64)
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
}
