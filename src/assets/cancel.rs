//! Cooperative cancellation helpers for asset collection.
//!
//! The HTTP layer owns `Arc<AtomicBool>` cancel flags. In-flight network operations are
//! raced against the flag so cancellation aborts them promptly instead of waiting for a
//! socket/request timeout. Polling at 10ms keeps the existing flag type/API while still
//! giving near-immediate cancellation.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Sentinel error returned when an operation is cancelled.
pub(crate) const CANCELLED: &str = "cancelled";

pub(crate) fn is_cancelled(flag: Option<&Arc<AtomicBool>>) -> bool {
    flag.is_some_and(|flag| flag.load(Ordering::SeqCst))
}

pub(crate) fn is_cancel_error(err: &str) -> bool {
    err == CANCELLED || err.contains(CANCELLED)
}

async fn wait_for_flag(flag: Arc<AtomicBool>) {
    while !flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Run `future`, aborting it with `Err(CANCELLED)` as soon as `flag` becomes true.
pub(crate) async fn race<T>(
    flag: Option<&Arc<AtomicBool>>,
    future: impl Future<Output = T>,
) -> Result<T, String> {
    match flag {
        Some(flag) => {
            if flag.load(Ordering::SeqCst) {
                return Err(CANCELLED.to_string());
            }
            tokio::select! {
                biased;
                _ = wait_for_flag(Arc::clone(flag)) => Err(CANCELLED.to_string()),
                value = future => Ok(value),
            }
        }
        None => Ok(future.await),
    }
}
