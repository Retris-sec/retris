//! Bounded offline ring buffer and exponential backoff (TASK-023).

use std::collections::VecDeque;

pub const DEFAULT_HEARTBEAT_SECS: u64 = 300;
pub const MAX_BACKOFF_SECS: u64 = 3_600;
pub const MAX_RING_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RING_BATCHES: usize = 500;

/// Bounded FIFO ring buffer dropping oldest batches when byte or count cap is hit.
#[derive(Debug)]
pub struct SyncRingBuffer {
    items: VecDeque<String>,
    total_bytes: usize,
    max_bytes: usize,
    max_batches: usize,
    dropped_count: u64,
}

impl Default for SyncRingBuffer {
    fn default() -> Self {
        Self::new(MAX_RING_BYTES, MAX_RING_BATCHES)
    }
}

impl SyncRingBuffer {
    pub fn new(max_bytes: usize, max_batches: usize) -> Self {
        Self {
            items: VecDeque::new(),
            total_bytes: 0,
            max_bytes,
            max_batches,
            dropped_count: 0,
        }
    }

    /// Push a serialized batch, evicting oldest entries if caps would be exceeded.
    /// Returns false if a single batch exceeds `max_bytes` and cannot fit.
    pub fn push(&mut self, batch_json: String) -> bool {
        let len = batch_json.len();
        if len > self.max_bytes || self.max_batches == 0 {
            self.dropped_count += 1;
            return false;
        }
        while self.items.len() >= self.max_batches || self.total_bytes + len > self.max_bytes {
            if let Some(old) = self.items.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.len());
                self.dropped_count += 1;
            } else {
                break;
            }
        }
        self.total_bytes += len;
        self.items.push_back(batch_json);
        true
    }

    pub fn pop_front(&mut self) -> Option<String> {
        let item = self.items.pop_front()?;
        self.total_bytes = self.total_bytes.saturating_sub(item.len());
        Some(item)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_count
    }
}

/// Exponential backoff state (`300 s -> 3600 s`) with local revocation halt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackoffState {
    base_secs: u64,
    max_secs: u64,
    consecutive_failures: u32,
    revoked: bool,
}

impl Default for BackoffState {
    fn default() -> Self {
        Self {
            base_secs: DEFAULT_HEARTBEAT_SECS,
            max_secs: MAX_BACKOFF_SECS,
            consecutive_failures: 0,
            revoked: false,
        }
    }
}

impl BackoffState {
    pub fn next_delay_secs(&self) -> u64 {
        let shift = self.consecutive_failures.min(10);
        let mult = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        self.base_secs.saturating_mul(mult).min(self.max_secs)
    }

    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
    }

    pub fn record_failure(&mut self) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }

    pub fn record_revoked(&mut self) {
        self.revoked = true;
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_drops_oldest_on_byte_and_count_caps() {
        let mut rb = SyncRingBuffer::new(10, 2);
        assert!(rb.push("aaaa".to_string()));
        assert!(rb.push("bbbb".to_string()));
        assert!(rb.push("cccc".to_string()));
        assert_eq!(rb.len(), 2);
        assert_eq!(rb.total_bytes(), 8);
        assert_eq!(rb.dropped_count(), 1);
        assert_eq!(rb.pop_front().as_deref(), Some("bbbb"));

        let mut count_rb = SyncRingBuffer::new(1024, 2);
        assert!(count_rb.push("1".to_string()));
        assert!(count_rb.push("2".to_string()));
        assert!(count_rb.push("3".to_string()));
        assert_eq!(count_rb.len(), 2);
        assert_eq!(count_rb.dropped_count(), 1);
        assert_eq!(count_rb.pop_front().as_deref(), Some("2"));
    }

    #[test]
    fn backoff_progresses_and_halts_on_revocation() {
        let mut b = BackoffState::default();
        assert_eq!(b.next_delay_secs(), 300);
        b.record_failure();
        assert_eq!(b.next_delay_secs(), 600);
        b.record_failure();
        assert_eq!(b.next_delay_secs(), 1200);
        b.record_failure();
        assert_eq!(b.next_delay_secs(), 2400);
        b.record_failure();
        assert_eq!(b.next_delay_secs(), 3600);
        b.record_success();
        assert_eq!(b.next_delay_secs(), 300);
        b.record_revoked();
        assert!(b.is_revoked());
    }
}
