//! Subscriber-side `prev_to_seq` gap-detection and bounded live-batch buffer.

use std::collections::VecDeque;

use crate::types::DeltaBatch;

/// Outcome of feeding a live [`DeltaBatch`] into [`GapTracker::on_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchDecision {
    /// Contiguous with `last_applied_seq`; apply immediately.
    ApplyNow(DeltaBatch),
    /// Duplicate or already covered by `last_applied_seq`; ignore.
    AlreadyApplied,
    /// A sequence gap was detected; buffer holds the batch until `POST /delta` fills the hole.
    NeedDelta { after_seq: u64, up_to_seq: u64 },
    /// Ring buffer overflowed while waiting for catch-up; execute Level 1/4 reconciliation.
    BufferOverflowReconcile,
}

/// Tracks sequence continuity on a live NSP stream.
#[derive(Debug, Clone)]
pub struct GapTracker {
    last_applied_seq: u64,
    buffered: VecDeque<DeltaBatch>,
    max_buffer: usize,
}

impl GapTracker {
    /// Creates a new tracker anchored at `last_applied_seq`.
    pub fn new(last_applied_seq: u64, max_buffer: usize) -> Self {
        Self {
            last_applied_seq,
            buffered: VecDeque::new(),
            max_buffer: max_buffer.max(1),
        }
    }

    /// Current durable sequence watermark.
    pub const fn last_applied_seq(&self) -> u64 {
        self.last_applied_seq
    }

    /// Number of live batches currently held waiting for a gap fill.
    pub fn buffered_len(&self) -> usize {
        self.buffered.len()
    }

    /// Updates the watermark after an external delta/reconcile/snapshot step.
    pub fn set_watermark(&mut self, seq: u64) {
        self.last_applied_seq = seq;
        self.buffered.clear();
    }

    /// Processes an arriving live batch.
    pub fn on_batch(&mut self, batch: DeltaBatch) -> BatchDecision {
        if batch.to_seq <= self.last_applied_seq {
            return BatchDecision::AlreadyApplied;
        }
        if batch.prev_to_seq <= self.last_applied_seq && self.buffered.is_empty() {
            self.last_applied_seq = batch.to_seq;
            return BatchDecision::ApplyNow(batch);
        }
        if self.buffered.len() >= self.max_buffer {
            self.buffered.clear();
            return BatchDecision::BufferOverflowReconcile;
        }
        let need = BatchDecision::NeedDelta {
            after_seq: self.last_applied_seq,
            up_to_seq: batch.prev_to_seq,
        };
        self.buffered.push_back(batch);
        need
    }

    /// Marks catch-up complete up to `caught_up_seq` and drains contiguous buffered batches.
    pub fn complete_delta(&mut self, caught_up_seq: u64) -> Vec<DeltaBatch> {
        if caught_up_seq > self.last_applied_seq {
            self.last_applied_seq = caught_up_seq;
        }
        let mut ready = Vec::new();
        while let Some(front) = self.buffered.front() {
            if front.to_seq <= self.last_applied_seq {
                self.buffered.pop_front();
                continue;
            }
            if front.prev_to_seq <= self.last_applied_seq {
                if let Some(batch) = self.buffered.pop_front() {
                    self.last_applied_seq = batch.to_seq;
                    ready.push(batch);
                }
            } else {
                break;
            }
        }
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(prev_to_seq: u64, to_seq: u64) -> DeltaBatch {
        DeltaBatch {
            lease_id: "l1".to_owned(),
            from_seq: prev_to_seq + 1,
            to_seq,
            prev_to_seq,
            coalesced: false,
            events: Vec::new(),
        }
    }

    #[test]
    fn applies_contiguous_and_skips_duplicates() {
        let mut tracker = GapTracker::new(10, 4);
        assert_eq!(
            tracker.on_batch(batch(8, 10)),
            BatchDecision::AlreadyApplied
        );
        assert!(matches!(
            tracker.on_batch(batch(10, 12)),
            BatchDecision::ApplyNow(_)
        ));
        assert_eq!(tracker.last_applied_seq(), 12);
    }

    #[test]
    fn buffers_gap_and_drains_in_order_after_delta() {
        let mut tracker = GapTracker::new(10, 4);
        assert_eq!(
            tracker.on_batch(batch(15, 18)),
            BatchDecision::NeedDelta {
                after_seq: 10,
                up_to_seq: 15,
            }
        );
        assert_eq!(
            tracker.on_batch(batch(18, 20)),
            BatchDecision::NeedDelta {
                after_seq: 10,
                up_to_seq: 18,
            }
        );
        let drained = tracker.complete_delta(15);
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].to_seq, 18);
        assert_eq!(drained[1].to_seq, 20);
        assert_eq!(tracker.last_applied_seq(), 20);
    }

    #[test]
    fn reports_overflow_when_buffer_is_full() {
        let mut tracker = GapTracker::new(10, 2);
        assert!(matches!(
            tracker.on_batch(batch(15, 16)),
            BatchDecision::NeedDelta { .. }
        ));
        assert!(matches!(
            tracker.on_batch(batch(16, 17)),
            BatchDecision::NeedDelta { .. }
        ));
        assert_eq!(
            tracker.on_batch(batch(17, 18)),
            BatchDecision::BufferOverflowReconcile
        );
        assert_eq!(tracker.buffered_len(), 0);
    }
}
