//! Live frame coalescing, credit-based backpressure with pacing, and loop-safe relay guards.

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

use crate::coalesce::coalesce_events;
use crate::types::{DeltaBatch, DeltaEvent, RelayMeta};

/// Per-lease live batch accumulator honoring window, event count, and byte caps.
#[derive(Debug, Clone)]
pub struct LiveBatcher {
    lease_id: String,
    window: Duration,
    max_events: usize,
    max_bytes: usize,
    prev_to_seq: u64,
    buffer: Vec<DeltaEvent>,
    buffer_bytes: usize,
    window_started_at: Option<Instant>,
}

impl LiveBatcher {
    /// Creates a new live batcher anchored at `prev_to_seq`.
    pub fn new(
        lease_id: impl Into<String>,
        batch_window_ms: u64,
        max_events: usize,
        max_bytes: usize,
        prev_to_seq: u64,
    ) -> Self {
        Self {
            lease_id: lease_id.into(),
            window: Duration::from_millis(batch_window_ms),
            max_events: max_events.max(1),
            max_bytes: max_bytes.max(1),
            prev_to_seq,
            buffer: Vec::new(),
            buffer_bytes: 0,
            window_started_at: None,
        }
    }

    /// Updates the continuity anchor (for example after credit resume or reconnect).
    pub fn set_prev_to_seq(&mut self, seq: u64) {
        self.prev_to_seq = self.prev_to_seq.max(seq);
    }

    /// Returns whether buffered events are waiting to flush.
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// Returns the number of un-flushed events currently queued.
    pub fn pending_len(&self) -> usize {
        self.buffer.len()
    }

    /// Returns remaining time until the current batch window expires, if open.
    pub fn time_until_flush(&self, now: Instant) -> Option<Duration> {
        let started = self.window_started_at?;
        if self.buffer.is_empty() {
            return None;
        }
        let elapsed = now.saturating_duration_since(started);
        Some(self.window.saturating_sub(elapsed))
    }

    /// Pushes an event with its estimated serialized byte size.
    ///
    /// Returns a flushed [`DeltaBatch`] immediately if `window == 0`, `max_events` is
    /// reached, or `max_bytes` is reached.
    pub fn push(
        &mut self,
        event: DeltaEvent,
        event_bytes: usize,
        now: Instant,
    ) -> Option<DeltaBatch> {
        if self.window_started_at.is_none() {
            self.window_started_at = Some(now);
        }
        self.buffer.push(event);
        self.buffer_bytes = self.buffer_bytes.saturating_add(event_bytes);

        if self.window.is_zero()
            || self.buffer.len() >= self.max_events
            || self.buffer_bytes >= self.max_bytes
        {
            return self.flush();
        }
        None
    }

    /// Flushes and coalesces all buffered events into one continuity-chained [`DeltaBatch`].
    pub fn flush(&mut self) -> Option<DeltaBatch> {
        if self.buffer.is_empty() {
            return None;
        }
        let raw = std::mem::take(&mut self.buffer);
        let raw_len = raw.len();
        self.buffer_bytes = 0;
        self.window_started_at = None;

        let mut min_seq = u64::MAX;
        let mut max_seq = 0u64;
        for ev in &raw {
            min_seq = min_seq.min(ev.seq);
            max_seq = max_seq.max(ev.seq);
        }
        let coalesced_events = coalesce_events(raw);
        let was_coalesced = coalesced_events.len() < raw_len;
        let prev = self.prev_to_seq;
        self.prev_to_seq = self.prev_to_seq.max(max_seq);

        Some(DeltaBatch {
            lease_id: self.lease_id.clone(),
            from_seq: min_seq,
            to_seq: max_seq,
            prev_to_seq: prev,
            coalesced: was_coalesced,
            encoding: None,
            wire_bytes: None,
            events: coalesced_events,
        })
    }
}

/// Per-lease receiver credit window and optional token-bucket pacing limiter (`INV-SYNC-04`).
#[allow(clippy::cast_precision_loss)]
#[derive(Debug, Clone)]
pub struct CreditBucket {
    frames: u64,
    bytes: u64,
    paused_notified: bool,
    max_events_per_sec: Option<u64>,
    max_bytes_per_sec: Option<u64>,
    event_tokens: f64,
    byte_tokens: f64,
    last_refill: Instant,
}

#[allow(clippy::cast_precision_loss)]
impl CreditBucket {
    /// Creates a new credit bucket initialized with receiver credits and optional rate caps.
    pub fn new(
        initial_frames: u64,
        initial_bytes: u64,
        max_events_per_sec: Option<u64>,
        max_bytes_per_sec: Option<u64>,
        now: Instant,
    ) -> Self {
        Self {
            frames: initial_frames,
            bytes: initial_bytes,
            paused_notified: false,
            max_events_per_sec: max_events_per_sec.filter(|&r| r > 0),
            max_bytes_per_sec: max_bytes_per_sec.filter(|&r| r > 0),
            event_tokens: max_events_per_sec.unwrap_or(0) as f64,
            byte_tokens: max_bytes_per_sec.unwrap_or(0) as f64,
            last_refill: now,
        }
    }

    /// Remaining frame credit.
    pub const fn remaining_frames(&self) -> u64 {
        self.frames
    }

    /// Remaining byte credit.
    pub const fn remaining_bytes(&self) -> u64 {
        self.bytes
    }

    /// Returns whether this lease is paused due to exhausted credits.
    pub const fn is_paused(&self) -> bool {
        self.frames == 0 || self.bytes == 0
    }

    /// Adds credits from a receiver `CreditGrant` and optionally updates event pacing.
    pub fn grant(&mut self, add_frames: u64, add_bytes: u64, new_max_events_per_sec: Option<u64>) {
        self.frames = self.frames.saturating_add(add_frames);
        self.bytes = self.bytes.saturating_add(add_bytes);
        if let Some(rate) = new_max_events_per_sec {
            self.max_events_per_sec = if rate == 0 { None } else { Some(rate) };
            self.event_tokens = rate as f64;
        }
        if !self.is_paused() {
            self.paused_notified = false;
        }
    }

    /// Marks the pause notification as sent once; returns `true` only on the first call
    /// per exhaustion episode.
    pub fn take_pause_notification(&mut self) -> bool {
        if self.is_paused() && !self.paused_notified {
            self.paused_notified = true;
            true
        } else {
            false
        }
    }

    fn refill(&mut self, now: Instant) {
        let dt = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        if let Some(rate) = self.max_events_per_sec {
            let cap = rate as f64;
            self.event_tokens = (self.event_tokens + dt * cap).min(cap);
        }
        if let Some(rate) = self.max_bytes_per_sec {
            let cap = rate as f64;
            self.byte_tokens = (self.byte_tokens + dt * cap).min(cap);
        }
    }

    /// Checks whether a batch of `(events, wire_bytes)` may be sent now.
    pub fn can_send(&mut self, events: usize, wire_bytes: u64, now: Instant) -> bool {
        if self.frames == 0 || self.bytes < wire_bytes {
            return false;
        }
        self.refill(now);
        if self.max_events_per_sec.is_some() && self.event_tokens < events as f64 {
            return false;
        }
        if self.max_bytes_per_sec.is_some() && self.byte_tokens < wire_bytes as f64 {
            return false;
        }
        true
    }

    /// Consumes credit and pacing tokens for an emitted batch.
    pub fn consume(&mut self, events: usize, wire_bytes: u64, now: Instant) {
        self.refill(now);
        self.frames = self.frames.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(wire_bytes);
        if self.max_events_per_sec.is_some() {
            self.event_tokens = (self.event_tokens - events as f64).max(0.0);
        }
        if self.max_bytes_per_sec.is_some() {
            self.byte_tokens = (self.byte_tokens - wire_bytes as f64).max(0.0);
        }
    }
}

/// Bounded loop-free and deduplicating guard for relayed events (`INV-SYNC-06`).
#[derive(Debug, Clone)]
pub struct RelayGuard {
    self_domain: String,
    seen_order: VecDeque<String>,
    seen_set: HashSet<String>,
    max_seen: usize,
}

impl RelayGuard {
    /// Creates a guard for `self_domain` keeping up to `max_seen` recent dedup hints.
    pub fn new(self_domain: impl Into<String>, max_seen: usize) -> Self {
        Self {
            self_domain: self_domain.into().to_ascii_lowercase(),
            seen_order: VecDeque::new(),
            seen_set: HashSet::new(),
            max_seen: max_seen.max(16),
        }
    }

    /// Validates whether `relay` may be accepted/forwarded by `self_domain`.
    ///
    /// Rejects expired hints, exhausted hop budgets, `via` loops containing `self_domain`,
    /// and duplicate `dedup_hint`s already seen in the bounded cache.
    pub fn accept_and_mark(&mut self, relay: &RelayMeta, now: DateTime<Utc>) -> bool {
        if relay.hop_count >= relay.max_hops {
            return false;
        }
        if now > relay.expires_at {
            return false;
        }
        if relay
            .via
            .iter()
            .any(|hop| hop.eq_ignore_ascii_case(&self.self_domain))
        {
            return false;
        }
        if !relay.dedup_hint.is_empty() && self.seen_set.contains(&relay.dedup_hint) {
            return false;
        }
        if !relay.dedup_hint.is_empty() {
            self.remember(&relay.dedup_hint);
        }
        true
    }

    /// Advances `relay` by one hop for outbound forwarding, or returns `None` if blocked.
    pub fn prepare_forward(
        &mut self,
        relay: &RelayMeta,
        provider_max_hops: u8,
        now: DateTime<Utc>,
    ) -> Option<RelayMeta> {
        let cap = relay.max_hops.min(u64::from(provider_max_hops));
        if relay.hop_count >= cap || now > relay.expires_at {
            return None;
        }
        if relay
            .via
            .iter()
            .any(|hop| hop.eq_ignore_ascii_case(&self.self_domain))
        {
            return None;
        }
        let mut next = relay.clone();
        next.hop_count = next.hop_count.saturating_add(1);
        next.max_hops = cap;
        next.via.push(self.self_domain.clone());
        if !next.dedup_hint.is_empty() {
            self.remember(&next.dedup_hint);
        }
        Some(next)
    }

    fn remember(&mut self, hint: &str) {
        if self.seen_set.insert(hint.to_owned()) {
            self.seen_order.push_back(hint.to_owned());
            while self.seen_order.len() > self.max_seen {
                if let Some(evicted) = self.seen_order.pop_front() {
                    self.seen_set.remove(&evicted);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{EntityKind, SyncOp, SyncScope};
    use serde_json::json;

    fn ev(seq: u64, op: SyncOp, uri: &str, version: u64) -> DeltaEvent {
        DeltaEvent {
            seq,
            occurred_at: Utc::now(),
            scope: if op == SyncOp::Counters {
                SyncScope::Interactions
            } else {
                SyncScope::Statuses
            },
            op,
            entity_kind: EntityKind::Status,
            entity_uri: uri.to_owned(),
            actor_uri: Some("https://a.example/u/1".to_owned()),
            origin_host: "a.example".to_owned(),
            version,
            payload: json!({"v": version}),
            payload_ref: None,
            relay: None,
            idempotency_key: None,
        }
    }

    #[test]
    fn live_batcher_coalesces_window_and_chains_prev_to_seq() {
        let now = Instant::now();
        let mut batcher = LiveBatcher::new("nsp_1", 250, 10, 64_000, 100);
        assert!(
            batcher
                .push(ev(101, SyncOp::Upsert, "u:1", 1), 64, now)
                .is_none()
        );
        assert!(
            batcher
                .push(ev(102, SyncOp::Upsert, "u:1", 2), 64, now)
                .is_none()
        );
        assert!(
            batcher
                .push(ev(103, SyncOp::Counters, "u:1", 3), 64, now)
                .is_none()
        );
        assert!(
            batcher
                .push(ev(104, SyncOp::Counters, "u:1", 4), 64, now)
                .is_none()
        );

        let batch = batcher.flush().expect("flushed batch");
        assert_eq!(batch.prev_to_seq, 100);
        assert_eq!(batch.from_seq, 101);
        assert_eq!(batch.to_seq, 104);
        assert!(batch.coalesced);
        assert_eq!(batch.events.len(), 2);
        assert_eq!(batch.events[0].seq, 102);
        assert_eq!(batch.events[1].seq, 104);

        // Next batch chains strictly off 104.
        assert!(
            batcher
                .push(ev(105, SyncOp::Upsert, "u:2", 1), 64, now)
                .is_none()
        );
        let next = batcher.flush().expect("second batch");
        assert_eq!(next.prev_to_seq, 104);
        assert_eq!(next.from_seq, 105);
        assert_eq!(next.to_seq, 105);
        assert!(!next.coalesced);
    }

    #[test]
    fn credit_bucket_pauses_and_resumes_independently() {
        let now = Instant::now();
        let mut lease_a = CreditBucket::new(1, 512, None, None, now);
        let mut lease_b = CreditBucket::new(2, 1024, None, None, now);

        assert!(lease_a.can_send(1, 200, now));
        lease_a.consume(1, 200, now);
        assert!(lease_a.is_paused());
        assert!(lease_a.take_pause_notification());
        assert!(!lease_a.take_pause_notification());
        assert!(!lease_a.can_send(1, 100, now));

        // Sibling lease B stays unblocked.
        assert!(lease_b.can_send(1, 200, now));

        // Granting credits resumes lease A.
        lease_a.grant(4, 2048, None);
        assert!(!lease_a.is_paused());
        assert!(lease_a.can_send(1, 200, now));
    }

    #[test]
    fn relay_guard_blocks_loops_ttl_and_hops() {
        let now = Utc::now();
        let mut guard = RelayGuard::new("node-b.example", 64);

        let ok = RelayMeta {
            hop_count: 0,
            max_hops: 2,
            expires_at: now + chrono::Duration::minutes(5),
            origin_seq: 42,
            via: vec!["origin.example".to_owned()],
            dedup_hint: "abc123".to_owned(),
            origin_proof: None,
        };
        assert!(guard.accept_and_mark(&ok, now));
        // Duplicate hint is rejected.
        assert!(!guard.accept_and_mark(&ok, now));

        // Loop containing self domain is rejected.
        let looped = RelayMeta {
            via: vec!["origin.example".to_owned(), "NODE-B.example".to_owned()],
            dedup_hint: "def456".to_owned(),
            ..ok.clone()
        };
        assert!(!guard.accept_and_mark(&looped, now));

        // Expired relay is rejected.
        let expired = RelayMeta {
            expires_at: now - chrono::Duration::seconds(1),
            dedup_hint: "exp".to_owned(),
            ..ok.clone()
        };
        assert!(!guard.accept_and_mark(&expired, now));

        // Max hops reached is rejected.
        let capped = RelayMeta {
            hop_count: 2,
            dedup_hint: "cap".to_owned(),
            ..ok.clone()
        };
        assert!(!guard.accept_and_mark(&capped, now));

        // Forwarding increments hop_count and appends self_domain.
        let fwd = guard.prepare_forward(&ok, 3, now).expect("forward");
        assert_eq!(fwd.hop_count, 1);
        assert!(fwd.via.iter().any(|h| h == "node-b.example"));
    }
}
