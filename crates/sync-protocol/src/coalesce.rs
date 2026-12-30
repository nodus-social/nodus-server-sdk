//! Historical catch-up coalescing for `POST /federation/sync/v1/delta`.

use std::collections::BTreeMap;

use crate::types::{DeltaEvent, EntityKind, SyncOp};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CoalesceKey {
    entity_kind: EntityKind,
    entity_uri: String,
    is_counters: bool,
}

/// Coalesces redundant historical events in `events` by entity.
///
/// - Multiple `Upsert`s for the same `(entity_kind, entity_uri)` collapse to the highest
///   `seq` (keeping the latest version/state).
/// - An `Upsert` followed by a `Delete` or `Tombstone` collapses to the removal event.
/// - Multiple `Counters` (`interactions`) updates for the same entity collapse to the
///   latest `seq`, independent of content upserts so both latest body and latest counts
///   survive.
/// - Output is ordered by ascending `seq`.
pub fn coalesce_events(events: Vec<DeltaEvent>) -> Vec<DeltaEvent> {
    let mut winners: BTreeMap<CoalesceKey, DeltaEvent> = BTreeMap::new();
    let mut removed: BTreeMap<(EntityKind, String), u64> = BTreeMap::new();

    for event in events {
        let is_counters = event.op == SyncOp::Counters;
        if event.op.is_removal() {
            let entry = removed
                .entry((event.entity_kind, event.entity_uri.clone()))
                .or_insert(0);
            if event.seq > *entry {
                *entry = event.seq;
            }
            // Drop any earlier counters for a deleted entity.
            winners.remove(&CoalesceKey {
                entity_kind: event.entity_kind,
                entity_uri: event.entity_uri.clone(),
                is_counters: true,
            });
        }
        let key = CoalesceKey {
            entity_kind: event.entity_kind,
            entity_uri: event.entity_uri.clone(),
            is_counters,
        };
        match winners.get(&key) {
            Some(existing) if existing.seq > event.seq => {}
            Some(existing) if existing.seq == event.seq && existing.version >= event.version => {}
            _ => {
                winners.insert(key, event);
            }
        }
    }

    let mut out: Vec<DeltaEvent> = winners
        .into_values()
        .filter(|event| {
            if event.op != SyncOp::Counters {
                return true;
            }
            removed
                .get(&(event.entity_kind, event.entity_uri.clone()))
                .is_none_or(|&del_seq| event.seq > del_seq)
        })
        .collect();
    out.sort_by_key(|event| event.seq);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SyncScope;
    use chrono::Utc;
    use serde_json::json;

    fn ev(seq: u64, scope: SyncScope, op: SyncOp, uri: &str, version: u64) -> DeltaEvent {
        DeltaEvent {
            seq,
            occurred_at: Utc::now(),
            scope,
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
    fn collapses_upserts_deletes_and_counters() {
        let events = vec![
            ev(1, SyncScope::Statuses, SyncOp::Upsert, "u:1", 1),
            ev(2, SyncScope::Interactions, SyncOp::Counters, "u:1", 2),
            ev(3, SyncScope::Statuses, SyncOp::Upsert, "u:1", 3),
            ev(4, SyncScope::Interactions, SyncOp::Counters, "u:1", 4),
            ev(5, SyncScope::Statuses, SyncOp::Upsert, "u:2", 1),
            ev(6, SyncScope::Interactions, SyncOp::Counters, "u:2", 2),
            ev(7, SyncScope::Deletes, SyncOp::Tombstone, "u:2", 3),
        ];
        let out = coalesce_events(events);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].seq, 3);
        assert_eq!(out[0].op, SyncOp::Upsert);
        assert_eq!(out[1].seq, 4);
        assert_eq!(out[1].op, SyncOp::Counters);
        assert_eq!(out[2].seq, 7);
        assert_eq!(out[2].op, SyncOp::Tombstone);
    }
}
