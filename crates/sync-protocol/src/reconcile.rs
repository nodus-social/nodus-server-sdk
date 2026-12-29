//! Eventless SHA-256 bucket reconciliation helpers (NSP Level 1 `dedup`).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest as _, Sha256};

use crate::MAX_BUCKET_COUNT;
use crate::types::{BucketDigest, EntityKind, FetchItemRef, InventoryEntry};

/// Deterministically maps an `entity_uri` into `[0, bucket_count)`.
pub fn bucket_index(entity_uri: &str, bucket_count: u32) -> u32 {
    let count = bucket_count.clamp(1, MAX_BUCKET_COUNT);
    let hash = Sha256::digest(entity_uri.as_bytes());
    let word = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
    word % count
}

/// Computes the canonical lowercase hex SHA-256 digest of `(entity_uri, version)` pairs.
///
/// Duplicate URIs keep their highest version. Entries are sorted by `entity_uri` so both
/// provider and listener always agree regardless of SQL scan order.
pub fn compute_bucket_digest(entries: &[(String, u64)]) -> String {
    let mut dedup: BTreeMap<&str, u64> = BTreeMap::new();
    for (uri, version) in entries {
        dedup
            .entry(uri.as_str())
            .and_modify(|current| {
                if *version > *current {
                    *current = *version;
                }
            })
            .or_insert(*version);
    }
    let mut hasher = Sha256::new();
    for (uri, version) in dedup {
        hasher.update(uri.as_bytes());
        hasher.update([0u8]);
        hasher.update(version.to_string().as_bytes());
        hasher.update(b"\n");
    }
    hex_lower(&hasher.finalize())
}

/// Builds sorted, non-empty [`BucketDigest`] entries from an inventory slice.
///
/// Empty buckets are omitted so sparse scopes stay compact; [`diff_buckets`] treats an
/// absent bucket as empty (`count: 0`).
pub fn build_bucket_digests(entries: &[InventoryEntry], bucket_count: u32) -> Vec<BucketDigest> {
    let count = bucket_count.clamp(1, MAX_BUCKET_COUNT);
    let mut grouped: BTreeMap<u32, Vec<(String, u64)>> = BTreeMap::new();
    for entry in entries {
        let bucket = bucket_index(&entry.entity_uri, count);
        grouped
            .entry(bucket)
            .or_default()
            .push((entry.entity_uri.clone(), entry.version));
    }
    grouped
        .into_iter()
        .map(|(bucket, items)| {
            let mut unique: BTreeMap<&str, u64> = BTreeMap::new();
            for (uri, version) in &items {
                unique
                    .entry(uri.as_str())
                    .and_modify(|v| *v = (*v).max(*version))
                    .or_insert(*version);
            }
            let entry_count = u64::try_from(unique.len()).unwrap_or(u64::MAX);
            BucketDigest {
                bucket,
                count: entry_count,
                digest: compute_bucket_digest(&items),
            }
        })
        .collect()
}

/// Returns sorted bucket indices whose count or digest differs between `local` and `remote`.
pub fn diff_buckets(local: &[BucketDigest], remote: &[BucketDigest]) -> Vec<u32> {
    let local_map: BTreeMap<u32, (u64, &str)> = local
        .iter()
        .map(|b| (b.bucket, (b.count, b.digest.as_str())))
        .collect();
    let remote_map: BTreeMap<u32, (u64, &str)> = remote
        .iter()
        .map(|b| (b.bucket, (b.count, b.digest.as_str())))
        .collect();
    let all_buckets: BTreeSet<u32> = local_map.keys().chain(remote_map.keys()).copied().collect();
    all_buckets
        .into_iter()
        .filter(|bucket| local_map.get(bucket) != remote_map.get(bucket))
        .collect()
}

/// Result of comparing local and remote bucket inventories.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InventoryDiff {
    /// Entities missing locally or having a newer version on the remote provider.
    pub to_fetch: Vec<FetchItemRef>,
    /// Entities present locally that are absent from the remote bucket inventory.
    pub to_delete: Vec<FetchItemRef>,
}

/// Diffs two inventories, avoiding refetching any unchanged entity.
pub fn diff_inventory(local: &[InventoryEntry], remote: &[InventoryEntry]) -> InventoryDiff {
    let local_map: BTreeMap<(EntityKind, &str), u64> = local
        .iter()
        .map(|e| ((e.entity_kind, e.entity_uri.as_str()), e.version))
        .collect();
    let remote_map: BTreeMap<(EntityKind, &str), u64> = remote
        .iter()
        .map(|e| ((e.entity_kind, e.entity_uri.as_str()), e.version))
        .collect();

    let mut to_fetch = Vec::new();
    for (&(kind, uri), &remote_version) in &remote_map {
        let local_version = local_map.get(&(kind, uri)).copied();
        if local_version.is_none_or(|v| remote_version > v) {
            to_fetch.push(FetchItemRef {
                entity_kind: kind,
                entity_uri: uri.to_owned(),
            });
        }
    }

    let mut to_delete = Vec::new();
    for &(kind, uri) in local_map.keys() {
        if !remote_map.contains_key(&(kind, uri)) {
            to_delete.push(FetchItemRef {
                entity_kind: kind,
                entity_uri: uri.to_owned(),
            });
        }
    }

    InventoryDiff {
        to_fetch,
        to_delete,
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(uri: &str, version: u64) -> InventoryEntry {
        InventoryEntry {
            entity_kind: EntityKind::Status,
            entity_uri: uri.to_owned(),
            version,
        }
    }

    #[test]
    fn bucket_digest_is_order_independent_and_deduplicates() {
        let a = vec![
            ("https://a.example/s/2".to_owned(), 1),
            ("https://a.example/s/1".to_owned(), 3),
        ];
        let b = vec![
            ("https://a.example/s/1".to_owned(), 2),
            ("https://a.example/s/1".to_owned(), 3),
            ("https://a.example/s/2".to_owned(), 1),
        ];
        assert_eq!(compute_bucket_digest(&a), compute_bucket_digest(&b));
        assert_eq!(compute_bucket_digest(&a).len(), 64);
    }

    #[test]
    fn diff_buckets_and_inventory_only_select_changed_or_missing() {
        let local = vec![
            entry("https://a.example/s/1", 1),
            entry("https://a.example/s/2", 2),
            entry("https://a.example/s/removed", 1),
        ];
        let remote = vec![
            entry("https://a.example/s/1", 1), // unchanged
            entry("https://a.example/s/2", 3), // updated
            entry("https://a.example/s/3", 1), // new
        ];
        let local_buckets = build_bucket_digests(&local, 64);
        let remote_buckets = build_bucket_digests(&remote, 64);
        let mismatched = diff_buckets(&local_buckets, &remote_buckets);
        assert_ne!(mismatched, [] as [u32; 0]);

        let diff = diff_inventory(&local, &remote);
        assert_eq!(
            diff.to_fetch,
            vec![
                FetchItemRef {
                    entity_kind: EntityKind::Status,
                    entity_uri: "https://a.example/s/2".to_owned(),
                },
                FetchItemRef {
                    entity_kind: EntityKind::Status,
                    entity_uri: "https://a.example/s/3".to_owned(),
                },
            ]
        );
        assert_eq!(
            diff.to_delete,
            vec![FetchItemRef {
                entity_kind: EntityKind::Status,
                entity_uri: "https://a.example/s/removed".to_owned(),
            }]
        );
    }
}
