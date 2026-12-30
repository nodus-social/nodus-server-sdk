//! Nodus Sync Protocol v1 (`nodus.sync.v1`).
//!
//! Shared wire types, SHA-256 bucket reconciliation helpers, catch-up event coalescing,
//! and the subscriber `prev_to_seq` gap-recovery state machine used by both
//! `nodus-sync-provider` and `nodus-sync-listener`.

pub mod coalesce;
pub mod codec;
pub mod flow;
pub mod gap;
pub mod reconcile;
pub mod schema;
pub mod types;

pub use coalesce::coalesce_events;
pub use codec::{
    CodecError, DEFAULT_MIN_COMPRESS_BYTES, INLINE_FULL_MAX_BYTES, MAX_DECOMPRESSED_BYTES,
    apply_payload_tier, compress_bytes, decode_ws_frame, decompress_bytes, encode_ws_frame,
    negotiate_accept_encoding, negotiate_codec, sha256_hex,
};
pub use flow::{CreditBucket, LiveBatcher, RelayGuard};
pub use gap::{BatchDecision, GapTracker};
pub use reconcile::{
    InventoryDiff, bucket_index, build_bucket_digests, compute_bucket_digest, diff_buckets,
    diff_inventory,
};
pub use schema::{PROTOCOL_SCHEMA_JSON, ProtocolSchema, load_protocol_schema};
pub use types::{
    AckWindowRequest, AckWindowResponse, BucketDigest, CompressionCodec, ConformanceLevel,
    CreateLeaseRequest, CreditGrant, DeltaBatch, DeltaEvent, DeltaRequest, DeltaResponse,
    EntityKind, FetchEntity, FetchItemRef, FetchRequest, FetchResponse, FilterMode, FullSyncPolicy,
    GapAction, GapNotice, HeartbeatFrame, InventoryEntry, Lease, PatchLeaseRequest, PayloadRef,
    PayloadTier, ReconcileBucketsRequest, ReconcileBucketsResponse, ReconcileCheckItem,
    ReconcileCheckRequest, ReconcileCheckResponse, ReconcileInventoryRequest,
    ReconcileInventoryResponse, RelayMeta, SeqRange, SnapshotRequest, SnapshotResponse, StartFrom,
    SyncEndpoints, SyncErrorBody, SyncErrorCode, SyncFilter, SyncManifest, SyncOp, SyncPolicy,
    SyncScope, TransportCaps, WsClientMessage, WsServerMessage,
};

/// Canonical protocol identifier advertised in `/.well-known/nodus-sync`.
pub const PROTOCOL_VERSION: &str = "nodus.sync.v1";

/// Well-known discovery path served by NSP providers.
pub const WELL_KNOWN_PATH: &str = "/.well-known/nodus-sync";

/// API route prefix for all authenticated NSP v1 endpoints.
pub const API_PREFIX: &str = "/federation/sync/v1";

/// Default Level 2 event log retention window: 7 days (`604_800` seconds).
pub const DEFAULT_RETENTION_SECS: u64 = 604_800;

/// Default global coalescing window for high-churn `interactions` updates.
pub const DEFAULT_INTERACTIONS_COALESCE_MS: u64 = 3_000;

/// Default bucket count for two-phase SHA-256 reconciliation.
pub const DEFAULT_BUCKET_COUNT: u32 = 256;

/// Upper bound on reconciliation bucket count accepted from a peer.
pub const MAX_BUCKET_COUNT: u32 = 4_096;
