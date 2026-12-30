//! Wire types for Nodus Sync Protocol v1 (`nodus.sync.v1`).

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    API_PREFIX, DEFAULT_INTERACTIONS_COALESCE_MS, DEFAULT_RETENTION_SECS, PROTOCOL_VERSION,
};

/// Protocol conformance levels advertised in [`SyncManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConformanceLevel {
    /// Stateless eventless reconciliation (`reconcile/*` + `fetch`).
    Dedup,
    /// Stateful leases, 7-day event log, `delta`, `stream`, and `snapshot`.
    Stream,
}

/// Policy controlling which peers may open `instance_public` full-sync leases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FullSyncPolicy {
    /// Only peers explicitly approved by the operator may request `instance_public`.
    #[default]
    Allowlist,
    /// Any verified non-blocked peer may request `instance_public`.
    Open,
    /// Full-sync leases are disabled.
    Disabled,
}

/// Subscribable data scopes in NSP v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncScope {
    Statuses,
    Deletes,
    Profiles,
    Interactions,
    Threads,
    Graphs,
    Groups,
    Libraries,
    Emojis,
    PublicTimeline,
}

impl SyncScope {
    /// All supported scopes in canonical dependency order.
    pub const ALL: &'static [Self] = &[
        Self::Emojis,
        Self::Profiles,
        Self::Groups,
        Self::Libraries,
        Self::Statuses,
        Self::Deletes,
        Self::Threads,
        Self::Interactions,
        Self::Graphs,
        Self::PublicTimeline,
    ];

    /// Canonical wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Statuses => "statuses",
            Self::Deletes => "deletes",
            Self::Profiles => "profiles",
            Self::Interactions => "interactions",
            Self::Threads => "threads",
            Self::Graphs => "graphs",
            Self::Groups => "groups",
            Self::Libraries => "libraries",
            Self::Emojis => "emojis",
            Self::PublicTimeline => "public_timeline",
        }
    }

    /// Parses a wire scope string.
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim() {
            "statuses" => Some(Self::Statuses),
            "deletes" => Some(Self::Deletes),
            "profiles" => Some(Self::Profiles),
            "interactions" => Some(Self::Interactions),
            "threads" => Some(Self::Threads),
            "graphs" => Some(Self::Graphs),
            "groups" => Some(Self::Groups),
            "libraries" => Some(Self::Libraries),
            "emojis" => Some(Self::Emojis),
            "public_timeline" => Some(Self::PublicTimeline),
            _ => None,
        }
    }

    /// Canonical entity kind carried by this scope, if singular.
    pub const fn entity_kind(self) -> EntityKind {
        match self {
            Self::Statuses | Self::Deletes | Self::Interactions | Self::PublicTimeline => {
                EntityKind::Status
            }
            Self::Profiles => EntityKind::Account,
            Self::Threads => EntityKind::Thread,
            Self::Graphs => EntityKind::Graph,
            Self::Groups => EntityKind::Group,
            Self::Libraries => EntityKind::Library,
            Self::Emojis => EntityKind::Emoji,
        }
    }
}

/// Operation kind carried on a [`DeltaEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncOp {
    Upsert,
    Delete,
    Tombstone,
    Counters,
}

impl SyncOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upsert => "upsert",
            Self::Delete => "delete",
            Self::Tombstone => "tombstone",
            Self::Counters => "counters",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim() {
            "upsert" => Some(Self::Upsert),
            "delete" => Some(Self::Delete),
            "tombstone" => Some(Self::Tombstone),
            "counters" => Some(Self::Counters),
            _ => None,
        }
    }

    /// Whether this operation represents a deletion or tombstone.
    pub const fn is_removal(self) -> bool {
        matches!(self, Self::Delete | Self::Tombstone)
    }
}

/// Entity kinds tracked by NSP v1 versions and reconciliation buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Status,
    Account,
    Thread,
    Graph,
    Group,
    Library,
    Emoji,
}

impl EntityKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Account => "account",
            Self::Thread => "thread",
            Self::Graph => "graph",
            Self::Group => "group",
            Self::Library => "library",
            Self::Emoji => "emoji",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim() {
            "status" => Some(Self::Status),
            "account" => Some(Self::Account),
            "thread" => Some(Self::Thread),
            "graph" => Some(Self::Graph),
            "group" => Some(Self::Group),
            "library" => Some(Self::Library),
            "emoji" => Some(Self::Emoji),
            _ => None,
        }
    }
}

/// Transport capabilities advertised in [`SyncManifest`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportCaps {
    pub http3: bool,
    pub http2: bool,
    pub sse: bool,
    pub websocket: bool,
    pub rfc9220_ws_over_h3: bool,
    #[serde(default)]
    pub webtransport: bool,
    #[serde(default = "default_true")]
    pub multiplexed_session: bool,
    #[serde(default = "default_encodings")]
    pub encodings: Vec<CompressionCodec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webtransport_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt_svc: Option<String>,
}

fn default_encodings() -> Vec<CompressionCodec> {
    vec![
        CompressionCodec::Zstd,
        CompressionCodec::Gzip,
        CompressionCodec::Identity,
    ]
}

impl Default for TransportCaps {
    fn default() -> Self {
        Self {
            http3: true,
            http2: true,
            sse: true,
            websocket: true,
            rfc9220_ws_over_h3: true,
            webtransport: false,
            multiplexed_session: true,
            encodings: default_encodings(),
            webtransport_endpoint: None,
            alt_svc: Some("h3=\":443\"; ma=86400".to_owned()),
        }
    }
}

/// Negotiated compression codec for batches and HTTP bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionCodec {
    #[default]
    Identity,
    Zstd,
    Gzip,
}

impl CompressionCodec {
    /// Binary WebSocket / WebTransport frame prefix byte.
    pub const fn frame_tag(self) -> u8 {
        match self {
            Self::Identity => 0x00,
            Self::Zstd => 0x01,
            Self::Gzip => 0x02,
        }
    }

    /// Parses a binary frame prefix byte.
    pub const fn from_frame_tag(tag: u8) -> Option<Self> {
        match tag {
            0x00 => Some(Self::Identity),
            0x01 => Some(Self::Zstd),
            0x02 => Some(Self::Gzip),
            _ => None,
        }
    }

    /// Canonical HTTP `Content-Encoding` token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
        }
    }

    /// Parses a codec name from HTTP headers or config.
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "identity" | "" => Some(Self::Identity),
            "zstd" => Some(Self::Zstd),
            "gzip" => Some(Self::Gzip),
            _ => None,
        }
    }
}

/// Control-stream payload delivery tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadTier {
    /// Emit metadata + `payload_ref` only; fetch bodies via `POST /fetch`.
    RefOnly,
    /// Inline payloads up to `max_inline_bytes`, spilling larger payloads to `payload_ref`.
    #[default]
    InlineCompact,
    /// Inline payloads up to the hard frame cap while keeping media out-of-band.
    InlineFull,
}

impl PayloadTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RefOnly => "ref_only",
            Self::InlineCompact => "inline_compact",
            Self::InlineFull => "inline_full",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ref_only" => Some(Self::RefOnly),
            "inline_compact" => Some(Self::InlineCompact),
            "inline_full" => Some(Self::InlineFull),
            _ => None,
        }
    }
}

/// Operational limits and defaults advertised by a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPolicy {
    pub full_sync_policy: FullSyncPolicy,
    pub event_retention_secs: u64,
    pub interactions_coalesce_ms: u64,
    pub default_batch_window_ms: u64,
    pub max_batch_window_ms: u64,
    pub default_lease_ttl_secs: u64,
    pub max_lease_ttl_secs: u64,
    pub max_active_leases_per_peer: usize,
    pub max_active_streams_per_peer: usize,
    pub max_watched_actors: usize,
    pub max_watched_entities: usize,
    pub max_delta_events: usize,
    pub max_snapshot_page: usize,
    pub max_fetch_items: usize,
    pub max_reconcile_check_items: usize,
    #[serde(default = "default_max_batch_events")]
    pub max_batch_events: u64,
    #[serde(default = "default_max_batch_bytes")]
    pub max_batch_bytes: u64,
    #[serde(default = "default_max_inline_bytes")]
    pub max_inline_bytes: u64,
    #[serde(default = "default_max_nack_ranges")]
    pub max_nack_ranges: u64,
    #[serde(default = "default_max_relay_hops")]
    pub max_relay_hops: u64,
    #[serde(default = "default_credit_frames")]
    pub default_credit_frames: u64,
    #[serde(default = "default_credit_bytes")]
    pub default_credit_bytes: u64,
}

const fn default_max_batch_events() -> u64 {
    100
}
const fn default_max_batch_bytes() -> u64 {
    262_144
}
const fn default_max_inline_bytes() -> u64 {
    16_384
}
const fn default_max_nack_ranges() -> u64 {
    8
}
const fn default_max_relay_hops() -> u64 {
    3
}
const fn default_credit_frames() -> u64 {
    32
}
const fn default_credit_bytes() -> u64 {
    524_288
}

impl Default for SyncPolicy {
    fn default() -> Self {
        Self {
            full_sync_policy: FullSyncPolicy::Allowlist,
            event_retention_secs: DEFAULT_RETENTION_SECS,
            interactions_coalesce_ms: DEFAULT_INTERACTIONS_COALESCE_MS,
            default_batch_window_ms: 0,
            max_batch_window_ms: 10_000,
            default_lease_ttl_secs: 86_400,
            max_lease_ttl_secs: 604_800,
            max_active_leases_per_peer: 4,
            max_active_streams_per_peer: 2,
            max_watched_actors: 500,
            max_watched_entities: 1_000,
            max_delta_events: 200,
            max_snapshot_page: 100,
            max_fetch_items: 100,
            max_reconcile_check_items: 500,
            max_batch_events: default_max_batch_events(),
            max_batch_bytes: default_max_batch_bytes(),
            max_inline_bytes: default_max_inline_bytes(),
            max_nack_ranges: default_max_nack_ranges(),
            max_relay_hops: default_max_relay_hops(),
            default_credit_frames: default_credit_frames(),
            default_credit_bytes: default_credit_bytes(),
        }
    }
}

/// Endpoint paths advertised in [`SyncManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncEndpoints {
    pub leases: String,
    #[serde(default = "default_lease_ack_path")]
    pub lease_ack: String,
    pub delta: String,
    pub stream: String,
    #[serde(default = "default_session_path")]
    pub session: String,
    pub snapshot: String,
    pub reconcile_check: String,
    pub reconcile_buckets: String,
    pub reconcile_inventory: String,
    pub fetch: String,
}

fn default_lease_ack_path() -> String {
    format!("{API_PREFIX}/leases/{{lease_id}}/ack")
}

fn default_session_path() -> String {
    format!("{API_PREFIX}/session")
}

impl Default for SyncEndpoints {
    fn default() -> Self {
        Self {
            leases: format!("{API_PREFIX}/leases"),
            lease_ack: default_lease_ack_path(),
            delta: format!("{API_PREFIX}/delta"),
            stream: format!("{API_PREFIX}/stream"),
            session: default_session_path(),
            snapshot: format!("{API_PREFIX}/snapshot"),
            reconcile_check: format!("{API_PREFIX}/reconcile/check"),
            reconcile_buckets: format!("{API_PREFIX}/reconcile/buckets"),
            reconcile_inventory: format!("{API_PREFIX}/reconcile/inventory"),
            fetch: format!("{API_PREFIX}/fetch"),
        }
    }
}

/// Document returned by `GET /.well-known/nodus-sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncManifest {
    pub protocol: String,
    pub conformance: Vec<ConformanceLevel>,
    pub instance: String,
    pub origin_host: String,
    pub transports: TransportCaps,
    pub scopes: Vec<SyncScope>,
    pub policy: SyncPolicy,
    pub endpoints: SyncEndpoints,
    pub log_floor_seq: u64,
    pub log_head_seq: u64,
}

impl SyncManifest {
    /// Builds a standard Level 1 + Level 2 manifest for a Nodus instance.
    pub fn nodus_default(
        instance_url: impl Into<String>,
        origin_host: impl Into<String>,
        policy: SyncPolicy,
        alt_svc: Option<String>,
        log_floor_seq: u64,
        log_head_seq: u64,
    ) -> Self {
        Self {
            protocol: PROTOCOL_VERSION.to_owned(),
            conformance: vec![ConformanceLevel::Dedup, ConformanceLevel::Stream],
            instance: instance_url.into(),
            origin_host: origin_host.into(),
            transports: TransportCaps {
                http3: alt_svc.is_some(),
                alt_svc,
                ..TransportCaps::default()
            },
            scopes: SyncScope::ALL.to_vec(),
            policy,
            endpoints: SyncEndpoints::default(),
            log_floor_seq,
            log_head_seq,
        }
    }

    /// Returns whether this provider advertises Level 2 streaming leases.
    pub fn supports_stream(&self) -> bool {
        self.conformance.contains(&ConformanceLevel::Stream)
    }
}

/// Filter selection mode for a lease, snapshot, or reconciliation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterMode {
    /// Watch only the listed actor and entity URIs.
    #[default]
    Watch,
    /// Subscribe to all public records permitted by policy.
    InstancePublic,
}

const fn default_true() -> bool {
    true
}

/// Scope filter applied on both live fan-out and historical queries.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFilter {
    #[serde(default)]
    pub mode: FilterMode,
    #[serde(default)]
    pub actors: BTreeSet<String>,
    #[serde(default)]
    pub entities: BTreeSet<String>,
    #[serde(default = "default_true")]
    pub origin_only: bool,
    #[serde(default = "default_true")]
    pub include_replies: bool,
    #[serde(default = "default_true")]
    pub include_reblogs: bool,
    #[serde(default)]
    pub exclude_tags: BTreeSet<String>,
    #[serde(default)]
    pub allow_relay: bool,
    #[serde(default = "default_filter_max_relay_hops")]
    pub max_relay_hops: u64,
    #[serde(default)]
    pub relay_origins: BTreeSet<String>,
}

const fn default_filter_max_relay_hops() -> u64 {
    2
}

impl Default for SyncFilter {
    fn default() -> Self {
        Self {
            mode: FilterMode::Watch,
            actors: BTreeSet::new(),
            entities: BTreeSet::new(),
            origin_only: true,
            include_replies: true,
            include_reblogs: true,
            exclude_tags: BTreeSet::new(),
            allow_relay: false,
            max_relay_hops: default_filter_max_relay_hops(),
            relay_origins: BTreeSet::new(),
        }
    }
}

impl SyncFilter {
    /// Convenience constructor for an `instance_public` origin-only filter.
    pub fn instance_public_origin_only() -> Self {
        Self {
            mode: FilterMode::InstancePublic,
            origin_only: true,
            ..Self::default()
        }
    }

    /// Evaluates whether `event` matches this filter on `publisher_host`.
    pub fn matches_event(&self, event: &DeltaEvent, publisher_host: &str) -> bool {
        let is_origin = event.origin_host.eq_ignore_ascii_case(publisher_host);
        if self.origin_only && !is_origin {
            return false;
        }
        if !is_origin {
            if let Some(relay) = event.relay.as_ref() {
                if !self.allow_relay
                    || relay.hop_count >= self.max_relay_hops.min(relay.max_hops)
                    || Utc::now() > relay.expires_at
                {
                    return false;
                }
                if !self.relay_origins.is_empty()
                    && !self
                        .relay_origins
                        .iter()
                        .any(|origin| origin.eq_ignore_ascii_case(&event.origin_host))
                {
                    return false;
                }
            }
        }
        if !self.include_replies
            && event
                .payload
                .get("in_reply_to_uri")
                .is_some_and(|v| !v.is_null())
        {
            return false;
        }
        if !self.include_reblogs
            && event
                .payload
                .get("reblog_of_uri")
                .is_some_and(|v| !v.is_null())
        {
            return false;
        }
        if !self.exclude_tags.is_empty()
            && let Some(tags) = event.payload.get("tags").and_then(Value::as_array)
            && tags.iter().filter_map(Value::as_str).any(|tag| {
                self.exclude_tags
                    .iter()
                    .any(|excluded| excluded.eq_ignore_ascii_case(tag))
            })
        {
            return false;
        }
        match self.mode {
            FilterMode::InstancePublic => true,
            FilterMode::Watch => {
                self.entities.contains(&event.entity_uri)
                    || event
                        .actor_uri
                        .as_deref()
                        .is_some_and(|actor| self.actors.contains(actor))
            }
        }
    }
}

/// Requested starting cursor when creating a lease.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartFrom {
    #[default]
    Now,
    Snapshot,
    Seq(u64),
}

/// Request body for `POST /federation/sync/v1/leases`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateLeaseRequest {
    pub requested_scopes: Vec<SyncScope>,
    pub filter: SyncFilter,
    #[serde(default)]
    pub requested_ttl_secs: Option<u64>,
    #[serde(default)]
    pub batch_window_ms: Option<u64>,
    #[serde(default)]
    pub suppress_ap_push: bool,
    #[serde(default)]
    pub start_from: StartFrom,
    #[serde(default)]
    pub payload_tier: PayloadTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_inline_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_events_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_sec: Option<u64>,
}

/// Request body for `PATCH /federation/sync/v1/leases/{lease_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PatchLeaseRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_scopes: Option<Vec<SyncScope>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<SyncFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_window_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppress_ap_push: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_tier: Option<PayloadTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_inline_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_events_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_sec: Option<u64>,
}

/// Active lease representation returned by the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub lease_id: String,
    pub peer_domain: String,
    pub granted_scopes: Vec<SyncScope>,
    #[serde(default)]
    pub denied_scopes: Vec<SyncScope>,
    pub filter: SyncFilter,
    pub batch_window_ms: u64,
    pub suppress_ap_push: bool,
    #[serde(default)]
    pub payload_tier: PayloadTier,
    #[serde(default = "default_max_inline_bytes")]
    pub max_inline_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_events_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_sec: Option<u64>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub cursor_seq: u64,
}

/// Inclusive sequence range used in selective NACK recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqRange {
    pub from_seq: u64,
    pub to_seq: u64,
}

/// Deterministic contiguous ACK watermark with optional selective NACKs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckWindowRequest {
    pub lease_id: String,
    pub ack_through_seq: u64,
    #[serde(default)]
    pub nack_ranges: Vec<SeqRange>,
}

/// Response body for `POST /federation/sync/v1/leases/{lease_id}/ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckWindowResponse {
    pub lease_id: String,
    pub cursor_seq: u64,
    #[serde(default)]
    pub nack_batches: Vec<DeltaBatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<GapNotice>,
}

/// Receiver-advertised flow-control credits for one lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditGrant {
    pub lease_id: String,
    pub add_frames: u64,
    pub add_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rate_events_per_sec: Option<u64>,
}

/// Out-of-band reference for spilled or `ref_only` event payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadRef {
    pub entity_kind: EntityKind,
    pub entity_uri: String,
    pub version: u64,
    pub byte_size: u64,
    pub sha256: String,
}

/// Bounded loop-free forwarding metadata for non-origin relay hints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayMeta {
    pub hop_count: u64,
    pub max_hops: u64,
    pub expires_at: DateTime<Utc>,
    pub origin_seq: u64,
    #[serde(default)]
    pub via: Vec<String>,
    pub dedup_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_proof: Option<String>,
}

impl RelayMeta {
    /// Computes `SHA-256(origin_host || 0 || entity_kind || 0 || entity_uri || 0 || version)`.
    pub fn compute_dedup_hint(
        origin_host: &str,
        entity_kind: EntityKind,
        entity_uri: &str,
        version: u64,
    ) -> String {
        use sha2::{Digest as _, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(origin_host.to_ascii_lowercase().as_bytes());
        hasher.update([0]);
        hasher.update(entity_kind.as_str().as_bytes());
        hasher.update([0]);
        hasher.update(entity_uri.as_bytes());
        hasher.update([0]);
        hasher.update(version.to_be_bytes());
        let digest = hasher.finalize();
        let mut out = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

/// One ordered mutation event emitted by the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaEvent {
    pub seq: u64,
    pub occurred_at: DateTime<Utc>,
    pub scope: SyncScope,
    pub op: SyncOp,
    pub entity_kind: EntityKind,
    pub entity_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_uri: Option<String>,
    pub origin_host: String,
    pub version: u64,
    #[serde(default)]
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_ref: Option<PayloadRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

impl DeltaEvent {
    /// Deterministic replay key (`origin_host:entity_kind:entity_uri:version`).
    pub fn compute_idempotency_key(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.origin_host.to_ascii_lowercase(),
            self.entity_kind.as_str(),
            self.entity_uri,
            self.version
        )
    }
}

/// Live stream batch envelope with per-peer `prev_to_seq` continuity chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaBatch {
    pub lease_id: String,
    pub from_seq: u64,
    pub to_seq: u64,
    pub prev_to_seq: u64,
    #[serde(default)]
    pub coalesced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<CompressionCodec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_bytes: Option<u64>,
    pub events: Vec<DeltaEvent>,
}

/// Request body for `POST /federation/sync/v1/delta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaRequest {
    pub lease_id: String,
    pub after_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_to_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default = "default_true")]
    pub coalesce: bool,
}

/// Response body for `POST /federation/sync/v1/delta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaResponse {
    pub lease_id: String,
    pub after_seq: u64,
    pub next_after_seq: u64,
    pub head_seq: u64,
    pub has_more: bool,
    pub coalesced: bool,
    pub events: Vec<DeltaEvent>,
}

/// Request body for `POST /federation/sync/v1/snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRequest {
    pub lease_id: String,
    pub scope: SyncScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Response body for `POST /federation/sync/v1/snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotResponse {
    pub lease_id: String,
    pub scope: SyncScope,
    pub snapshot_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
    pub items: Vec<Value>,
}

/// One entity version check item for Level 1 `POST /reconcile/check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileCheckItem {
    pub entity_kind: EntityKind,
    pub entity_uri: String,
    pub version: u64,
}

/// Request body for `POST /federation/sync/v1/reconcile/check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileCheckRequest {
    pub items: Vec<ReconcileCheckItem>,
}

/// Response body for `POST /federation/sync/v1/reconcile/check`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReconcileCheckResponse {
    pub reconcile_seq: u64,
    pub unchanged: Vec<FetchItemRef>,
    pub changed: Vec<InventoryEntry>,
    pub deleted: Vec<FetchItemRef>,
    pub missing: Vec<FetchItemRef>,
}

/// Request body for `POST /federation/sync/v1/reconcile/buckets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileBucketsRequest {
    pub scope: SyncScope,
    pub filter: SyncFilter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_count: Option<u32>,
}

/// One bucket summary containing count and SHA-256 digest of `(uri, version)` pairs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketDigest {
    pub bucket: u32,
    pub count: u64,
    pub digest: String,
}

/// Response body for `POST /federation/sync/v1/reconcile/buckets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileBucketsResponse {
    pub scope: SyncScope,
    pub bucket_count: u32,
    pub reconcile_seq: u64,
    pub buckets: Vec<BucketDigest>,
}

/// Request body for `POST /federation/sync/v1/reconcile/inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileInventoryRequest {
    pub scope: SyncScope,
    pub filter: SyncFilter,
    pub bucket_count: u32,
    pub buckets: Vec<u32>,
}

/// Lightweight `(uri, version)` inventory entry returned by `reconcile/inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InventoryEntry {
    pub entity_kind: EntityKind,
    pub entity_uri: String,
    pub version: u64,
}

/// Response body for `POST /federation/sync/v1/reconcile/inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileInventoryResponse {
    pub scope: SyncScope,
    pub reconcile_seq: u64,
    pub entries: Vec<InventoryEntry>,
}

/// Entity reference for `fetch` or check/diff outputs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FetchItemRef {
    pub entity_kind: EntityKind,
    pub entity_uri: String,
}

/// Request body for `POST /federation/sync/v1/fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRequest {
    pub items: Vec<FetchItemRef>,
}

/// One hydrated public entity or tombstone returned by `POST /fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchEntity {
    pub entity_kind: EntityKind,
    pub entity_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_uri: Option<String>,
    pub origin_host: String,
    pub version: u64,
    pub tombstoned: bool,
    #[serde(default)]
    pub payload: Value,
}

/// Response body for `POST /federation/sync/v1/fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchResponse {
    pub reconcile_seq: u64,
    pub entities: Vec<FetchEntity>,
    #[serde(default)]
    pub missing: Vec<FetchItemRef>,
}

/// Recommended recovery action in `event: gap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapAction {
    PullDelta,
    Reconcile,
}

/// SSE/WS notice emitted when the provider dropped buffered events for a slow peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapNotice {
    pub missed_from_seq: u64,
    pub missed_to_seq: u64,
    pub action: GapAction,
    pub log_floor_seq: u64,
    pub head_seq: u64,
}

/// Periodic keep-alive frame enabling heartbeat drift detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatFrame {
    pub head_seq: u64,
    pub ts: DateTime<Utc>,
}

/// Client-to-server WebSocket / WebTransport control frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsClientMessage {
    Hello {
        encodings: Vec<CompressionCodec>,
        min_compress_bytes: usize,
    },
    AttachLease {
        lease_id: String,
        after_seq: u64,
        credit_frames: u64,
        credit_bytes: u64,
    },
    DetachLease {
        lease_id: String,
    },
    Credit {
        grant: CreditGrant,
    },
    AckWindow {
        ack: AckWindowRequest,
    },
    Ack {
        seq: u64,
    },
    Ping {
        ts: DateTime<Utc>,
    },
    PatchFilter {
        filter: SyncFilter,
    },
}

/// Server-to-client WebSocket / WebTransport frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerMessage {
    Welcome {
        encoding: CompressionCodec,
        min_compress_bytes: usize,
    },
    LeaseAttached {
        lease_id: String,
        cursor_seq: u64,
        head_seq: u64,
    },
    LeaseDetached {
        lease_id: String,
    },
    Batch {
        batch: DeltaBatch,
    },
    NackBatch {
        batch: DeltaBatch,
    },
    Paused {
        lease_id: String,
        head_seq: u64,
        reason: String,
    },
    Gap {
        notice: GapNotice,
    },
    Heartbeat {
        heartbeat: HeartbeatFrame,
    },
    Pong {
        ts: DateTime<Utc>,
    },
    Error {
        error: SyncErrorBody,
    },
}

/// Canonical NSP error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncErrorCode {
    InvalidRequest,
    InvalidRange,
    SignatureInvalid,
    ClockSkew,
    PeerSuspended,
    ScopeDenied,
    PolicyDenied,
    LeaseNotFound,
    LeaseLimitReached,
    StreamLimitReached,
    CursorExpired,
    LeaseExpired,
    UnsupportedVersion,
    LimitExceeded,
    RateLimited,
    PeerPaused,
    SyncUnavailable,
}

/// Standard JSON error envelope returned for non-2xx NSP responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncErrorBody {
    pub error: String,
    pub code: SyncErrorCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_floor_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_head_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<String>,
}

impl SyncErrorBody {
    /// Creates a minimal error body.
    pub fn new(code: SyncErrorCode, error: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            code,
            retry_after_secs: None,
            log_floor_seq: None,
            log_head_seq: None,
            recovery: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn manifest_round_trips_and_defaults_full_sync_to_allowlist() {
        let manifest = SyncManifest::nodus_default(
            "https://nodus.example",
            "nodus.example",
            SyncPolicy::default(),
            Some("h3=\":443\"; ma=86400".to_owned()),
            10,
            42,
        );
        assert_eq!(manifest.protocol, PROTOCOL_VERSION);
        assert_eq!(manifest.policy.full_sync_policy, FullSyncPolicy::Allowlist);
        assert_eq!(manifest.policy.event_retention_secs, DEFAULT_RETENTION_SECS);
        assert!(manifest.supports_stream());

        let encoded = serde_json::to_string(&manifest).expect("serialize");
        let decoded: SyncManifest = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, manifest);
    }

    #[test]
    fn filter_respects_origin_only_and_watch_lists() {
        let event = DeltaEvent {
            seq: 5,
            occurred_at: Utc::now(),
            scope: SyncScope::Statuses,
            op: SyncOp::Upsert,
            entity_kind: EntityKind::Status,
            entity_uri: "https://a.example/statuses/1".to_owned(),
            actor_uri: Some("https://a.example/users/alice".to_owned()),
            origin_host: "a.example".to_owned(),
            version: 1,
            payload: json!({"tags": ["rust"]}),
            payload_ref: None,
            relay: None,
            idempotency_key: None,
        };

        let public_origin = SyncFilter::instance_public_origin_only();
        assert!(public_origin.matches_event(&event, "a.example"));
        assert!(!public_origin.matches_event(&event, "b.example"));

        let relay = SyncFilter {
            origin_only: false,
            ..SyncFilter::instance_public_origin_only()
        };
        assert!(relay.matches_event(&event, "b.example"));

        let mut watch = SyncFilter::default();
        assert!(!watch.matches_event(&event, "a.example"));
        watch
            .actors
            .insert("https://a.example/users/alice".to_owned());
        assert!(watch.matches_event(&event, "a.example"));

        watch.exclude_tags.insert("RUST".to_owned());
        assert!(!watch.matches_event(&event, "a.example"));
    }

    #[test]
    fn scope_and_op_string_conversions_round_trip() {
        for scope in SyncScope::ALL {
            assert_eq!(SyncScope::parse_str(scope.as_str()), Some(*scope));
        }
        for op in [
            SyncOp::Upsert,
            SyncOp::Delete,
            SyncOp::Tombstone,
            SyncOp::Counters,
        ] {
            assert_eq!(SyncOp::parse_str(op.as_str()), Some(op));
        }
        assert!(SyncOp::Delete.is_removal());
        assert!(SyncOp::Tombstone.is_removal());
        assert!(!SyncOp::Upsert.is_removal());
    }
}
