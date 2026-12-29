# Nodus Sync Protocol v1 (`nodus.sync.v1`)

> **Status:** Draft specification for review (not yet implemented)
> **Version:** `1` (`nodus.sync.v1`)
> **Media type:** `application/vnd.nodus.sync.v1+json` (`application/json` accepted)
> **Version header:** `X-Nodus-Sync-Version: 1`

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

---

## 1. Purpose, Design Goals & ActivityPub Coexistence

ActivityPub excels at decentralized push delivery between servers that already share follow relationships, but leaves major gaps for interactive federation:

- Rich actor metadata (`roles`, `avatar_decorations`, `is_cat`, `online_status`, blurhashes, collection visibility flags) is omitted or fragmented across vendor extensions.
- Edits, deletions, and moderation revocations never reach servers that cached an **unfollowed** account or remote live timeline.
- Missing conversation replies, reactions, or dropped deliveries have no causal ordering, no replay cursor, and no deterministic gap-recovery mechanism.
- Bootstrapping a full mirror or warm replica between two consenting instances requires ad-hoc scraping instead of a resumable, consistent snapshot.

**Nodus Sync Protocol v1 (`nodus.sync.v1`, NSP)** layers a formal, interactive, lease-based delta synchronization protocol **directly on top of ActivityPub**:

1. **Single identity space:** Canonical entity URIs remain ActivityPub HTTPS URIs (e.g. `https://a.example/users/alice`, `https://a.example/statuses/01j...`). NSP **MUST NOT** mint parallel identifiers.
2. **Graceful fallback:** Non-NSP peers continue using standard ActivityPub (`WebFinger`, `NodeInfo`, `inbox`/`sharedInbox`, `outbox`) untouched.
3. **Interactive, scoped & multiplexed:** A subscriber negotiates *only* the scopes and filters it needs (from a single watched post to full `instance_public` Nodus-to-Nodus sync). By default (`batch_window_ms: 0`), the publisher **serializes each event once** and multiplexes it live over **HTTP/3 (QUIC)** to all matching subscribers, while globally coalescing high-churn `interactions` and historical catch-up ranges.
4. **Eventless dedup coordination & deterministic gap recovery:** NSP defines two conformance levels: **Level 1 (`dedup`)** requires **no event log and no lease**—peers coordinate purely via version-vector checks (`reconcile/check`) and bucket/inventory SHA-256 diffs (`reconcile/buckets` → `reconcile/inventory` → `fetch`), never refetching unchanged posts. **Level 2 (`stream`)** adds the 7-day monotonic event log, leases, and live HTTP/3 SSE/WS fan-out with O(1) `prev_to_seq` gap recovery.
5. **Privacy-by-construction:** NSP **MUST** enforce strict visibility, opt-out, suspension, and anti-amplification invariants on the publisher side.
6. **Versioning:** Within major version `1`, fields and scopes **MAY** be added compatibly; subscribers **MUST** ignore unknown fields and unknown scopes. Breaking changes to envelopes, cursor semantics, or auth **MUST** bump the major version (`/federation/sync/v2/...`, `nodus.sync.v2`).

---

## 2. Discovery

### 2.1 Well-Known Manifest (`GET /.well-known/nodus-sync`)

A publisher **MUST** expose an unauthenticated discovery document at `GET /.well-known/nodus-sync`:

```json
{
  "protocol": "nodus.sync.v1",
  "versions": [1],
  "conformance_levels": [
    "dedup",
    "stream"
  ],
  "instance_actor": "https://a.example/actor",
  "endpoints": {
    "leases": "https://a.example/federation/sync/v1/leases",
    "delta": "https://a.example/federation/sync/v1/delta",
    "stream": "https://a.example/federation/sync/v1/stream",
    "snapshot": "https://a.example/federation/sync/v1/snapshot",
    "reconcile_check": "https://a.example/federation/sync/v1/reconcile/check",
    "reconcile_buckets": "https://a.example/federation/sync/v1/reconcile/buckets",
    "reconcile_inventory": "https://a.example/federation/sync/v1/reconcile/inventory",
    "fetch": "https://a.example/federation/sync/v1/fetch"
  },
  "http_versions": [
    "h3",
    "h2",
    "http/1.1"
  ],
  "transports": [
    "sse",
    "websocket"
  ],
  "auth": [
    "http-signatures-draft-cavage",
    "http-signatures-rfc9421"
  ],
  "scopes_supported": [
    "profiles",
    "statuses",
    "deletes",
    "interactions",
    "threads",
    "graphs",
    "emojis",
    "groups",
    "libraries",
    "public_timeline"
  ],
  "filter_modes_supported": [
    "actors",
    "uris",
    "instance_public"
  ],
  "policy": {
    "default_lease_ttl_secs": 86400,
    "max_lease_ttl_secs": 604800,
    "default_batch_window_ms": 0,
    "min_batch_window_ms": 0,
    "max_batch_window_ms": 30000,
    "interactions_coalesce_ms": 3000,
    "max_batch_events": 200,
    "max_fetch_uris": 200,
    "event_retention_secs": 604800,
    "max_active_leases_per_peer": 8,
    "max_active_streams_per_peer": 2,
    "max_watched_actors_per_lease": 500,
    "max_watched_uris_per_lease": 500,
    "poll_min_interval_secs": 10,
    "supports_gap_recovery": true,
    "supports_dedup_reconcile": true,
    "supports_ap_suppression": true,
    "full_sync_policy": "allowlist"
  }
}
```

- All endpoint URLs **MUST** be absolute `https://` URLs sharing the publisher's origin (except in explicit private/lab dev modes).
- **Conformance levels:**
  - `"dedup"` *(Level 1 — stateless, zero event log)*: supports `reconcile/check`, `reconcile/buckets`, `reconcile/inventory`, and `fetch` with **no lease or event log required** (`event_retention_secs` may be `0`; `leases`/`delta`/`stream` may be omitted).
  - `"stream"` *(Level 2 — full)*: adds `leases`, `delta`, `stream`, `snapshot`, and the 7-day retained event log on top of Level 1.
- **`full_sync_policy`** (what controls whether another server may request *everything* public on your instance, as opposed to only specific actors or posts it already interacts with):
  - `"allowlist"` *(default)* — only admin-approved peer domains may use `filter.mode == "instance_public"` or `public_timeline`.
  - `"open"` — any verified Nodus peer may full-sync `origin_only: true` public data.
  - `"disabled"` — full-instance sync is turned off; only explicit `actors` / `uris` subscriptions are allowed.

### 2.2 NodeInfo Advertisement

Publishers **SHOULD** also advertise NSP discovery in `NodeInfo` (`GET /nodeinfo/2.0` or `2.1`) under `metadata.nodus.sync`:

```json
{
  "metadata": {
    "nodus": {
      "sync": {
        "protocol": "nodus.sync.v1",
        "manifest": "https://a.example/.well-known/nodus-sync"
      }
    }
  }
}
```

---

## 3. Authentication, Replay Protection & Mandatory Privacy Invariants

### 3.1 Request Authentication

Every endpoint **except** `GET /.well-known/nodus-sync` **MUST** be authenticated via HTTP Signatures from the subscriber's **instance actor** (typically `https://peer.example/actor`, `type: "Application"` or `"Service"`):

- **Signed headers (draft-cavage):** `(request-target)`, `host`, `date`, and `digest` (`SHA-256=<base64>`) on every request carrying a body (`POST`, `PATCH`).
- **Signed components (RFC 9421):** `@method`, `@authority`, `@request-target`, and `content-digest` (`sha-256=:<base64>:`) on requests with a body.
- **Origin binding:** The publisher **MUST** fetch (or read from verified cache) the signing actor document matching `keyId` (stripping `#fragment`), verify `actor.id` shares origin with `keyId`, and bind the lease's `peer_domain` to that verified host.
- **Clock skew & replay protection:**
  - `date` (or `(created)`) **MUST** be within `±300s` of publisher wall time (`401 Unauthorized` otherwise).
  - If `(expires)` is present, it **MUST NOT** be in the past.
  - Subscribers **SHOULD** send a unique `X-Nodus-Request-Id` (UUID/ULID); publishers **MAY** reject duplicates inside the skew window on mutating endpoints (`POST`, `PATCH`, `DELETE`).
- **Lease ownership:** Every request referencing `lease_id` **MUST** be signed by the same `peer_domain` that created it (`404 Not Found` or `403 Forbidden` otherwise).

### 3.2 Mandatory Publisher Privacy & Safety Invariants

A publisher **MUST** enforce every invariant below across **all** endpoints (`delta`, `stream`, `snapshot`, `reconcile/*`, `fetch`):

1. **Private content exclusion:** **MUST NOT** emit `direct`, `followers`-only, or `localOnly` statuses, private libraries, private groups, or unpublished drafts.
2. **Account-level opt-outs:** **MUST** honor:
   - `followers_visibility` / `following_visibility` (never emit hidden graph edges or reconstruct them from inverted edges).
   - `noindex` / `require_signin_to_view_contents` (exclude from `instance_public` / `public_timeline` unless explicitly permitted by instance policy and peer consent).
3. **Moderation & revocation:** When an object is deleted, soft-deleted, quarantined, made non-public, or its author is suspended/silenced, the publisher **MUST** emit a `delete`, `tombstone`, or `visibility_revoked` delta (with incremented `version`) rather than content.
4. **Domain blocks & pauses:**
   - Suspending a peer **MUST** immediately revoke all of its leases (`403 Forbidden` on subsequent calls, `event: lease_revoked` on open streams).
   - Pausing a peer **MUST** return `503 Service Unavailable` with `Retry-After` and pause stream delivery until lifted.
5. **No re-federation amplification:** Under `instance_public`, `origin_only: true` is **REQUIRED** by default so Peer B receives only entities *authored on* Peer A, preventing cyclic echo loops across peering meshes. See §8.

---

## 4. Scopes & Filter Model

### 4.1 Scope Catalog

| Scope | Entities / Operations | Notes |
| --- | --- | --- |
| `profiles` | Actor profile upserts (`display_name`, `note`, `avatar`, `header`, `avatar_blurhash`, `banner_blurhash`, `roles`, `avatar_decorations`, `is_cat`, `online_status`, `birthday`, `location`, `fields`, `emojis`, `followers_visibility`, `following_visibility`, `statuses_count`, `followers_count`, `following_count`). | Carries the rich metadata standard ActivityPub omits. |
| `statuses` | Public and unlisted status creates & edits (`content`, `content_html`, `content_source`, `content_format`, `spoiler_text`, `sensitive`, `media_attachments[]` with per-item `sensitive`, `blurhash`, `width`, `height`, `quote_uri`, `poll`, `place`, `event`, `pinned_at`). | Always preserves per-attachment sensitivity. |
| `deletes` | Authoritative `delete`, `tombstone`, and `visibility_revoked` events for entities matching the lease filter. | **Explicitly covers unfollowed accounts** cached by the subscriber. |
| `interactions` | Aggregated `favourites_count`, `reblogs_count`, `replies_count`, reaction totals, and referenced custom emoji URLs. | High-churn; publishers **MAY** coalesce updates per status inside a short window. |
| `threads` | Conversation root/parent/reply membership updates (`in_reply_to_uri`, `thread_root_uri`, reply additions/removals). | Enables single-request thread sync without crawling. |
| `graphs` | Public follower, following, and boost edges (`follow`, `unfollow`, `boost`, `unboost`). | Strictly gated by each account's `followers_visibility` / `following_visibility`. |
| `emojis` | Instance custom emoji catalogue (`shortcode`, `url`, `static_url`, `category`, `visible_in_picker`). | Synced before `profiles`/`statuses` during full-sync bootstrap. |
| `groups` | Public feed-group definitions and public membership/role metadata. | Never includes invite-only or private group messages. |
| `libraries` | Public and unlisted-by-request library metadata and ordered status URI items. | Private libraries are never emitted. |
| `public_timeline` | Instance-wide public timeline events (`public` visibility, non-`localOnly`, respecting `noindex`). | Controlled by `full_sync_policy`. |

**Recommended default grant policy** for unknown verified Nodus peers:
- Auto-grant: `profiles`, `statuses`, `deletes`, `interactions`, `threads`, `emojis`.
- Policy / opt-in: `graphs`, `groups`, `libraries`, `public_timeline` (and `filter.mode == "instance_public"`).

### 4.2 Filter Modes

A lease specifies exactly one `filter` object:

```json
// 1. Explicit actors (followed or recently browsed remote accounts)
{ "mode": "actors", "actors": ["https://a.example/users/alice", "https://a.example/users/bob"] }

// 2. Explicit status/thread URIs (open threads or cached unfollowed posts)
{ "mode": "uris", "uris": ["https://a.example/statuses/01j..."] }

// 3. Instance-wide public sync (Nodus-to-Nodus full sync / live public feed)
{ "mode": "instance_public", "origin_only": true }
```

- Publishers **MAY** accept `filter.mode == "instance_public"` with `"origin_only": false` (a relay-style mirror of cached remote objects as well) **only** under an explicit admin peer allowlist, and **MUST** tag every emitted event with `origin_host` so the subscriber can suppress echoes.

---

## 5. Authoritative Monotonic Event Log, Windowed Batching & Cursors

The publisher maintains an append-only event log backed by a strictly increasing integer sequence `seq: u64` (starting at `1`; `0` means "before the beginning / no event applied"). Event logs are retained for **7 days (`604800s`)**; older gaps fall back to two-phase dedup reconciliation (§6.8).

### 5.1 Canonical `DeltaEvent` Envelope

```json
{
  "seq": 10482,
  "occurred_at": "2026-12-29T20:45:12.341Z",
  "scope": "statuses",
  "op": "upsert",
  "entity_kind": "status",
  "entity_uri": "https://a.example/statuses/01jxyz...",
  "actor_uri": "https://a.example/users/alice",
  "origin_host": "a.example",
  "version": 3,
  "payload": {
    "id": "01jxyz...",
    "created_at": "2026-12-29T20:40:00Z",
    "edited_at": "2026-12-29T20:45:12Z",
    "visibility": "public",
    "sensitive": false,
    "spoiler_text": "",
    "content_format": "mfm",
    "content_source": "Hello :cat:",
    "content_html": "<p>Hello :cat:</p>",
    "media_attachments": [
      {
        "uri": "https://a.example/media/01jabc",
        "kind": "image",
        "url": "https://a.example/media/01jabc/compressed",
        "preview_url": "https://a.example/media/01jabc/preview",
        "blurhash": "LEHV6nWB2yk8pyo0adR*.7kCMdnj",
        "width": 1078,
        "height": 1500,
        "sensitive": true,
        "description": "Alt text"
      }
    ]
  }
}
```

Valid `op` values:
- `"upsert"` — create or replace entity state at `version`.
- `"delete"` — entity was deleted by its author or admin (`payload` is `null` or `{ "reason": "author_delete" | "admin_delete" }`).
- `"tombstone"` — entity is permanently gone (`410` equivalent).
- `"visibility_revoked"` — entity stopped being visible under this lease's privacy rules (e.g. switched to `followers`-only, quarantined, or `noindex`); subscriber **MUST** remove it from public views just like a delete.
- `"edge_add"` / `"edge_remove"` — used for `graphs` and `threads` membership deltas (`payload` identifies `{ "source_uri", "target_uri", "kind" }`).

### 5.2 Serialize-Once Multiplexed Fan-Out, Global `interactions` Grouping & Catch-Up Coalescing

By default (**`batch_window_ms: 0`**), the publisher streams events **immediately with zero per-peer payload buffering or re-serialization**:

1. **Topic-indexed multiplex fan-out (default):**
   - Each committed `DeltaEvent` is serialized to JSON **once** (`Arc<Bytes>`).
   - An in-memory subscription index maps `(topic)` (`actor_uri`, `entity_uri`, `instance_public`) directly to the set of currently listening peer streams whose granted scopes match the event.
   - Each matching stream wraps the shared pre-serialized bytes inside its own tiny causal envelope (~60 bytes carrying `lease_id`, `prev_to_seq`, `from_seq`, `to_seq`) — **O(1) serialization cost regardless of how many peers are connected**.
   - Subscribers decide independently how to batch or cache their own local DB writes.
2. **Global `interactions` grouping (`interactions_coalesce_ms`, default `3000ms`):**
   - Because every reaction, like, boost, or reply-count update on a given status targets the **exact same set of subscribers**, the publisher coalesces `interactions` **globally once** before appending to `sync_event`.
   - At most once per `interactions_coalesce_ms` per dirty status, the publisher emits one consolidated `interactions` snapshot `DeltaEvent`, serializes it once, and multiplexes it to every matching subscriber (**O(dirty statuses)**, independent of peer count).
3. **Catch-up coalescing & optional per-lease windowing:**
   - On `POST /delta` (reconnect / gap recovery), `coalesce: true` (default) collapses historical ranges `(after_seq, up_to_seq]` so reconnecting peers receive only the final state per entity (latest `upsert` `version`, or `delete`/`tombstone`/`visibility_revoked` winning over earlier `upsert`s, and final edge state).
   - Peers that explicitly prefer fewer wakeups **MAY** request `batch_window_ms > 0` (`1..=max_batch_window_ms`) on their lease to receive grouped `DeltaBatch` frames.

Every live push and `POST /delta` response uses the same `DeltaBatch` envelope with **per-peer `prev_to_seq` causal chaining**:

```json
{
  "lease_id": "01jlease...",
  "batch_id": "01jbatch...",
  "prev_to_seq": 10475,
  "from_seq": 10482,
  "to_seq": 10482,
  "window_ms": 0,
  "coalesced_count": 1,
  "events": [ /* 1 event for instant fan-out, or coalesced events for catch-up / windowed leases */ ]
}
```

- `prev_to_seq` is the `to_seq` of the immediately preceding batch/event matching this lease's scopes and filter (or `0` when none precedes it in the retained 7-day log or after a filter-expansion reset).
- A subscriber maintaining `last_applied_seq` detects skipped batches in **O(1)**:
  - `batch.prev_to_seq == last_applied_seq` → **contiguous**; apply events in order and set `last_applied_seq = batch.to_seq`.
  - `batch.prev_to_seq > last_applied_seq` → **skipped delta/batch detected**; buffer `batch` and call `POST /delta { after_seq: last_applied_seq, up_to_seq: batch.prev_to_seq }` (see §7).
  - `batch.to_seq <= last_applied_seq` → **duplicate / already applied**; ignore safely.

### 5.3 Per-Entity `version` & Idempotency

- Every mutable entity carries a monotonically increasing `version: u64` scoped to `(entity_kind, entity_uri)`.
- Subscribers **MUST** persist `(entity_kind, entity_uri) -> last_version`.
- An `"upsert"` with `event.version <= local_version` **MUST** be ignored (prevents stale replays from overwriting newer state).
- A `"delete"`, `"tombstone"`, or `"visibility_revoked"` with `event.version >= local_version` **MUST** be applied and **MUST** record a local tombstone version so a delayed older `"upsert"` cannot resurrect a deleted post.

### 5.4 ActivityPub ↔ NSP Deduplication & Push Suppression

Because an NSP peer may also share ActivityPub follow relationships with the publisher, both transports **MUST** coordinate to prevent duplicate deliveries, spurious edit histories, and double fan-out:

1. **Publisher-side outbound AP suppression (`suppress_ap_push`):**
   - On `POST /leases`, a subscriber **MAY** request `"suppress_ap_push": true` (default `true` when `statuses` and `deletes` are both granted).
   - While that lease is active and un-expired, the publisher **MAY** skip redundant outbound ActivityPub inbox pushes (`Create`, `Update`, `Delete`, `Like`/`EmojiReact`, `Announce`) to `peer_domain` for public/unlisted entities already covered by the lease's granted scopes and filter.
   - Activities **outside** NSP public scopes (`Follow`, `Accept`, `Reject`, `Block`, `Flag`, `Move`, and `direct` or `followers`-only posts) **MUST** continue to be delivered via ActivityPub.
   - Immediately upon lease expiry or revocation, outbound ActivityPub delivery **MUST** resume automatically.
2. **Subscriber-side idempotent deduplication (transition, relay, or `suppress_ap_push: false`):**
   - Publishers **SHOULD** include `"_nodus_sync_version": <u64>` on outbound ActivityPub `Note`/`Person` objects so subscribers can compare versions identically across both transports.
   - Both ActivityPub and NSP resolve to the same canonical `entity_uri` and deterministic local ID. An upsert on either transport with `version <= local_version` (or an identical content/metadata digest when no version is present) **MUST** be a no-op—no duplicate edit history, notifications, or home timeline fan-out.
   - If an ActivityPub delivery arrives *before* the corresponding NSP event, the NSP event **MUST** enrich the existing row in place (adding `roles`, `avatar_decorations`, per-attachment `sensitive`, `blurhash`, `content_source`) without duplicating the post or re-fanning out.
   - Deletions/tombstones on either transport are idempotent and advance/record the local tombstone version so a late older upsert arriving over the other transport cannot resurrect the deleted entity.

---

## 6. Endpoint Reference

All request/response bodies use `Content-Type: application/vnd.nodus.sync.v1+json` (or `application/json`).

### 6.1 `POST /federation/sync/v1/leases` — Negotiate Lease

Creates a scoped sync lease.

**Request:**
```json
{
  "requested_scopes": ["profiles", "statuses", "deletes", "interactions", "threads"],
  "filter": {
    "mode": "actors",
    "actors": ["https://a.example/users/alice"]
  },
  "requested_ttl_secs": 86400,
  "batch_window_ms": 0,
  "suppress_ap_push": true,
  "start_from": "head"
}
```
(`start_from`: `"head"` starts tailing from current `log_head_seq`; `"snapshot"` signals the subscriber intends to run `POST /snapshot` first; or `{ "seq": 10000 }` requests resuming from a prior cursor if still `>= log_floor_seq`.)

**Response (`201 Created`):**
```json
{
  "lease_id": "01jlease...",
  "peer_domain": "b.example",
  "granted_scopes": ["profiles", "statuses", "deletes", "interactions", "threads"],
  "denied_scopes": {},
  "filter": {
    "mode": "actors",
    "actors": ["https://a.example/users/alice"]
  },
  "batch_window_ms": 0,
  "ap_push_suppressed": true,
  "cursor_seq": 10482,
  "log_floor_seq": 4000,
  "log_head_seq": 10482,
  "expires_at": "2026-12-30T20:45:00Z",
  "poll_min_interval_secs": 10,
  "stream_url": "https://a.example/federation/sync/v1/stream?lease_id=01jlease..."
}
```
- `denied_scopes` maps any ungranted scope name to a machine-readable reason (`"policy_denied"`, `"unsupported"`, `"requires_approval"`).
- Partial grants are valid: the subscriber **MUST** inspect `granted_scopes` and fall back to ActivityPub for denied scopes.

### 6.2 `GET /federation/sync/v1/leases/{lease_id}` — Inspect Lease

Returns the lease object plus current `log_floor_seq` and `log_head_seq` (`200 OK`), or `404`/`410` if expired/revoked.

### 6.3 `PATCH /federation/sync/v1/leases/{lease_id}` — Renew / Modify Lease

Updates TTL, adds/removes watched `actors` or `uris`, or renegotiates scopes without dropping the lease.

**Request:**
```json
{
  "requested_ttl_secs": 86400,
  "add_actors": ["https://a.example/users/carol"],
  "remove_actors": ["https://a.example/users/bob"],
  "add_scopes": ["graphs"],
  "remove_scopes": []
}
```

**Response (`200 OK`):** Returns the updated lease plus:
- `filter_expanded: true|false`
- `reset_cursor_seq` (present when `filter_expanded` is `true` so the subscriber knows to snapshot newly added actors/scopes anchored at `reset_cursor_seq` before advancing).
- Active streams on this lease receive an `event: lease_updated` frame.

### 6.4 `DELETE /federation/sync/v1/leases/{lease_id}` — Revoke Lease

Terminates the lease and closes any active streams (`204 No Content`). Idempotent (`204` or `404`).

### 6.5 `POST /federation/sync/v1/delta` — Coalesced Delta Pull & Skipped-Batch Catch-Up

Fetches a bounded, coalesced page of matching events in `(after_seq, up_to_seq]` (or `(after_seq, log_head_seq]` when `up_to_seq` is omitted).

**Request:**
```json
{
  "lease_id": "01jlease...",
  "after_seq": 10475,
  "up_to_seq": 10520,
  "limit": 200,
  "coalesce": true
}
```

**Response (`200 OK`):**
```json
{
  "lease_id": "01jlease...",
  "after_seq": 10475,
  "next_after_seq": 10520,
  "log_floor_seq": 4000,
  "log_head_seq": 10550,
  "coalesced_count": 47,
  "has_more": false,
  "events": [ /* coalesced DeltaEvents ordered ascending by seq */ ]
}
```

**Expired cursor (`410 Gone`):**
When `after_seq > 0 && after_seq < log_floor_seq` (older than the 7-day retained log):
```json
{
  "error": "Requested cursor predates the 7-day retained event log.",
  "code": "cursor_expired",
  "log_floor_seq": 4000,
  "log_head_seq": 10550,
  "recovery": "reconcile"
}
```
Subscribers **SHOULD** respond by running two-phase dedup reconciliation (§6.8) instead of refetching unchanged posts.

### 6.6 Transport & `GET /federation/sync/v1/stream` — Live Delta Subscription

#### Transport Layer
- **Primary target (`MUST` support fallback): HTTP/3 (QUIC) with automatic HTTP/2 & HTTP/1.1 fallback** — NSP primarily targets **HTTPS over HTTP/3 (QUIC)** (negotiated natively via TLS 1.3 ALPN + `Alt-Svc`, supported out of the box by Caddy and modern reverse proxies). HTTP/3 delivers zero TCP head-of-line blocking, 0-RTT/1-RTT reconnects, and true stream multiplexing over one connection while staying 100% compatible with HTTP Signatures and standard web infrastructure. The baseline streaming framing is **SSE (`text/event-stream`)** with `Last-Event-ID` resume.
- **Optional extension (`MAY`): WebSocket Upgrade** — Publishers advertising `"websocket"` in `manifest.transports` **MAY** accept WebSocket upgrades on `GET /federation/sync/v1/stream` (RFC 9220 Extended `CONNECT` over HTTP/3 QUIC, RFC 8441 Extended `CONNECT` over HTTP/2, or HTTP/1.1 `Upgrade: websocket`). WebSocket carries the same JSON frames (`ready`, `batch`, `heartbeat`, `gap`, `lease_updated`, `lease_revoked`) plus client-to-server control messages (`ack { seq }`, `pull_range { after_seq, up_to_seq }`, `update_window { batch_window_ms }`) without extra HTTP requests.

#### SSE Stream Contract
- **Query parameters:** `lease_id` (required), `after_seq` (optional).
- **Header:** `Last-Event-ID: <to_seq>` (if present, **MUST** take precedence over query `after_seq`).
- **Catch-up then tail:** The publisher replays retained matching events from `after_seq` up to `log_head_seq` (coalesced into `batch` frames) before switching atomically to live windowed tailing.
- If `after_seq > 0 && after_seq < log_floor_seq`, the publisher **MUST** emit `event: gap` with `action: "reconcile"` (or return `410 Gone` before headers flush).

**Stream frame types:**

| Event | `id` | `data` JSON |
| --- | --- | --- |
| `ready` | — | `{ "lease_id", "resumed_from_seq", "log_floor_seq", "head_seq", "batch_window_ms", "expires_at" }` |
| `batch` | `<to_seq>` | Full `DeltaBatch` JSON object (§5.2) |
| `heartbeat` | — | `{ "head_seq", "log_floor_seq", "expires_at", "server_time" }` (every 15–30s) |
| `gap` | — | `{ "expected_after_seq", "available_from_seq", "head_seq", "action": "pull_delta" \| "reconcile", "reason": "buffer_overflow" \| "cursor_expired" }` |
| `lease_updated` | — | `{ "lease_id", "granted_scopes", "batch_window_ms", "filter_expanded", "reset_cursor_seq" }` |
| `lease_revoked` | — | `{ "lease_id", "reason": "expired" \| "admin_revoked" \| "peer_suspended" }` |

### 6.7 `POST /federation/sync/v1/snapshot` — Cold-Start Bootstrap Snapshot

Returns paginated canonical state consistent as of a single `snapshot_seq`. Used **only** for brand-new cold-start bootstrap (when the subscriber has no cached local state yet). Expired cursors and periodic audits use dedup reconciliation (§6.8) to avoid refetching unchanged entities.

**Request:**
```json
{
  "lease_id": "01jlease...",
  "scopes": ["profiles", "statuses"],
  "actors": ["https://a.example/users/alice"],
  "snapshot_seq": null,
  "cursor": null,
  "limit": 100
}
```

**Response (`200 OK`):**
```json
{
  "lease_id": "01jlease...",
  "snapshot_seq": 10510,
  "scope": "statuses",
  "next_cursor": "opaque-keyset-token-or-null",
  "has_more": true,
  "items": [
    {
      "entity_kind": "status",
      "entity_uri": "https://a.example/statuses/01jxyz...",
      "actor_uri": "https://a.example/users/alice",
      "version": 3,
      "state": "live",
      "payload": { /* canonical payload */ }
    }
  ]
}
```
- **Consistency rule:** On page 1 (`snapshot_seq: null`), the publisher picks `snapshot_seq = current log_head_seq` and returns it. The subscriber **MUST** echo that `snapshot_seq` on subsequent pages, apply items idempotently (`version > local_version`), and once all pages finish, replay `POST /delta { after_seq: snapshot_seq }` to catch mutations that occurred during bootstrap.

### 6.8 Dedup Coordination — Eventless & Expired-Cursor Catch-Up

Dedup coordination works **both with and without an event log or lease**:
- **Eventless (`Level 1: dedup`):** Omit `lease_id` and pass `{ "scopes": [...], "filter": { ... } }` directly on the HTTP-signed request. `reconcile_seq` is `null`, and `coordinated_at` (RFC 3339) records the coordination timestamp. Great for lightweight servers, unfollowed profile/thread refreshes, or zero-log instances.
- **Expired cursor (`Level 2: stream`):** Pass `lease_id` after `410 cursor_expired` (or periodic audit). Publisher returns `reconcile_seq` so the subscriber can seamlessly resume `POST /delta { after_seq: reconcile_seq }` afterward.

#### Single-Round-Trip Version Check — `POST /federation/sync/v1/reconcile/check`
Best for small known URI sets (e.g. an opened profile page, feed slice, or thread): the subscriber sends its cached `(entity_uri, version)` pairs and gets back **only** what changed, was deleted, or is unknown—zero unchanged payloads transferred:

```json
// Request
{
  "lease_id": null,
  "scope": "statuses",
  "include_payloads": true,
  "known": [
    { "entity_uri": "https://a.example/statuses/01j1...", "version": 1 },
    { "entity_uri": "https://a.example/statuses/01j2...", "version": 3 }
  ]
}

// Response (200 OK)
{
  "coordinated_at": "2026-12-29T21:00:00Z",
  "reconcile_seq": null,
  "unchanged_count": 1,
  "updated": [
    {
      "entity_uri": "https://a.example/statuses/01j1...",
      "version": 2,
      "payload": { /* omitted when include_payloads=false */ }
    }
  ],
  "deleted": ["https://a.example/statuses/01j2..."],
  "unknown": []
}
```
Bounded by `max_fetch_uris` (default `200` URIs per request).

#### Phase 1 — `POST /federation/sync/v1/reconcile/buckets`
For larger windows or full-instance eventless catch-up, the publisher partitions eligible entities into coarse buckets (e.g. `(scope, time_bucket)` like `2026-12` / `2026-12-29`, or `(scope, actor_uri)` for `actors` filters) and returns SHA-256 digests of sorted `"{entity_uri}\t{version}\n"` lines:

```json
// Request (supply lease_id OR scopes + filter)
{
  "lease_id": null,
  "scopes": ["profiles", "statuses", "deletes"],
  "filter": { "mode": "actors", "actors": ["https://a.example/users/alice"] },
  "bucket_granularity": "day",
  "after": "2026-11-01T00:00:00Z",
  "before": "2026-12-30T00:00:00Z"
}

// Response (200 OK)
{
  "lease_id": null,
  "coordinated_at": "2026-12-29T21:00:00Z",
  "reconcile_seq": null,
  "buckets": [
    {
      "bucket_id": "statuses:2026-12-28",
      "scope": "statuses",
      "count": 42,
      "digest_alg": "sha256",
      "digest": "6f2c..."
    }
  ]
}
```
Every bucket whose `(count, digest)` matches the subscriber's local cache is **skipped completely** (zero further requests).

#### Phase 2 — `POST /federation/sync/v1/reconcile/inventory`
Only for mismatched `bucket_id`s, the subscriber downloads compact metadata (**no bodies, no media objects**):

```json
// Request (supply lease_id OR filter)
{
  "lease_id": null,
  "filter": { "mode": "actors", "actors": ["https://a.example/users/alice"] },
  "reconcile_seq": null,
  "bucket_id": "statuses:2026-12-28",
  "cursor": null,
  "limit": 500
}

// Response (200 OK)
{
  "lease_id": null,
  "coordinated_at": "2026-12-29T21:00:00Z",
  "reconcile_seq": null,
  "bucket_id": "statuses:2026-12-28",
  "next_cursor": null,
  "has_more": false,
  "items": [
    {
      "entity_kind": "status",
      "entity_uri": "https://a.example/statuses/01jxyz...",
      "actor_uri": "https://a.example/users/alice",
      "version": 4,
      "state": "live"
    }
  ]
}
```
Subscriber diffs locally:
- `remote.version == local.version` and `state == "live"` → **skip (unchanged)**.
- `remote.state == "tombstone"` **or** local live entity missing from a completed bucket → **delete locally**.
- Missing locally **or** `remote.version > local.version` → queue `entity_uri` for Phase 3.

#### Phase 3 — `POST /federation/sync/v1/fetch`
Fetches full payloads **only** for the changed or missing URIs (up to `max_fetch_uris`, default `200` per call; `lease_id` optional when signed with an allowed scope):

```json
// Request
{
  "lease_id": null,
  "scope": "statuses",
  "uris": ["https://a.example/statuses/01jxyz..."]
}

// Response (200 OK)
{
  "lease_id": null,
  "scope": "statuses",
  "items": [ /* canonical live/tombstone items */ ],
  "not_found": []
}
```
When `reconcile_seq` is non-null (Level 2 `stream`), the subscriber finishes by replaying `POST /delta { after_seq: reconcile_seq }` and re-opening `GET /stream`. When `reconcile_seq` is `null` (Level 1 `dedup`), reconciliation is already complete with zero event log required.

---

## 7. Skipped-Delta Recovery Protocol

Subscribers **MUST** handle dropped, delayed, compacted, or silently missed events through four layered defenses:

```mermaid
flowchart TD
    A["Receive stream frame"] --> B{"Frame type?"}
    B -- "batch (prev_to_seq, from_seq, to_seq)" --> C{"to_seq <= last_applied_seq?"}
    C -- "Yes" --> D["Drop duplicate"]
    C -- "No" --> E{"prev_to_seq == last_applied_seq?"}
    E -- "Yes" --> F["Apply coalesced events\n(version check); advance cursor"]
    E -- "No (GAP!)" --> G["Buffer live batch;\nPOST /delta (after=last_applied_seq, up_to=prev_to_seq)"]
    G --> H{"HTTP status?"}
    H -- "200 OK" --> I["Apply missing range;\nflush buffer; advance cursor"]
    H -- "410 cursor_expired" --> J["Two-phase dedup reconcile\n(buckets -> inventory -> fetch)"]
    B -- "event: gap" --> K{"action?"}
    K -- "pull_delta" --> G
    K -- "reconcile" --> J
    B -- "heartbeat (head_seq)" --> L{"head_seq > last_applied_seq\nfor > grace window?"}
    L -- "Yes" --> M["POST /delta (after=last_applied_seq)"]
    L -- "No" --> N["Idle OK"]
    J --> O["Replay POST /delta\n(after=reconcile_seq)"]
    O --> F
    P["Periodic reconcile audit"] --> Q{"Bucket digest mismatch?"}
    Q -- "Yes" --> R["inventory + fetch ONLY\nchanged/missing URIs"]
```

### Normative Recovery Rules

1. **Layer 1 — Inline `prev_to_seq` Gap Detection (Immediate):**
   When a live `batch` arrives with `prev_to_seq > last_applied_seq`, the subscriber **MUST** buffer incoming live batches (bounded ring buffer) and issue a bounded `POST /delta { after_seq: last_applied_seq, up_to_seq: batch.prev_to_seq }`. After applying all returned pages in ascending `seq` order, the subscriber drains its buffer (skipping already-applied `to_seq <= last_applied_seq`) and resumes normal tailing.
2. **Layer 2 — Publisher-Signaled Lag (`event: gap`):**
   If the publisher's per-peer window buffer overflows for a slow subscriber, the publisher **MUST** emit `event: gap`. On `action: "pull_delta"`, the subscriber executes Layer 1 without tearing down the lease. On `action: "reconcile"`, it executes Layer 4.
3. **Layer 3 — Heartbeat Drift & Reconnect (`Last-Event-ID`):**
   On reconnect, the subscriber **MUST** pass `Last-Event-ID: <last_applied_seq>`. While connected, if `heartbeat.head_seq > last_applied_seq` persists past a grace interval (recommended: `30s`) with no matching `batch`, the subscriber **SHOULD** issue `POST /delta { after_seq: last_applied_seq }` (on heavily filtered leases this may return `events: []`, advancing `last_applied_seq` to `next_after_seq` when `has_more == false`).
4. **Layer 4 — 7-Day Log Expiry (`410 cursor_expired`) & Periodic Dedup Reconciliation:**
   - When `after_seq < log_floor_seq`, the publisher returns `410 Gone` (`code: "cursor_expired"`, `recovery: "reconcile"`). The subscriber runs `POST /reconcile/buckets` → `POST /reconcile/inventory` (only for mismatched buckets) → `POST /fetch` (only for new/changed URIs), prunes deleted/absent URIs, and then replays `POST /delta { after_seq: reconcile_seq }`.
   - For long-lived caches or full-sync mirrors, subscribers **SHOULD** run periodic `POST /reconcile/buckets` audits so unchanged posts are never refetched.

---

## 8. Nodus-to-Nodus Full Sync Profile

When two consenting Nodus instances enable full peering, NSP supports complete, resumable, real-time instance synchronization over the exact same endpoints—no separate replication protocol required:

### 8.1 Cold-Start Bootstrap Sequence

1. **Discover & negotiate:**
   - `GET https://a.example/.well-known/nodus-sync` → verify `full_sync_policy != "disabled"`.
   - `POST /federation/sync/v1/leases`:
     ```json
     {
       "requested_scopes": [
         "emojis", "profiles", "groups", "libraries",
         "statuses", "deletes", "interactions", "threads", "graphs", "public_timeline"
       ],
       "filter": { "mode": "instance_public", "origin_only": true },
       "requested_ttl_secs": 604800,
       "start_from": "snapshot"
     }
     ```
2. **Capture anchor `snapshot_seq`:**
   - First `POST /snapshot` returns `snapshot_seq` (e.g. `10510`). Echo this same `snapshot_seq` for every remaining scope page.
3. **Paginate in dependency order:**
   `emojis` → `profiles` → `groups` & `libraries` → `statuses` (oldest-first or newest-first; deterministic ULID/URI identity) → `threads` → `interactions` & `graphs`.
4. **Close the bootstrap gap:**
   - Issue `POST /delta { lease_id, after_seq: snapshot_seq }` until `has_more == false`.
5. **Switch to live tailing:**
   - Open `GET /federation/sync/v1/stream?lease_id=...&after_seq=<last_applied_seq>`.
6. **Continuous verification:**
   - Renew lease via `PATCH /leases/{lease_id}` before `expires_at` (e.g. at 50% TTL).
   - Run periodic `POST /reconcile/buckets` audits per scope/window to detect and repair any drift without refetching unchanged posts.

### 8.2 Anti-Amplification & Loop Prevention

- **`origin_only: true` MUST be the default** for `instance_public` leases: Instance A exports only entities whose `origin_host == a.example`. In a mesh of `A ↔ B ↔ C`, each node pulls original state once from its authoritative host without echoing `C`'s posts back through `B` to `A`.
- Optional admin-approved `origin_only: false` (`relay_all`) mirrors **MUST** carry `origin_host` on every `DeltaEvent`; receivers **MUST** reject/ignore events whose `origin_host == self.domain` and deduplicate by `(entity_kind, entity_uri, version)`.
- **Media bytes stay lazy/proxy-based:** Full sync replicates media *metadata* (`url`, `preview_url`, `blurhash`, `width`, `height`, `sensitive`, `description`), never bulk-pushing raw blobs over the delta log. Subscribers fetch/cache bytes on demand under their normal media policy.

### 8.3 Additional Use Cases

- **Warm standby / failover:** Pair primary and secondary Nodus instances with `instance_public` full sync so the secondary maintains up-to-date metadata, edits, and tombstones.
- **External indexers / recommenders / search nodes:** Consume scoped `statuses` + `deletes` + `interactions` streams with exact delete propagation.
- **Instance migration:** Pull a departing user's full public state and versioned tombstones cleanly alongside ActivityPub `Move`.

---

## 9. Rate Limits, Error Taxonomy & Security Considerations

### 9.1 Error Envelope

All non-2xx JSON responses follow:

```json
{
  "error": "Human-readable explanation.",
  "code": "cursor_expired",
  "retry_after_secs": 30,
  "log_floor_seq": 4000,
  "log_head_seq": 10510
}
```

### 9.2 HTTP Status Codes

| Status | `code` examples | Meaning |
| --- | --- | --- |
| `200` | — | Success (`GET`, `PATCH`, `POST /delta`, `/snapshot`, `/reconcile/*`, `/fetch`). |
| `201` | — | Lease created (`POST /leases`). |
| `204` | — | Lease revoked (`DELETE /leases/{id}`). |
| `400` | `invalid_request`, `invalid_range` | Malformed JSON, `after_seq > up_to_seq`, unsupported filter shape. |
| `401` | `signature_invalid`, `clock_skew` | Missing/invalid HTTP Signature or stale `date`. |
| `403` | `peer_suspended`, `scope_denied`, `policy_denied` | Peer blocked or requesting forbidden scope/filter. |
| `404` | `lease_not_found` | Unknown lease or lease owned by another peer. |
| `409` | `lease_limit_reached`, `stream_limit_reached` | Exceeded `max_active_leases_per_peer` or `max_active_streams_per_peer`. |
| `410` | `cursor_expired`, `lease_expired` | Cursor older than `log_floor_seq` (run `/snapshot`) or lease expired/revoked. |
| `422` | `unsupported_version`, `limit_exceeded` | Invalid scope/URI or batch/filter exceeds manifest policy. |
| `429` | `rate_limited` | Honor `Retry-After` (clamped `30s..=900s` recommended). |
| `503` | `peer_paused`, `sync_unavailable` | Maintenance or active domain pause; honor `Retry-After`. |

### 9.3 Security & Resource Bounds

- **SSRF protection:** All `entity_uri`, `actor_uri`, and media URLs emitted or fetched **MUST** pass public-address validation and origin checks.
- **No enumeration leaks:** Publishers **MUST NOT** distinguish non-existent private/hidden actors from unauthorized actors when rejecting watch filters.
- **Bounded retention & compaction:** Publishers expire `sync_event` rows older than `event_retention_secs` (default 7 days), atomically advancing `log_floor_seq` so `410 cursor_expired` stays exact.
- **Connection multiplexing:** Subscribers **MUST** maintain at most one live SSE stream per lease (ideally 1–2 per peer host), coalescing watched actors into one lease via `PATCH /leases/{id}`.
- **Exponential backoff:** Reconnects on network/`5xx` failures use jittered exponential backoff (`2s, 4s, 8s, 16s, 32s, 60s` cap) and immediately honor `Retry-After` on `429`/`503`.

---

## 10. Reference Mapping to Nodus Repositories

| Repo / Path | Responsibility |
| --- | --- |
| `server-sdk/crates/sync-protocol` | Canonical wire DTOs (`SyncManifest`, `Lease`, `DeltaEvent`, `DeltaBatch`, `DeltaRequest`/`Response`, `SnapshotRequest`/`Response`, `ReconcileCheckRequest`/`Response`, `ReconcileBucketsRequest`/`Response`, `ReconcileInventoryRequest`/`Response`, `FetchRequest`/`Response`, `SyncScope`, `SyncErrorBody`), SHA-256 bucket digest computation, catch-up coalescer, and `GapTracker` `prev_to_seq` gap-state machine. Re-exported under `nodus-server-sdk` feature `sync`. |
| `nodus-backend/crates/store` (`0097_nodus_sync_protocol.sql`, `src/sync.rs`) | `sync_meta` (`log_floor_seq`), `sync_entity_version`, `sync_event` (`seq BIGSERIAL PRIMARY KEY`, 7-day retention), `sync_lease` (`suppress_ap_push`, `expires_at`, `revoked_at`), `sync_subscription` (listener peers & cursors), and `sync_remote_version` (listener version/tombstone tracking). |
| `nodus-backend/services/sync-provider` | Standalone provider (publisher) role service (`nodus-sync-provider`, default HTTP/SSE/WS bind `NODUS_SYNC_PROVIDER_BIND` / `NODUS_BIND` = `0.0.0.0:3010`). Serves `/.well-known/nodus-sync` and `/federation/sync/v1/*`, verifies peer HTTP Signatures, enforces `instance_block`/`domain_pause`/privacy invariants, runs topic-indexed serialize-once multiplexer (`Arc<str>`) + global 3s `interactions` coalescer driven by Postgres `LISTEN nodus_sync_events` (with poll fallback). |
| `nodus-backend/services/sync-listener` | Standalone listener (subscriber) role service (`nodus-sync-listener`, gRPC `Control` trigger on `NODUS_TELEMETRY_SOCKET`/`NODUS_TELEMETRY_BIND`). Reads active peers from `sync_subscription` (seeded from optional `NODUS_SYNC_PEERS`), discovers manifests, manages leases & auto-renewal, tails SSE/WS with `GapTracker` + local write batching, executes Level 1 dedup reconciliation (`reconcile/buckets` → `inventory` → `fetch`), and applies events idempotently into Postgres. |
| `nodus-backend/crates/prune` | Hourly compaction of `sync_event` past `NODUS_SYNC_EVENT_RETENTION_SECS` (default `604800s` / 7 days), atomic advancement of `sync_meta.log_floor_seq`, and cleanup of expired/revoked `sync_lease` rows. |
| `nodus-backend/crates/store/src/delivery.rs` & `crates/api` | Outbound AP deduplication (`suppress_ap_push` skips redundant public `Create`/`Update`/`Delete` AP pushes while keeping control/non-public activities on AP), `_nodus_sync_version` tagging on outbound AP objects, stale-version guard on inbound AP updates, `metadata.nodus.sync` pointer in NodeInfo, and `authorized_fetch` bypass for `/federation/sync/`. |

### 10.1 Separate Provider & Listener Service Topology

Both roles run independently as dedicated binaries, Docker images (`ghcr.io/nodus-social/nodus-backend-sync-provider`, `ghcr.io/nodus-social/nodus-backend-sync-listener`), and `nodus` umbrella roles (`nodus sync-provider`, `nodus sync-listener`):

- **Edge / Caddy routing:** Terminate HTTP/3 (QUIC), HTTP/2, and HTTP/1.1 TLS at the edge proxy, advertise `Alt-Svc: h3=":443"; ma=86400`, and reverse-proxy `/.well-known/nodus-sync` and `/federation/sync/v1/*` directly to `nodus-sync-provider` (`0.0.0.0:3010`).
- **Provider configuration:**
  - `NODUS_SYNC_PROVIDER_BIND` (falls back to `NODUS_BIND`, default `0.0.0.0:3010`)
  - `NODUS_SYNC_FULL_POLICY` (`allowlist` default | `open` | `disabled`)
  - `NODUS_SYNC_FULL_ALLOWLIST` (comma-separated approved peer domains)
  - `NODUS_SYNC_INTERACTIONS_COALESCE_MS` (default `3000`)
  - `NODUS_SYNC_EVENT_RETENTION_SECS` (default `604800`)
  - `NODUS_SYNC_HTTP3_ALT_SVC` (default `h3=":443"; ma=86400`, empty string disables)
- **Listener configuration:**
  - `NODUS_FEDERATION_KEY_PATH` / `NODUS_FEDERATION_KEY` (instance actor signing key)
  - `NODUS_SYNC_PEERS` (optional comma-separated seed peers: `host` or `host:instance_public`)
  - `NODUS_SYNC_SUPPRESS_AP_PUSH` (default `true`)
  - `NODUS_SYNC_TRANSPORT` (`sse` default | `ws`)
  - `NODUS_SYNC_RECONCILE_INTERVAL_SECS` (default `21600` / 6 hours)
  - `NODUS_TELEMETRY_SOCKET` / `NODUS_TELEMETRY_BIND` (optional gRPC `Control` trigger supporting `""`, `"sync"`, `"reconcile"`)

---

## 11. Resolved Decisions

- **Transport:** Primary **HTTP/3 (QUIC)** with automatic HTTP/2 & HTTP/1.1 fallback; SSE baseline + optional WebSocket upgrade (RFC 9220/8441/Upgrade).
- **Live delivery:** Instant **serialize-once multiplexed fan-out** (`batch_window_ms: 0` default) routed by topic index to all listening peers; subscribers handle their own local DB write batching.
- **High-churn `interactions`:** **Globally grouped** once per dirty status (`interactions_coalesce_ms: 3000ms`), serialized once, and fanned out identically to all subscribers.
- **Catch-up & retention:** Fixed **7-day (`604800s`)** event log retention on Level 2 (`stream`); `POST /delta` coalesces catch-up ranges by default. **Level 1 (`dedup`)** requires **no event log or lease at all** — peers can catch up purely via `POST /reconcile/check` (1-RTT version check) and `reconcile/buckets` → `reconcile/inventory` → `fetch` so unchanged posts are never refetched.
- **ActivityPub ↔ NSP deduplication:** Opt-in `suppress_ap_push` avoids redundant outbound AP pushes for public scopes covered by an active lease (resuming automatically on expiry/revocation), while `_nodus_sync_version` + canonical `entity_uri` dedup guarantees idempotent handling whenever both transports overlap.
- **Full sync policy default:** **`"allowlist"`** (`NODUS_SYNC_FULL_POLICY=allowlist`), requiring explicit operator allowlisting via `NODUS_SYNC_FULL_ALLOWLIST` unless switched to `"open"` or `"disabled"`.
- **Service split:** Both **provider** (`nodus-sync-provider`) and **listener** (`nodus-sync-listener`) run as separate role services sharing canonical wire DTOs and algorithms from `server-sdk/crates/sync-protocol`.
