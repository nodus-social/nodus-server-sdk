# Federation parity: our ActivityPub surface vs. Mastodon

Audit of what Nodus serves and sends over ActivityPub, compared with what Mastodon (4.x) sends and
what it requires to interoperate. Every claim carries a `file:line`.

Path prefixes used below:

| key | path |
| --- | --- |
| `api/` | `nodus-backend/crates/api/src/` |
| `store/` | `nodus-backend/crates/store/src/` |
| `apcore/` | `server-sdk/crates/activitypub-core/src/` |
| `client/` | `server-sdk/crates/activitypub-client/src/client.rs` |
| `be-fed/` | `nodus-backend/crates/federation/src/lib.rs` (the verifier the server actually uses) |
| `sdk-fed/` | `server-sdk/crates/federation/src/` (`nodus-federation`, used by the SDK reader but not yet the verifier the server runs) |

`sdk-fed` is the crate with the nicer `Delivery`/`SignedRequest` abstractions
(`sdk-fed/delivery.rs:326-343`, `sdk-fed/signature.rs:135-151`). The SDK reader signs its
outbound GETs with it (`crates/activitypub-client/src/signing.rs`), and `server-sdk` re-exports
it, but the backend still maps `nodus-server-federation` to its own `be-fed` copy
(`nodus-backend/Cargo.toml:21,24`, `nodus-backend/crates/api/Cargo.toml:20`) and production
inbox verification and outbound signing only call `be-fed`. Consolidating the duplicate verifier
remains open (§Open gaps).

Server-side AP lives mainly in `api/activitypub.rs`, plus `api/outbox.rs` (delivery queue
producer), `api/remote.rs` (signed fetcher) and `api/poll_votes.rs` (federated poll replies).
Protocol types are `apcore`; the SDK reader is `client/`, which signs outbound GETs when it is
given a key (`client/client.rs:1`).

---

## 1. Discovery

| Requirement | Mastodon | Nodus | Status | Evidence |
| --- | --- | --- | --- | --- |
| `/.well-known/webfinger?resource=acct:user@host` | 200, JRD, `rel=self` with `application/activity+json` | 200, `application/jrd+json` | ok | `api/activitypub.rs:91,108-126,899-906`; `apcore/webfinger.rs:77-86` |
| `resource=https://host/users/x` | supported | supported | ok | `api/activitypub.rs:884-897` |
| unknown account | 404 | 404 `No such account` | ok | `api/activitypub.rs:112-116` |
| `/.well-known/host-meta` | served | **absent** | cosmetic | repo grep: only `nodus-backend/crates/auth/src/lib.rs:147` (`oauth-authorization-server`) |
| `/.well-known/nodeinfo` (+ `2.0`/`2.1`) | served | `2.0` discovery + document served | ok | `api/nodeinfo.rs:27-85` |
| `Vary: Accept`, `ld+json` negotiation | varies | always `application/activity+json`, no `Vary` | cosmetic | `api/activitypub.rs:899-906` |
| webfinger links: `profile` page | yes | yes (`text/html`) | ok | `apcore/webfinger.rs:77-86` |
| `aliases` = actor id | yes | yes | ok | `apcore/webfinger.rs:77-86` |
| `rel` query honoured | yes | ignored, always both links | cosmetic | `api/activitypub.rs:108-126` |

Discovery is the one area with no functional blocker: Mastodon resolves actors purely through
WebFinger (`client/client.rs:71`) and never needs host-meta. NodeInfo is served for fediverse
directory listings and `tootctl`-style tooling.

## 2. Actor document

Emitted by `api/activitypub.rs:2217-2276` through `apcore/actor.rs:173-234`.

| Field | Mastodon | Nodus | Status | Evidence |
| --- | --- | --- | --- | --- |
| `@context` | AS + `security/v1` + toot extensions | same, plus `featured`, `featuredTags`, `alsoKnownAs`, `movedTo`, `Hashtag`, `Emoji`, `blurhash`, `focalPoint` declared but unused | ok | `apcore/context.rs:20-44` |
| `id`, `type: Person` | yes | yes | ok | `api/activitypub.rs:837-838` |
| `preferredUsername`, `name`, `summary` | yes | yes (summary is raw account HTML) | ok | `api/activitypub.rs:839-841` |
| `url` | profile URL | `/@username` | cosmetic | `api/activitypub.rs:842`; that path is not an API route (`api/activitypub.rs:89-101`) so it only works if the web front end serves it |
| `icon` / `image` | `Image` objects | `Image` with `url` only | ok | `apcore/actor.rs:173-234` |
| `followers` / `following` / `outbox` / `inbox` | yes | yes | ok | `api/activitypub.rs:851-854` |
| `endpoints.sharedInbox` | yes | yes, always instance-wide `/inbox` | ok | `api/activitypub.rs:855`; handler `api/activitypub.rs:259-266` |
| `publicKey.id` = `{actor}#main-key`, `owner` = actor id, PEM | yes | yes; key minted on first fetch | ok | `api/activitypub.rs:856-857,775-799` |
| `published` | yes | yes | ok | `api/activitypub.rs:858-862` |
| `discoverable`, `indexable`, `manuallyApprovesFollowers` | yes | yes, from account flags | ok | `api/activitypub.rs:863-865` |
| `featured` (pinned posts), `featuredTags` | yes | **missing** | visible | `api/activitypub.rs:2217-2276`; no pinned-post concept in `api/highlights.rs` |
| `attachment` (`PropertyValue` profile fields) | yes | yes (`PropertyValue`, carrying `verified` when confirmed) | ok | `api/activitypub.rs:2217-2276` |
| `alsoKnownAs`, `movedTo` | yes | yes, from the account row | ok | `api/activitypub.rs:2221-2229` |
| `streams` | (some servers) | missing; only a Misskey-shaped websocket exists | cosmetic | `api/misskey.rs:53,812-840`; `api/dto.rs:366` |
| `endpoints.oauthAuthorizationEndpoint` / `oauthTokenEndpoint` | yes | missing | cosmetic | `apcore/actor.rs:173-234` emits `endpoints.sharedInbox` only |
| actor fetch requires no signature | yes | yes (anyone may fetch) | ok | `api/activitypub.rs:128-134` |
| Accept-header negotiation | `activity+json` or `ld+json` | ignores Accept | cosmetic | `api/activitypub.rs:899-906` |

## 3. Inbox

Entry points: `POST /users/{username}/inbox` and `POST /inbox` (`api/activitypub.rs:115-132`), both
through `accept_activity` (`api/activitypub.rs:462-483`), then `ingest_activity`
(`api/activitypub.rs:575-632`). Response is always `202 Accepted` with an empty body; the body
limit is 1 MiB (`api/activitypub.rs:115-132`).

| Activity | Mastodon sends it for | Nodus handling | Status | Evidence |
| --- | --- | --- | --- | --- |
| `Follow` | following us | `social::follow`; an unlocked target answers with `Accept` naming the `Follow`, a locked one answers when approved/rejected | ok | `api/activitypub.rs:1412-1430`; `api/outbox.rs:454-508`; `api/follow_requests.rs:49-79` |
| `Accept` / `Reject` | answering our `Follow` | relay answers matched against a pending subscription; an ordinary follow answer still falls through | visible | `api/activitypub.rs:644-678` |
| `Undo{Follow}` | unfollow | `unfollow_local`, requires same actor else 403 | ok | `api/activitypub.rs:1503-1543,1586-1591` |
| `Undo{Like}` / `Undo{Announce}` | un-favourite / un-boost | `Undo{Like}` withdraws the reaction; `Undo{Announce}` still falls through | visible | `api/activitypub.rs:1503-1564` |
| `Delete{Note}` | deleting a post | removes the remote status after `same_origin(id, actor)` | ok | `api/activitypub.rs:819-840` |
| `Delete{Person}` | account deletion | removes the cached remote actor and its statuses | ok | `api/activitypub.rs:819-840` |
| `Create{Note}` | new post | `ingest_note` (Value objects only); boosts arrive as `Announce` | partial | `api/activitypub.rs:575-631,1588-1658` |
| `Create{Question}` (poll) | poll | stored as the same `poll`/`poll_vote` rows as a local poll, with peer counts | ok | `api/activitypub.rs:1780-1887` |
| `Update{Note}` | edits | updates content, tags, emoji, media and poll tallies | ok | `api/activitypub.rs:842-910` |
| `Like` | favourite of our post | stored as a reaction (and favourite when glyph-less), notifies author | ok | `api/activitypub.rs:608-612,1472-1500` |
| `Announce` | boost of our post | stored as a boost and notifies author | ok | `api/activitypub.rs:613-617,1566-1584` |
| `Move` | account migration | verified against the target's fresh `alsoKnownAs`, then records the move | ok | `api/activitypub.rs:1018-1105` |
| `Block` | remote blocked us | recorded as a remote block; outbound delivery to that host stops | visible | `api/activitypub.rs:625-628`; `store/blocks.rs:20-33` |
| `Flag` | report forwarded to us | opens a local federation report, deduplicated by activity id | ok | `api/activitypub.rs:629,1126-1188` |
| `Add`/`Remove` (pins) | pinned/unpinned | ignored | cosmetic | `api/activitypub.rs:575-632` |

### Signature verification, digest, idempotency

`api/activitypub.rs:484-574` delegates to `prepare` + `verify_prepared` in `be-fed/`.

| Property | Mastodon | Nodus | Status | Evidence |
| --- | --- | --- | --- | --- |
| Scheme | draft-cavage `Signature:`; 4.4+ also RFC 9421 `Signature-Input` | draft-cavage only; `Signature-Input` is not parsed anywhere | visible (blocks 4.4 ed25519 peers) | `be-fed/lib.rs:61-110`; `sdk-fed/signature.rs:34-60` |
| Algorithms | `rsa-sha256` (+ `hs2019`/ed25519 in 4.4) | `be-fed` accepts `rsa-sha256` only; `sdk-fed` verifier also accepts `hs2019` as RSA-SHA256; no Ed25519 | visible | `be-fed/lib.rs:178-222`; `sdk-fed/signature.rs:419-465` |
| Required signed headers | `(request-target) host date digest` | exactly these four must be present | ok | `be-fed/lib.rs:26,178-235` |
| Extra signed headers (e.g. `content-type`) | allowed | allowed (only presence of the four is checked) | ok | `be-fed/lib.rs:61-110` |
| Clock skew | ±12 h | **±12 min** in `be-fed` (SDK default 5 min) | visible | `be-fed/lib.rs:23`; `sdk-fed/delivery.rs:15` |
| Digest | `SHA-256=…` over body | SHA-256 only, constant-time compare, header must be signed | ok | `be-fed/lib.rs:135-150,178-222` |
| Key lookup | actor `publicKey` via `keyId` | `keyId` base must equal `activity.actor`, actor doc must agree, PEM cached on the account | ok | `api/activitypub.rs:484-574` |
| Actor/`keyId` host binding | key host must match actor host | not checked (only `same_origin` on the note/`Delete` object) | cosmetic | `api/activitypub.rs:484-574` |
| Signed by a different actor than `actor` | tolerated for relayed activities | rejected 401 `signing key does not match activity actor` | visible | `api/activitypub.rs:484-574` |
| Blocked domain | — | 403 `domain is blocked` (severity ignored, see §8) | visible | `api/activitypub.rs:1184-1191`; `store/moderation.rs` |
| Malformed JSON | — | 422 | ok | `api/activitypub.rs:462-483` |
| Idempotency | dedupe by activity id | reports, notes, follows and reactions dedupe by URI/id; no general activity ledger | visible | `api/activitypub.rs:1126-1142`; `store/statuses.rs`; `store/social.rs` |
| Retry of inbound | sender retries on non-2xx | we retry nothing; `202` is returned even for ignored kinds | ok | `api/activitypub.rs:462-483` |
| Response body | empty | empty | ok | `api/activitypub.rs:462-483` |

Inbound `Note` ingestion keeps `tag` (mentions, hashtags, custom emoji) and `attachment`
(media URLs), stores the visibility its addressing states, and serves tags/mentions/emojis
through the status DTO (`api/activitypub.rs`, `store_note_extras`; `api/statuses.rs`,
`decorate`). A peer `Question` is stored as a poll (`api/activitypub.rs`,
`store_note_poll`).

## 4. Collections

| Routine | Shape | Status | Problem | Evidence |
| --- | --- | --- | --- | --- |
| outbox (no `?page`) | `OrderedCollection` + `totalItems` + `first=?page=true` | visible | `totalItems` = `statuses_count` **including private/direct**, while the page query filters to `public,unlisted` | `api/activitypub.rs:331-347` vs `store/statuses.rs:538-572` |
| outbox page | `OrderedCollectionPage` + `partOf` + `totalItems` + `orderedItems` + `next` (`?page=true&max_id=`) | cosmetic | no `last`, no `prev`; page size fixed at 20, `?limit` ignored | `api/activitypub.rs:348-382` |
| outbox items | `Create{Note}` only | visible | boosts are stored as rows with empty `content` and rendered as an **empty Note**, never as `Announce` | `store/statuses.rs:538-572`; `api/activitypub.rs:1957-1974` |
| followers / following | `OrderedCollection` + `totalItems` + `first=?page=true` | blocker | **no page branch**: `?page=true` returns the same header, `orderedItems` never served | `api/activitypub.rs:383-417` |
| `orderedItems` vs `items` | Mastodon expects `orderedItems` | we emit `orderedItems`, and accept either on read | ok | `apcore/collection.rs:75-110` |
| inbox collection (`GET`) | Mastodon serves it | route is POST-only ⇒ 405 | cosmetic | `api/activitypub.rs:115-132` |
| page ids | stable, absolute | `first` = `?page=true`, page id = `?page=true&max_id=…` | cosmetic | `api/activitypub.rs:348-382` |

## 5. Outbound delivery

Queue: `federation_delivery` via `store/delivery.rs`, worker `api/outbox.rs:712-737` (20 per tick,
20 s tick).

| Property | Mastodon | Nodus | Status | Evidence |
| --- | --- | --- | --- | --- |
| shared inbox | preferred | `COALESCE(shared_inbox_url, inbox_url)` | ok | `store/delivery.rs:541-553` |
| recipients | followers + mentions + `cc` | followers + mentioned inboxes; a direct post reaches mentions only | ok | `api/outbox.rs:137-175` |
| visibility gate | none (DMs/replies federate) | all visibilities delivered by audience; direct posts restricted to mentions | ok | `api/outbox.rs:161-175,178-211` |
| retries | exponential, many attempts | 8 attempts, 30 s·2ⁿ capped 1 h, then listed as `gave_up` | visible | `store/delivery.rs:15-33` |
| dedupe | per inbox+activity | `ON CONFLICT (inbox_url, activity_id) DO NOTHING` | ok | `store/delivery.rs:52-133` |
| required headers | `Host`, `Date`, `Digest`, `Signature` | all four signed over `(request-target) host date digest`; `Content-Type`/`Accept` = `application/activity+json` | ok | `api/outbox.rs:632-698`; `be-fed/lib.rs:317-346` |
| `Host` derivation | URL host | URL host (no manual override) | ok | `api/outbox.rs:632-698` |
| UA | `http.rb` style | `nodus/{version}` | cosmetic | `api/remote.rs:283-350` |
| activity ids | stable, reused on `Undo` | `Follow`/`Like`/`Announce` ids derive from `{actor}#{label}/{object}` and `Undo` wraps the same inner id | ok | `api/outbox.rs:52-89,351-379,510-545` |
| `Accept`/`Reject` object | the original `Follow` activity | a `Follow` object naming the answer, with the `Follow` id when known | ok | `api/outbox.rs:454-508` |
| `Like`/`Announce` object | the **status** URI | the status URI | ok | `api/outbox.rs:510-545` |
| `Delete{Note}` body | `Tombstone` + `published`/`atomUri` | `{id, type: Tombstone}` only | cosmetic | `api/outbox.rs:321-348` |
| `Update{Person}` on profile change | yes | sent to followers (coalesced within 60 s) | ok | `api/accounts.rs:281`; `api/outbox.rs:219-244` |
| `Delete{Person}` on account deletion | yes | sent to followers and previously reached inboxes | ok | `api/accounts.rs:444`; `api/outbox.rs:253-275` |
| `Announce` of own post (self-boost) | yes | never; the local author has no remote inbox to tell | visible | `api/statuses.rs:667-700`; `api/outbox.rs:510-545` |
| `Move`, `Block`, `Flag`, `Add`/`Remove` | yes | admin remote-account moderation sends `Block`/`Undo(Block)`; per-user block and `Move`/`Flag` are not sent | visible | `api/admin/federation.rs:806,850`; `api/accounts.rs:645-658` |
| ordering | FIFO per inbox | FIFO by `created_at`, no per-inbox serialisation; a `Create` may still go out after its `Delete` | visible | `store/delivery.rs:250-315` |
| failure visibility | admin UI | `pending`/`failed`/`gave_up` listing and requeue | ok | `store/delivery.rs:242-246,383-500` |

`deliver_reaction` now dereferences the post's author but names the **status** as the object, so
likes and boosts of a remote post reach the author with an object it can attach them to
(`api/outbox.rs:510-545`).

## 6. Objects

`Note` is built by `note_document` (`api/activitypub.rs:2090-2140`) and serialised by
`apcore/note.rs:158-231`.

| Field | Mastodon | Nodus | Status | Evidence |
| --- | --- | --- | --- | --- |
| `id`, `url` | status permalink | `/statuses/{id}`, `/@{user}/{id}` | ok | `api/activitypub.rs:751-754` |
| `attributedTo` | actor id | yes | ok | `api/activitypub.rs:764` |
| `to`/`cc` with `as:Public` | public: `to=[Public] cc=[followers]`; unlisted reversed | same | ok | `api/activitypub.rs:721-731` |
| non-public notes | served to followers | 404 for everyone (no signature check on `GET /statuses/{id}`) | visible | `api/activitypub.rs:234-247` |
| `content` | sanitised HTML | sanitised HTML, but local `render` emits no `<a>` for mentions/hashtags | visible | `api/statuses.rs:642-659`; `api/activitypub.rs:755` |
| `tag` (`Mention`, `Hashtag`, `Emoji`) | populated | always `[]` on outbound notes; inbound tags/emoji are stored and served | blocker | `api/activitypub.rs:2090-2140`; `apcore/note.rs:158-231` |
| `inReplyTo` | parent URI | local parent URL only; no parent fetch | visible | `api/activitypub.rs:715-720,761` |
| `replies` | collection URL that resolves | `{id}/replies`, **no such route** | visible | `api/activitypub.rs:2132`; router `api/activitypub.rs:115-132` |
| `sensitive`, `summary` | summary only for CW | matches (empty summary omitted) | ok | `api/activitypub.rs:757-758`; `apcore/note.rs:158-231` |
| `attachment[].type` | `Image`/`Video`/`Audio`/`Document` | `Image`/`Video`/`Document` (audio becomes `Document`) | cosmetic | `api/activitypub.rs:733-749` |
| attachment `url` + `icon` | distinct (preview) | identical `/media/{id}` | cosmetic | `api/activitypub.rs:743-744` |
| `blurhash`, `focalPoint` | yes | missing, though the media row carries `blurhash` | visible | `store/media.rs:21`; `api/activitypub.rs:733-749` |
| `contentMap`/`language`, `conversation`, `atomUri` | yes | missing | cosmetic | `apcore/note.rs:56-89` |
| `Question`/polls | yes | local polls live; outbound `Question` emitted for a polled status; inbound `Question` stored with peer counts; voting on a remote poll refused | partial | `api/activitypub.rs:1997-2049`; `api/polls.rs:146-196`; `api/poll_votes.rs` |
| `Article`/`Video` objects | rendered | `Note::from_json` accepts any `type` and drops fields outside `Note`; `Article` degrades to a bare `Note` | visible | `apcore/note.rs:168-197`; `api/activitypub.rs:1588-1658` |

## 7. Fetch-on-demand

Only `GET /api/v1/hydrate/account` and `GET /api/v1/hydrate/status` exist (`api/hydrate.rs:165-169`).

| Capability | Nodus | Status | Evidence |
| --- | --- | --- | --- |
| resolve handle ⇒ actor + first outbox page | yes | ok | `api/hydrate.rs:37-75,119-159` |
| fetch one status by URL | yes, single note, `same_origin` checked | ok | `api/hydrate.rs:77-117` |
| thread / ancestors | **no** (`client/replies` at `client/client.rs:179` is unused) | visible | `api/hydrate.rs` |
| parent lookup for a reply | only an already-stored row by `in_reply_to` URI | visible | `api/activitypub.rs:659-662` |
| media | stored as the peer's URL and never fetched or proxied; no local copy is made | visible | `api/activitypub.rs:1692-1745`; `store/media.rs` |
| signed GETs | signed when an instance key is configured (`api/remote.rs:60-78,491-529`); still unverified against a live `AUTHORIZED_FETCH` peer, and an instance with no key reads unsigned | visible | `api/remote.rs:60-78,491-529`; `api/state.rs` |
| pinned DNS / SSRF guard | yes | ok | `client/client.rs:307,362`; `api/remote.rs:189-218` |

## 8. Blocks, mutes, domain blocks

| Control | Mastodon | Nodus | Status | Evidence |
| --- | --- | --- | --- | --- |
| local user blocks remote | sends `Block`, severs follow | severs follow locally; no `Block` activity from the user block route | visible | `api/accounts.rs:645-658`; admin remote-account moderation does send `Block`/`Undo` (`api/admin/federation.rs:806,850`) |
| inbound `Block` | honoured | recorded as a remote block; outbound delivery to that host stops | ok | `api/activitypub.rs:625-628`; `store/blocks.rs:20-33` |
| domain block `suspend` | drop traffic | 403 on inbox, actor fetch, note ingest | ok | `api/activitypub.rs:1184-1191,525,1059,1203` |
| domain block `silence` | accept, hide from public timelines | identical to `suspend`: `blocked_domain` ignores `severity` | visible | `store/moderation.rs:536-542` |
| `reject_media` | drop remote media | stored, never enforced (we never fetch remote media anyway) | visible | `store/moderation.rs:233-246`; `api/admin/federation.rs:80-93` |
| `reject_reports` | drop reports about that domain | stored, never enforced | visible | `api/admin/reports.rs` has no domain check |
| domain blocks propagated to peers | Mastodon does not propagate either | n/a | ok | — |
| mutes | local only | local only, plus streaming filter | ok | `api/accounts.rs:677-720` |

## 9. What Mastodon will reject or ignore

| We send | Mastodon reaction | Evidence |
| --- | --- | --- |
| `Create{Note}` with empty `content` (boosts in the outbox) | empty, unrenderable status | `store/statuses.rs:538-572`; `api/activitypub.rs:1957-1974` |
| `Note.replies` pointing at a 404 | thread fetch fails silently | `api/activitypub.rs:2132,115-132` |
| followers collection that never pages | "load more" loops, follower list stays empty | `api/activitypub.rs:383-417` |
| signature with only 4 headers / `rsa-sha256` required | fine for Mastodon ≤4.3, 401 from 4.4 ed25519-only peers | `be-fed/lib.rs:26,178-222` |
| activity signed by an actor other than `actor` | rejected by us, so relayed/forwarded activities are dropped | `api/activitypub.rs:484-574` |
| `Article` degraded to a text `Note` | loses title, content map and article metadata | `apcore/note.rs:168-197`; `api/activitypub.rs:1588-1658` |

---

## Open gaps (severity ranked)

| # | Severity | Gap | Evidence | Test that would prove it |
| --- | --- | --- | --- | --- |
| 1 | blocker | Followers/following collections never serve items (`?page=true` returns the same header) | `api/activitypub.rs:383-417` | `GET /users/alice/followers?page=true` → `orderedItems` is non-empty when the account has followers |
| 2 | blocker | Outbound `Create` carries no `tag`, so remote mentions never notify and hashtags never link | `api/activitypub.rs:2090-2140` | Mention `@bob@remote`: our `Create` contains `tag:[{type:Mention,href:…}]` |
| 3 | visible | Outbound reads are signed when an instance key is configured, but no live `AUTHORIZED_FETCH` peer has confirmed accepting the signature; an instance with no key still reads unsigned | `api/remote.rs:60-78,491-529`; `api/state.rs` | Fetch a Mastodon 4.3+ actor with `AUTHORIZED_FETCH=on` → 200 with a configured key |
| 4 | visible | No thread/ancestor fetch; `Note.replies` points at a 404 route | `api/activitypub.rs:2132`; `api/activitypub.rs:115-132` | `GET /statuses/{id}/replies` → 200 `OrderedCollectionPage`; hydrating a reply shows its parent chain |
| 5 | visible | Outbox `totalItems` counts private/direct statuses while pages omit them | `api/activitypub.rs:331-382` vs `store/statuses.rs:538-572` | Create 1 public + 3 direct posts; `GET /users/alice/outbox` total equals the public items total |
| 6 | visible | Boosts appear in the outbox as empty `Note`s instead of `Announce` | `store/statuses.rs:538-572`; `api/activitypub.rs:1957-1974` | Boost a post; `GET /users/alice/outbox?page=true` item is `Announce{object: <original id>}` |
| 7 | visible | Actor doc lacks `featured`/`featuredTags` and OAuth endpoint fields; `attachment` fields, `alsoKnownAs` and `movedTo` are now published | `api/activitypub.rs:2217-2276` | `GET /users/alice` → `featured` resolves and profile fields appear as `PropertyValue` |
| 8 | visible | Per-user `Block` and outbound `Flag` are not federated; inbound `Block`/`Flag` and admin remote-account `Block`/`Undo(Block)` are handled | `api/accounts.rs:645-658`; `api/admin/federation.rs:806,850`; `api/activitypub.rs:625-629` | Block a remote account → peer receives `Block`; peer sends `Block` → our follow row is cleaned up |
| 9 | visible | Domain-block `silence` behaves like `suspend`; `reject_media`/`reject_reports` are stored but not enforced on inbound ingest | `api/activitypub.rs:1184-1191`; `store/moderation.rs:536-542` | Block a domain with `severity=silence` → inbox accepts and hides; report about that domain → refused |
| 10 | visible | Signature policy lacks RFC 9421 `Signature-Input` and Ed25519: `be-fed` accepts `rsa-sha256` only, ±12 min; `sdk-fed` also accepts `hs2019` as RSA-SHA256 | `be-fed/lib.rs:23,61-110,178-222`; `sdk-fed/signature.rs:419-465` | Mastodon 4.4 with an Ed25519 key posts a `Follow` → 202 |
| 11 | visible | `Article` degrades to a bare `Note` and cast a local vote on a remote poll is refused `422`; local polls, outbound `Question` and inbound `Question` storage are implemented | `apcore/note.rs:168-197`; `api/activitypub.rs:1588-1658,1997-2049`; `api/polls.rs:146-196` | `POST /inbox {Create{Article}}` keeps article fields; `POST /api/v1/polls/{remote_id}/votes` succeeds |
| 12 | visible | Duplicate federation verifiers: `nodus-federation` backs the SDK reader/tests, while production uses `nodus-backend/crates/federation`; the two differ on clock skew (5 min vs 12 min), `GET` digest handling and default signed headers | `nodus-backend/Cargo.toml:21,24`; `nodus-backend/crates/api/Cargo.toml:67`; `crates/activitypub-client/Cargo.toml:14`; `sdk-fed/delivery.rs:15`; `be-fed/lib.rs:23` | One verifier crate is used by both SDK and backend and its contract tests cover both |
| 13 | visible | Inbound non-relay `Accept`/`Reject` and `Undo{Announce}` still fall through; relay answers are applied | `api/activitypub.rs:644-678,1503-1564` | A peer's `Accept` resolves our pending follow; `Undo{Announce}` removes the boost |
| 14 | cosmetic | No `host-meta`, `Vary: Accept`, `Content-Type` negotiation or ETag on actors; NodeInfo is served | `api/activitypub.rs:115-132`; `api/nodeinfo.rs:27-85` | `GET /.well-known/host-meta` and actor `Vary`/`ETag` headers present |
| 15 | cosmetic | `Note.url` and `Actor.url` (`/@{user}` routes) are not API routes | `api/activitypub.rs:2140-2144,2237-2238` | `GET /@alice` → 200 HTML profile (served by the web front end) |
| 16 | cosmetic | No `blurhash`/`focalPoint` on outbound attachments; audio typed `Document`; preview equals full-size URL | `api/activitypub.rs:2106-2140` | `GET /statuses/{id}` for a post with an image + blurhash has `blurhash` |
| 17 | cosmetic | `Delete{Note}` lacks `published`/`atomUri`; outbox page has no `last`/`prev` | `api/outbox.rs:321-348`; `api/activitypub.rs:348-382` | `GET /users/alice/outbox?page=true` has `last`; `Delete` carries `published` |
| 18 | cosmetic | Delivery ordering is FIFO by `created_at` across all inboxes; a `Create` may still go out after its `Delete` | `store/delivery.rs:250-315` | Queue a `Create` then `Delete` for one inbox and observe ordered delivery |

### Blockers in one line each

1. Followers/following collections never serve items.
2. Outbound notes carry no `tag`, so remote mentions never notify and hashtags never link.

## Status

Signed but unverified: delivery signing uses each account's key (`api/outbox.rs:632-698`), and
outbound reads are now signed when an instance key is configured — `api/state.rs` loads the
instance key and `api/activitypub.rs` serves the matching `{instance}/actor` with
`publicKey.id = {instance}/actor#main-key`; `api/remote.rs:60-78,491-529` signs the outbound
WebFinger and actor GETs. No live `AUTHORIZED_FETCH` peer has confirmed it accepts our signature
yet, and an instance with no key still reads unsigned.

Reconciled as fixed in the tables above:

- an inbound `Follow` is answered with an `Accept` naming the `Follow` it answers, and outbound
  `Accept`/`Reject` carry that `Follow` object instead of an actor URL (`api/outbox.rs:454-508`,
  `api/follow_requests.rs:49-79`);
- `Like` and `Announce` name the post, not its author; inbound `Like`, `Announce`, `Update`,
  `Move`, `Block` and `Flag` are handled (`api/activitypub.rs:575-632`, `api/outbox.rs:510-545`);
- withdrawals derive their ids from the relationship (`{actor}#{label}/{object}`), so a peer can
  match the `Undo` to the activity it withdraws (`api/outbox.rs:52-89`);
- replies and direct messages are delivered: the note carries its mentions, `to`/`cc` follow the
  visibility, and delivery includes the mentioned inboxes (`api/outbox.rs:137-175,178-211`);
- an inbound note keeps the visibility its addressing states and keeps its `tag` (`Mention`,
  `Hashtag`, `Emoji`) and `attachment` list (`api/activitypub.rs:1588-1658,1692-1776`);
- profile edits send `Update{Person}` and account deletion sends `Delete{Person}`
  (`api/accounts.rs:281,444`; `api/outbox.rs:219-275`);
- the actor document publishes `attachment` as `PropertyValue`, plus `alsoKnownAs` and `movedTo`
  (`api/activitypub.rs:2217-2276`);
- NodeInfo 2.0 discovery and document are served (`api/nodeinfo.rs:27-85`).

Still open:

- followers/following collections never serve a page (`api/activitypub.rs:383-417`);
- outbound `Create` notes carry no `tag`, so remote mentions never notify (`api/activitypub.rs:2090-2140`);
- no thread/ancestor fetch, and `Note.replies` points at a 404 route (`api/activitypub.rs:2132`);
- `Move`/`Flag` are not sent outbound and per-user `Block` still writes only local rows
  (`api/accounts.rs:645-658`); admin remote-account moderation does send `Block`/`Undo`;
- domain-block `silence` ignores severity and `reject_media`/`reject_reports` are not enforced on
  inbound ingest (`api/activitypub.rs:1184-1191`; `store/moderation.rs:536-542`);
- no live authorized-fetch peer has confirmed our `Signature`: the request is signed, the
  acceptance is not;
- `server-sdk/crates/federation` (`nodus-federation`) is not yet the verifier the server uses:
  `nodus-backend/crates/federation` duplicates it. The SDK crate validates the local `Host`
  authority and accepts PKCS#1 keys, but consolidating the backend copy is still open; until then
  the two differ on clock skew (5 min vs 12 min), body-less `GET` `Digest`, and the default signed
  `headers` list when `headers` is omitted;
- no RFC 9421 `Signature-Input` and no Ed25519 signing/verification; the SDK verifier accepts
  `hs2019` only as an RSA-SHA256 alias;
- voting on a remote poll is still refused (`422`), and `Article` objects still degrade to a bare
  `Note` (`apcore/note.rs:168-197`).

## Poll voting

Local polls are live: `GET /api/v1/polls/{id}` returns the poll document, and
`POST /api/v1/polls/{id}/votes` (Mastodon's form-encoded `choices[]`) records one vote per
account per option, so a retried vote never double-counts. An outbound status carrying a poll is
served as `Question` with `oneOf`/`anyOf`, option ids and `endTime` (`api/activitypub.rs`,
`status_object`), and a later `Update` carries the new tally. A poll on a remote status is
read-only: voting on it is refused with `422` "Validation failed: this poll belongs to another
instance" (`api/polls.rs:146-196`).

An inbound `Question` — or a `Note` whose `attachment` or inline `oneOf` carries one — is stored
as the same `poll`/`poll_vote` rows local polls use, with `oneOf`/`anyOf` (single vs multiple),
`endTime` mapped to `expires_at`, and the peer's per-option counts and `votersCount` kept in
`poll_tally`/`poll.voters_count` (`api/activitypub.rs:1780-1887`). `GET /api/v1/polls/{id}` serves
it, and a later `Update` replaces those counts instead of adding to them. A peer votes on a local
poll by replying to `{status_uri}#option-{index}`; `poll_votes::consume_reply` counts the vote
(one per account per option, with the visibility check) and the reply is not stored as a status.
Poll vote notifications are aggregated and sent to the poll's author (`api/poll_votes.rs:160-190`).

Still not implemented: casting a vote here for a poll that lives on another instance, and
`Article` fidelity.
