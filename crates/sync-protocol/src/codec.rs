//! Wire compression negotiation, bounded frame encoding/decoding, and payload tier shaping.
//!
//! Binary WebSocket / WebTransport frames carry a 1-byte codec tag followed by the JSON
//! payload:
//! - `0x00`: uncompressed UTF-8 JSON (`identity`)
//! - `0x01`: Zstandard-compressed UTF-8 JSON (`zstd`)
//! - `0x02`: Gzip-compressed UTF-8 JSON (`gzip`)
//!
//! Decompression is strictly bounded to [`MAX_DECOMPRESSED_BYTES`] to prevent zip-bomb `DoS`.

use std::io::{Read as _, Write as _};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::types::{CompressionCodec, DeltaEvent, PayloadRef, PayloadTier};

/// Hard ceiling on decompressed frame or HTTP body size (`8 MiB`).
pub const MAX_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;

/// Hard inline payload cap for [`PayloadTier::InlineFull`] (`64 KiB`).
pub const INLINE_FULL_MAX_BYTES: usize = 64 * 1024;

/// Default minimum serialized frame size before applying compression (`1 KiB`).
pub const DEFAULT_MIN_COMPRESS_BYTES: usize = 1_024;

/// Error returned by frame or HTTP body compression/decompression helpers.
#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("empty binary frame (missing codec tag)")]
    EmptyFrame,
    #[error("unknown compression codec tag: {0:#04x}")]
    UnknownTag(u8),
    #[error("unsupported content encoding: {0}")]
    UnsupportedEncoding(String),
    #[error("decompressed payload exceeds {MAX_DECOMPRESSED_BYTES} byte limit")]
    DecompressedTooLarge,
    #[error("compression error: {0}")]
    Io(#[from] std::io::Error),
}

/// Picks the preferred codec supported by both `offered` and `supported` (`zstd > gzip > identity`).
pub fn negotiate_codec(
    offered: &[CompressionCodec],
    supported: &[CompressionCodec],
) -> CompressionCodec {
    for candidate in [
        CompressionCodec::Zstd,
        CompressionCodec::Gzip,
        CompressionCodec::Identity,
    ] {
        if offered.contains(&candidate) && supported.contains(&candidate) {
            return candidate;
        }
    }
    CompressionCodec::Identity
}

/// Parses an HTTP `Accept-Encoding` header and selects the best supported codec.
pub fn negotiate_accept_encoding(header_value: &str) -> CompressionCodec {
    let mut has_zstd = false;
    let mut has_gzip = false;
    for part in header_value.split(',') {
        let mut iter = part.split(';');
        let token = iter.next().map_or("", str::trim).to_ascii_lowercase();
        let zero_q = iter.any(|param| {
            let p = param.trim().to_ascii_lowercase();
            p == "q=0" || p == "q=0.0" || p == "q=0.00" || p == "q=0.000"
        });
        if zero_q {
            continue;
        }
        match token.as_str() {
            "zstd" => has_zstd = true,
            "gzip" => has_gzip = true,
            _ => {}
        }
    }
    if has_zstd {
        CompressionCodec::Zstd
    } else if has_gzip {
        CompressionCodec::Gzip
    } else {
        CompressionCodec::Identity
    }
}

/// Compresses `raw` bytes with `codec` when `raw.len() >= min_compress_bytes`.
///
/// Returns `(effective_codec, bytes)`. Falls back to `Identity` when compression is
/// disabled, payload is small, or the compressed output is not smaller than `raw`.
pub fn compress_bytes(
    raw: &[u8],
    codec: CompressionCodec,
    min_compress_bytes: usize,
) -> Result<(CompressionCodec, Vec<u8>), CodecError> {
    if codec == CompressionCodec::Identity || raw.len() < min_compress_bytes {
        return Ok((CompressionCodec::Identity, raw.to_vec()));
    }
    let compressed = match codec {
        CompressionCodec::Identity => unreachable!(),
        CompressionCodec::Zstd => zstd::encode_all(raw, 3)?,
        CompressionCodec::Gzip => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(raw)?;
            encoder.finish()?
        }
    };
    if compressed.len() < raw.len() {
        Ok((codec, compressed))
    } else {
        Ok((CompressionCodec::Identity, raw.to_vec()))
    }
}

/// Decompresses `bytes` encoded with `codec`, enforcing [`MAX_DECOMPRESSED_BYTES`].
pub fn decompress_bytes(bytes: &[u8], codec: CompressionCodec) -> Result<Vec<u8>, CodecError> {
    match codec {
        CompressionCodec::Identity => {
            if bytes.len() > MAX_DECOMPRESSED_BYTES {
                return Err(CodecError::DecompressedTooLarge);
            }
            Ok(bytes.to_vec())
        }
        CompressionCodec::Zstd => {
            let decoder = zstd::Decoder::new(bytes)?;
            read_bounded(decoder)
        }
        CompressionCodec::Gzip => {
            let decoder = GzDecoder::new(bytes);
            read_bounded(decoder)
        }
    }
}

fn read_bounded<R: std::io::Read>(reader: R) -> Result<Vec<u8>, CodecError> {
    let cap = u64::try_from(MAX_DECOMPRESSED_BYTES).unwrap_or(u64::MAX) + 1;
    let mut out = Vec::new();
    reader.take(cap).read_to_end(&mut out)?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(CodecError::DecompressedTooLarge);
    }
    Ok(out)
}

/// Encodes a JSON frame into a tagged binary WS/WebTransport frame.
pub fn encode_ws_frame(
    raw_json: &[u8],
    codec: CompressionCodec,
    min_compress_bytes: usize,
) -> Result<(CompressionCodec, Vec<u8>), CodecError> {
    let (used, body) = compress_bytes(raw_json, codec, min_compress_bytes)?;
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(used.frame_tag());
    out.extend_from_slice(&body);
    Ok((used, out))
}

/// Decodes a tagged binary WS/WebTransport frame into raw JSON bytes.
pub fn decode_ws_frame(frame: &[u8]) -> Result<(CompressionCodec, Vec<u8>), CodecError> {
    let (&tag, payload) = frame.split_first().ok_or(CodecError::EmptyFrame)?;
    let codec = CompressionCodec::from_frame_tag(tag).ok_or(CodecError::UnknownTag(tag))?;
    let raw = decompress_bytes(payload, codec)?;
    Ok((codec, raw))
}

/// Computes lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Shapes `event` according to `tier` and `max_inline_bytes`.
///
/// Security invariant (`INV-SYNC-06`): relayed events without an `origin_proof` are
/// **always** forced to [`PayloadTier::RefOnly`] so peers treat them strictly as hints
/// and verify/fetch directly from the authoritative origin.
pub fn apply_payload_tier(
    mut event: DeltaEvent,
    tier: PayloadTier,
    max_inline_bytes: usize,
) -> DeltaEvent {
    let force_ref_only = event
        .relay
        .as_ref()
        .is_some_and(|relay| relay.origin_proof.is_none());

    let effective_tier = if force_ref_only {
        PayloadTier::RefOnly
    } else {
        tier
    };
    let effective_cap = match effective_tier {
        PayloadTier::RefOnly => 0,
        PayloadTier::InlineCompact => max_inline_bytes,
        PayloadTier::InlineFull => max_inline_bytes.max(INLINE_FULL_MAX_BYTES),
    };

    if event.idempotency_key.is_none() {
        event.idempotency_key = Some(event.compute_idempotency_key());
    }

    if event.payload.is_null() {
        return event;
    }

    let serialized = serde_json::to_vec(&event.payload).unwrap_or_default();
    let should_spill = match effective_tier {
        PayloadTier::RefOnly => true,
        PayloadTier::InlineCompact | PayloadTier::InlineFull => serialized.len() > effective_cap,
    };

    if should_spill {
        event.payload_ref = Some(PayloadRef {
            entity_kind: event.entity_kind,
            entity_uri: event.entity_uri.clone(),
            version: event.version,
            byte_size: serialized.len() as u64,
            sha256: sha256_hex(&serialized),
        });
        event.payload = Value::Null;
    }
    event
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{EntityKind, RelayMeta, SyncOp, SyncScope};
    use chrono::{Duration, Utc};
    use serde_json::json;

    #[test]
    fn negotiates_zstd_over_gzip_over_identity() {
        assert_eq!(
            negotiate_codec(
                &[
                    CompressionCodec::Identity,
                    CompressionCodec::Gzip,
                    CompressionCodec::Zstd
                ],
                &[CompressionCodec::Gzip, CompressionCodec::Zstd]
            ),
            CompressionCodec::Zstd
        );
        assert_eq!(
            negotiate_codec(
                &[CompressionCodec::Gzip, CompressionCodec::Identity],
                &[CompressionCodec::Zstd, CompressionCodec::Gzip]
            ),
            CompressionCodec::Gzip
        );
        assert_eq!(
            negotiate_codec(&[CompressionCodec::Zstd], &[CompressionCodec::Gzip]),
            CompressionCodec::Identity
        );
        assert_eq!(
            negotiate_accept_encoding("gzip, zstd;q=1.0, br"),
            CompressionCodec::Zstd
        );
        assert_eq!(
            negotiate_accept_encoding("zstd;q=0, gzip"),
            CompressionCodec::Gzip
        );
        assert_eq!(
            negotiate_accept_encoding("identity"),
            CompressionCodec::Identity
        );
    }

    #[test]
    fn binary_ws_frame_round_trips_zstd_gzip_and_small_identity() {
        let large = json!({
            "content": "hello nodus sync ".repeat(200),
            "tags": ["rust", "activitypub", "sync"]
        });
        let raw = serde_json::to_vec(&large).expect("serialize");

        for codec in [CompressionCodec::Zstd, CompressionCodec::Gzip] {
            let (used, frame) = encode_ws_frame(&raw, codec, 128).expect("encode");
            assert_eq!(used, codec);
            assert!(frame.len() < raw.len());
            let (decoded_codec, decoded) = decode_ws_frame(&frame).expect("decode");
            assert_eq!(decoded_codec, codec);
            assert_eq!(decoded, raw);
        }

        // Small frames skip compression.
        let small = br#"{"type":"pong"}"#;
        let (used, frame) = encode_ws_frame(small, CompressionCodec::Zstd, 1024).expect("encode");
        assert_eq!(used, CompressionCodec::Identity);
        let (_, decoded) = decode_ws_frame(&frame).expect("decode");
        assert_eq!(decoded, small);

        // Unknown tag is rejected.
        assert!(matches!(
            decode_ws_frame(&[0x7f, 1, 2]),
            Err(CodecError::UnknownTag(0x7f))
        ));
    }

    #[test]
    fn unsigned_relay_forces_ref_only_and_compact_spills_large_payload() {
        let now = Utc::now();
        let make_event = |payload: Value, relay: Option<RelayMeta>| DeltaEvent {
            seq: 9,
            occurred_at: now,
            scope: SyncScope::Statuses,
            op: SyncOp::Upsert,
            entity_kind: EntityKind::Status,
            entity_uri: "https://origin.example/s/9".to_owned(),
            actor_uri: Some("https://origin.example/u/a".to_owned()),
            origin_host: "origin.example".to_owned(),
            version: 4,
            payload,
            payload_ref: None,
            relay,
            idempotency_key: None,
        };

        // Compact keeps small payload inline.
        let small = apply_payload_tier(
            make_event(json!({"text": "hi"}), None),
            PayloadTier::InlineCompact,
            1024,
        );
        assert!(small.payload_ref.is_none());
        assert_eq!(small.payload, json!({"text": "hi"}));
        assert!(small.idempotency_key.is_some());

        // Compact spills oversized payload.
        let big = apply_payload_tier(
            make_event(json!({"text": "x".repeat(2048)}), None),
            PayloadTier::InlineCompact,
            256,
        );
        assert!(big.payload.is_null());
        let r = big.payload_ref.expect("spilled ref");
        assert!(r.byte_size > 2000);
        assert_eq!(r.sha256.len(), 64);

        // Unsigned relay forces ref_only even under InlineFull.
        let unsigned_relay = RelayMeta {
            hop_count: 1,
            max_hops: 2,
            expires_at: now + Duration::minutes(5),
            origin_seq: 9,
            via: vec!["relay.example".to_owned()],
            dedup_hint: RelayMeta::compute_dedup_hint(
                "origin.example",
                EntityKind::Status,
                "https://origin.example/s/9",
                4,
            ),
            origin_proof: None,
        };
        let forced = apply_payload_tier(
            make_event(json!({"text": "spoof?"}), Some(unsigned_relay)),
            PayloadTier::InlineFull,
            65_536,
        );
        assert!(forced.payload.is_null());
        assert!(forced.payload_ref.is_some());
    }
}
