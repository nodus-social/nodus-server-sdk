//! Contract test for `GET /api/v1/nodus/capabilities`.
//!
//! The backend answers with `CapabilitiesDto { contract, features: Vec<String> }`, where
//! `features` is the same list `/api/v1/meta` publishes (`nodus-backend`
//! `crates/api/src/meta.rs::FEATURES`). This payload is that endpoint's real shape; it
//! failed to decode while `Capabilities::features` was a closed three-variant enum.

use nodus_performance_sdk::{CONTRACT_VERSION, Capabilities};

/// A real `/api/v1/nodus/capabilities` body: every feature the backend publishes.
const CAPABILITIES: &str = r#"
{
  "contract": "nodus-1",
  "features": [
    "feed_accounts",
    "events",
    "sync_token",
    "admin",
    "moderation",
    "scanners",
    "topology",
    "protocol",
    "remote_blocks",
    "polls",
    "batch",
    "appeals",
    "instance_rules",
    "moderation_rules",
    "media_quarantine",
    "block_lists",
    "moderation_stats",
    "remote_accounts",
    "warnings",
    "escalation",
    "federation_delivery",
    "domain_pauses",
    "settings_transfer",
    "report_forwarding",
    "account_deletion",
    "drive",
    "drive_share",
    "drive_attach",
    "favourites",
    "bookmarks",
    "conversations",
    "lists",
    "filters",
    "scheduled_statuses",
    "notifications",
    "announcements",
    "search",
    "directory",
    "markers",
    "preferences",
    "notification_settings",
    "streaming",
    "tags",
    "admin_overview",
    "admin_announcements",
    "admin_audit",
    "admin_domains",
    "admin_email",
    "admin_escalation",
    "admin_federation",
    "admin_protocol",
    "admin_replies",
    "admin_rules",
    "admin_scanners",
    "admin_settings",
    "admin_topology",
    "moderation_accounts",
    "moderation_appeals",
    "moderation_federation",
    "moderation_flags",
    "moderation_media",
    "moderation_registrations",
    "moderation_reports",
    "mutes",
    "blocks",
    "domain_blocks",
    "featured_tags",
    "pages",
    "exports",
    "style_public",
    "sessions",
    "two_factor",
    "push",
    "media_library",
    "libraries",
    "library_progress"
  ]
}
"#;

#[test]
fn a_real_capabilities_payload_decodes_and_round_trips() {
    let capabilities: Capabilities =
        serde_json::from_str(CAPABILITIES).expect("decode capabilities");
    assert_eq!(capabilities.contract, CONTRACT_VERSION);
    assert_eq!(capabilities.features.len(), 76);
    assert_eq!(
        capabilities.features.first().map(String::as_str),
        Some("feed_accounts")
    );
    assert_eq!(
        capabilities.features.last().map(String::as_str),
        Some("library_progress")
    );
    for name in [
        "batch",
        "events",
        "protocol",
        "admin_protocol",
        "drive_share",
        "library_progress",
    ] {
        assert!(
            capabilities.features.iter().any(|feature| feature == name),
            "missing advertised feature `{name}`"
        );
    }

    let encoded = serde_json::to_value(&capabilities).expect("encode capabilities");
    let original: serde_json::Value = serde_json::from_str(CAPABILITIES).expect("decode json");
    assert_eq!(encoded, original);
}

#[test]
fn a_capability_this_build_has_never_heard_of_is_kept() {
    let payload = r#"{"contract":"nodus-1","features":["batch","future_surface"]}"#;
    let capabilities: Capabilities = serde_json::from_str(payload).expect("decode capabilities");
    assert_eq!(
        capabilities.features,
        ["batch".to_owned(), "future_surface".to_owned()]
    );
}
