use super::Status;

const STATUS_WITH_EMOJI: &str = r#"{
    "id": "1",
    "created_at": "2026-01-02T03:04:05Z",
    "in_reply_to_id": null,
    "in_reply_to_account_id": null,
    "sensitive": false,
    "spoiler_text": "",
    "visibility": "public",
    "language": "en",
    "uri": "https://social.test/users/alice/statuses/1",
    "url": "https://social.test/@alice/1",
    "replies_count": 0,
    "reblogs_count": 0,
    "favourites_count": 0,
    "edited_at": null,
    "content": "<p>hello :ferris:</p>",
    "reblog": null,
    "account": {
        "id": "a1",
        "username": "alice",
        "acct": "alice",
        "display_name": "Alice",
        "locked": false,
        "bot": false,
        "discoverable": true,
        "group": false,
        "created_at": "2025-01-02T03:04:05Z",
        "note": "",
        "url": "https://social.test/@alice",
        "avatar": "https://social.test/avatar.png",
        "avatar_static": "https://social.test/avatar.png",
        "header": "https://social.test/header.png",
        "header_static": "https://social.test/header.png",
        "followers_count": 0,
        "following_count": 0,
        "statuses_count": 1,
        "last_status_at": null,
        "noindex": false,
        "emojis": [],
        "fields": [],
        "moved": null,
        "suspended": false,
        "limited": false
    },
    "media_attachments": [],
    "mentions": [],
    "tags": [],
    "emojis": [{
        "shortcode": "ferris",
        "url": "https://social.test/emoji/ferris.png",
        "static_url": "https://social.test/emoji/ferris.png",
        "visible_in_picker": true
    }],
    "card": null,
    "poll": null,
    "application": null,
    "favourited": false,
    "reblogged": false,
    "muted": false,
    "bookmarked": false
}"#;

#[test]
fn status_round_trips_emojis() {
    let status: Status =
        serde_json::from_str(STATUS_WITH_EMOJI).expect("status with emoji deserializes");
    assert_eq!(status.emojis.len(), 1);
    assert_eq!(status.emojis[0].shortcode, "ferris");

    let serialized = serde_json::to_value(&status).expect("status serializes");
    assert_eq!(serialized["emojis"][0]["shortcode"], "ferris");
}
