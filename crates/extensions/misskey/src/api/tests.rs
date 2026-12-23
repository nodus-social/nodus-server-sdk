use serde_json::json;

use super::*;

#[test]
fn visibility_uses_misskey_names() {
    assert_eq!(
        serde_json::to_string(&NoteVisibility::Home).expect("serialize"),
        "\"home\""
    );
    assert_eq!(
        serde_json::from_str::<NoteVisibility>("\"followers\"").expect("deserialize"),
        NoteVisibility::Followers
    );
}

#[test]
fn note_defaults_match_a_minimal_response() {
    let note: Note = serde_json::from_value(json!({
        "id": "9am0f01abc",
        "createdAt": "2026-01-01T00:00:00Z",
        "userId": "9am0f00xyz"
    }))
    .expect("minimal note");
    assert_eq!(note.visibility, NoteVisibility::Public);
    assert_eq!(note.files, Vec::<File>::new());
    assert!(note.reactions.is_empty());
}

#[test]
fn note_poll_keeps_response_shape() {
    let note: Note = serde_json::from_value(json!({
        "id": "9am0f01abc",
        "createdAt": "2026-01-01T00:00:00Z",
        "userId": "9am0f00xyz",
        "poll": {
            "choices": [{ "text": "a", "votes": 1 }, { "text": "b" }],
            "multiple": false,
            "expiresAt": "2026-01-02T00:00:00Z",
            "expired": false
        }
    }))
    .expect("note with poll");
    let poll = note.poll.expect("poll");
    assert_eq!(poll.choices.len(), 2);
    assert_eq!(poll.choices[0].votes, 1);
    assert_eq!(poll.expires_at.as_deref(), Some("2026-01-02T00:00:00Z"));
}

#[test]
fn file_reads_and_writes_type_as_the_mime_field() {
    let file: File = serde_json::from_value(json!({
        "id": "9am0f02file",
        "name": "photo.png",
        "type": "image/png",
        "mimeType": "image/png",
        "url": "https://misskey.example/files/1",
        "size": 1024,
        "isSensitive": false
    }))
    .expect("file");
    assert_eq!(file.kind.as_deref(), Some("image/png"));

    let value = serde_json::to_value(&file).expect("serialize file");
    assert_eq!(value["type"], "image/png");
    assert!(value.get("kind").is_none());
}

#[test]
fn create_request_accepts_misskey_poll_choices() {
    let request: CreateNoteRequest = serde_json::from_value(json!({
        "text": "which?",
        "poll": {
            "choices": ["a", "b"],
            "multiple": true,
            "expiredAfter": 86_400_000
        }
    }))
    .expect("create request");
    let poll = request.poll.as_ref().expect("poll");
    assert_eq!(poll.choices, vec!["a".to_owned(), "b".to_owned()]);
    assert!(poll.multiple);
    assert_eq!(poll.expired_after, Some(86_400_000));
    assert_eq!(poll.expires_at, None);

    let value = serde_json::to_value(&request).expect("serialize request");
    assert_eq!(value["poll"]["choices"], json!(["a", "b"]));
    assert_eq!(value["poll"]["expiredAfter"], json!(86_400_000));
}

#[test]
fn create_request_accepts_numeric_poll_expiry() {
    let request: CreateNoteRequest = serde_json::from_value(json!({
        "poll": {
            "choices": ["a", "b"],
            "expiresAt": 1_767_225_600_000_i64
        }
    }))
    .expect("create request");
    let poll = request.poll.expect("poll");
    assert_eq!(poll.expires_at, Some(1_767_225_600_000));
    assert_eq!(poll.expired_after, None);
}

#[test]
fn miauth_check_response_includes_user() {
    let response: MiAuthCheckResponse = serde_json::from_value(json!({
        "ok": true,
        "token": "abc",
        "user": {
            "id": "9am0f00xyz",
            "username": "alice",
            "avatarUrl": "https://misskey.example/avatar.png"
        }
    }))
    .expect("miauth response");
    assert!(response.ok);
    assert_eq!(response.token.as_deref(), Some("abc"));
    assert_eq!(
        response.user.as_ref().map(|user| user.username.as_str()),
        Some("alice")
    );

    let without_user: MiAuthCheckResponse =
        serde_json::from_value(json!({ "ok": false })).expect("failed check");
    assert!(without_user.user.is_none());
}
