use serde_json::json;

use super::*;

#[test]
fn reads_real_misskey_question_and_quote_fields() {
    let note = Note::from_json(&json!({
        "id": "https://misskey.example/notes/1",
        "type": "Question",
        "content": "<p>which?</p>",
        "_misskey_content": "which?",
        "oneOf": [
            { "type": "Note", "name": "a" },
            { "type": "Note", "name": "b" }
        ],
        "anyOf": null,
        "endTime": "2026-01-02T00:00:00Z",
        "_misskey_quote": "https://misskey.example/notes/0"
    }))
    .expect("question note");
    let extensions = MisskeyExtensions::from_note(&note);
    assert_eq!(extensions.content.as_deref(), Some("which?"));
    assert_eq!(
        extensions.quote.as_deref(),
        Some("https://misskey.example/notes/0")
    );
    let question = extensions.question.expect("question poll");
    let choices = question["oneOf"].as_array().expect("oneOf array");
    assert_eq!(choices.len(), 2);
    assert_eq!(question["endTime"], "2026-01-02T00:00:00Z");
    assert!(question.get("anyOf").is_none());
}

#[test]
fn reads_quote_url_when_misskey_quote_is_absent() {
    let note = Note::from_json(&json!({
        "id": "https://pleroma.example/notes/1",
        "type": "Note",
        "content": "<p>quote</p>",
        "quoteUrl": "https://other.example/notes/0"
    }))
    .expect("quote note");
    let extensions = MisskeyExtensions::from_note(&note);
    assert_eq!(
        extensions.quote.as_deref(),
        Some("https://other.example/notes/0")
    );
}

#[test]
fn applying_extensions_writes_question_type_and_quote() {
    let mut value = json!({
        "id": "https://misskey.example/notes/1",
        "type": "Note",
        "content": "<p>safe</p>"
    });
    MisskeyExtensions {
        content: Some("source".into()),
        question: Some(json!({
            "oneOf": [{ "type": "Note", "name": "a" }],
            "endTime": "2026-01-02T00:00:00Z"
        })),
        quote: Some("https://misskey.example/notes/0".into()),
    }
    .apply(&mut value);
    assert_eq!(value["content"], "<p>safe</p>");
    assert_eq!(value["_misskey_content"], "source");
    assert_eq!(value["type"], "Question");
    assert_eq!(value["oneOf"][0]["name"], "a");
    assert_eq!(value["endTime"], "2026-01-02T00:00:00Z");
    assert_eq!(value["_misskey_quote"], "https://misskey.example/notes/0");
    assert_eq!(value["quoteUrl"], "https://misskey.example/notes/0");
    assert!(value.get("question").is_none());
    assert!(value.get("renote").is_none());
}

#[test]
fn announce_is_the_misskey_renote() {
    let activity = Activity::from_json(&json!({
        "id": "https://misskey.example/users/a#announces/1",
        "type": "Announce",
        "actor": "https://misskey.example/users/a",
        "object": "https://misskey.example/notes/0"
    }))
    .expect("announce");
    assert_eq!(activity.kind, ActivityKind::Announce);
}

#[test]
fn reactions_come_from_like_and_emoji_react() {
    let like = Activity::from_json(&json!({
        "id": "https://misskey.example/users/a#likes/1",
        "type": "Like",
        "actor": "https://misskey.example/users/a",
        "object": "https://other.example/notes/1",
        "_misskey_reaction": "👍"
    }))
    .expect("like");
    assert_eq!(
        MisskeyExtensions::reaction(&like)
            .expect("reaction")
            .as_str(),
        "👍"
    );

    let emoji_react = Activity::from_json(&json!({
        "id": "https://pleroma.example/users/a#emoji_reacts/1",
        "type": "EmojiReact",
        "actor": "https://pleroma.example/users/a",
        "object": "https://other.example/notes/1",
        "content": ":blobcat@remote.example:"
    }))
    .expect("emoji react");
    assert_eq!(
        MisskeyExtensions::reaction(&emoji_react)
            .expect("custom reaction")
            .shortcode(),
        Some("blobcat@remote.example")
    );
}

#[test]
fn plain_like_and_invalid_reaction_carry_no_reaction() {
    let favourite = Activity::from_json(&json!({
        "type": "Like",
        "actor": "https://mastodon.example/users/a",
        "object": "https://other.example/notes/1"
    }))
    .expect("favourite");
    assert!(MisskeyExtensions::reaction(&favourite).is_none());

    let invalid = Activity::from_json(&json!({
        "type": "EmojiReact",
        "actor": "https://remote.example/users/a",
        "object": "https://other.example/notes/1",
        "content": "<script>"
    }))
    .expect("emoji react");
    assert!(MisskeyExtensions::reaction(&invalid).is_none());
}
