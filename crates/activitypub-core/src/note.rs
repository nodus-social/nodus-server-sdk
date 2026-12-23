//! A public note, reduced to what a card draws.

use std::fmt;

use serde_json::{Map, Value, json};

use crate::Error;
use crate::actor::{
    Emoji, audience, emojis, items, link, object_id, parse_emoji, string, total_items,
};
use crate::context::activity_context;

/// A note attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// Object type, e.g. `Image`, `Video`, `Document`.
    pub kind: String,
    /// Full media URL.
    pub url: String,
    /// Preview image, when the origin gives one.
    pub preview_url: Option<String>,
    /// Alt text.
    pub description: Option<String>,
    /// MIME type, e.g. `image/png` or `audio/mpeg`.
    pub media_type: Option<String>,
    /// Blurhash placeholder for the media.
    pub blurhash: Option<String>,
    /// Mastodon `focalPoint` list, preserved as published.
    pub focal_point: Option<Value>,
    /// Pixel width, when known.
    pub width: Option<u32>,
    /// Pixel height, when known.
    pub height: Option<u32>,
    /// Properties this crate does not model, preserved for a lossless round trip.
    pub extra: Map<String, Value>,
}

const ATTACHMENT_KEYS: &[&str] = &[
    "type",
    "url",
    "mediaType",
    "blurhash",
    "focalPoint",
    "icon",
    "name",
    "width",
    "height",
];

impl Attachment {
    /// The ActivityStreams document for this attachment.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut map = self.extra.clone();
        map.insert("type".to_owned(), json!(self.kind));
        map.insert("url".to_owned(), json!(self.url));
        if let Some(media_type) = &self.media_type {
            map.insert("mediaType".to_owned(), json!(media_type));
        }
        if let Some(blurhash) = &self.blurhash {
            map.insert("blurhash".to_owned(), json!(blurhash));
        }
        if let Some(focal_point) = &self.focal_point {
            map.insert("focalPoint".to_owned(), focal_point.clone());
        }
        if let Some(preview) = &self.preview_url {
            map.insert(
                "icon".to_owned(),
                json!({ "type": "Image", "url": preview }),
            );
        }
        if let Some(description) = &self.description {
            map.insert("name".to_owned(), json!(description));
        }
        if let Some(width) = self.width {
            map.insert("width".to_owned(), json!(width));
        }
        if let Some(height) = self.height {
            map.insert("height".to_owned(), json!(height));
        }
        Value::Object(map)
    }
}

/// A `Mention` tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mention {
    /// Mentioned actor id (`href`).
    pub href: String,
    /// Display handle, e.g. `@bob@remote`, when the origin publishes it.
    pub name: Option<String>,
}

impl Mention {
    /// The ActivityStreams `Mention` tag.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("type".to_owned(), json!("Mention"));
        map.insert("href".to_owned(), json!(self.href));
        if let Some(name) = &self.name {
            map.insert("name".to_owned(), json!(name));
        }
        Value::Object(map)
    }
}

impl fmt::Display for Mention {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.href)
    }
}

/// A public note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// Canonical object id.
    pub id: String,
    /// ActivityPub type, e.g. `Note`, `Question`, `Article`.
    pub kind: String,
    /// Human page URL.
    pub url: String,
    /// HTML body.
    pub content: String,
    /// RFC 3339 publication time.
    pub published: String,
    /// Whether the body or media needs a click.
    pub sensitive: bool,
    /// Content warning / subject.
    pub summary: String,
    /// Media, in display order.
    pub attachments: Vec<Attachment>,
    /// Custom emoji in the body.
    pub emojis: Vec<Emoji>,
    /// Parent note id, when this is a reply.
    pub in_reply_to: Option<String>,
    /// Replies collection URL.
    pub replies: Option<String>,
    /// Reply count when the origin publishes it.
    pub replies_count: u64,
    /// Author actor id.
    pub attributed_to: Option<String>,
    /// Primary audience.
    pub to: Vec<String>,
    /// Secondary audience (usually the author's followers collection).
    pub cc: Vec<String>,
    /// Mentions, rendered as `Mention` tags.
    pub mentions: Vec<Mention>,
    /// Properties this crate does not model, preserved for a lossless round trip.
    pub extra: Map<String, Value>,
}

const NOTE_KEYS: &[&str] = &[
    "@context",
    "id",
    "type",
    "url",
    "content",
    "published",
    "sensitive",
    "summary",
    "attachment",
    "tag",
    "inReplyTo",
    "replies",
    "attributedTo",
    "to",
    "cc",
];

impl Note {
    /// Parse a `Note`, or the `object` of a `Create` or `Update`.
    ///
    /// # Errors
    /// [`Error::Object`] when there is no id.
    pub fn from_json(value: &Value) -> Result<Self, Error> {
        let object = if matches!(
            value.get("type").and_then(Value::as_str),
            Some("Create" | "Update")
        ) {
            value
                .get("object")
                .ok_or_else(|| Error::Object("activity has no object".into()))?
        } else {
            value
        };
        let id = string(object.get("id")).ok_or_else(|| Error::Object("note has no id".into()))?;
        let url = link(object.get("url")).unwrap_or_else(|| id.clone());
        let tag = object.get("tag");
        let mut extra = crate::extra_fields(object, NOTE_KEYS);
        let extra_tags = unmodeled_tags(tag);
        if !extra_tags.is_empty() {
            extra.insert("tag".to_owned(), Value::Array(extra_tags));
        }
        Ok(Self {
            id,
            kind: string(object.get("type")).unwrap_or_else(|| "Note".to_owned()),
            url,
            content: string(object.get("content")).unwrap_or_default(),
            published: string(object.get("published")).unwrap_or_default(),
            sensitive: object
                .get("sensitive")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            summary: string(object.get("summary")).unwrap_or_default(),
            attachments: attachments(object.get("attachment")),
            emojis: emojis(tag),
            in_reply_to: object_id(object.get("inReplyTo")),
            replies: object_id(object.get("replies")),
            replies_count: total_items(object.get("replies")),
            attributed_to: object_id(object.get("attributedTo")),
            to: audience(object.get("to")),
            cc: audience(object.get("cc")),
            mentions: mentions(tag),
            extra,
        })
    }

    /// The `Note` object an instance serves at its canonical URL.
    ///
    /// Empty optional fields are omitted, not sent as `""`: Mastodon renders an empty
    /// `summary` as a content warning with no text and hides the body behind it.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.extend(
            self.extra
                .iter()
                .filter(|(key, _)| key.as_str() != "tag")
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        map.insert("@context".to_owned(), activity_context());
        map.insert("id".to_owned(), json!(self.id));
        map.insert("type".to_owned(), json!(self.kind));
        map.insert("url".to_owned(), json!(self.url));
        map.insert("content".to_owned(), json!(self.content));
        map.insert("published".to_owned(), json!(self.published));
        map.insert("sensitive".to_owned(), json!(self.sensitive));
        map.insert("to".to_owned(), json!(self.to));
        map.insert("cc".to_owned(), json!(self.cc));
        if let Some(author) = &self.attributed_to {
            map.insert("attributedTo".to_owned(), json!(author));
        }
        if !self.summary.is_empty() {
            map.insert("summary".to_owned(), json!(self.summary));
        }
        if let Some(parent) = &self.in_reply_to {
            map.insert("inReplyTo".to_owned(), json!(parent));
        }
        match (&self.replies, self.replies_count) {
            (Some(replies), 0) => {
                map.insert("replies".to_owned(), json!(replies));
            }
            (Some(replies), count) => {
                map.insert(
                    "replies".to_owned(),
                    json!({
                        "id": replies,
                        "type": "Collection",
                        "totalItems": count,
                    }),
                );
            }
            (None, 0) => {}
            (None, count) => {
                map.insert(
                    "replies".to_owned(),
                    json!({
                        "type": "Collection",
                        "totalItems": count,
                    }),
                );
            }
        }
        if !self.attachments.is_empty() {
            map.insert(
                "attachment".to_owned(),
                Value::Array(self.attachments.iter().map(Attachment::to_json).collect()),
            );
        }
        let extra_tags = items(self.extra.get("tag"));
        let mut tags =
            Vec::with_capacity(self.emojis.len() + self.mentions.len() + extra_tags.len());
        for emoji in &self.emojis {
            tags.push(emoji.to_json());
        }
        for mention in &self.mentions {
            tags.push(mention.to_json());
        }
        tags.extend(extra_tags.iter().cloned());
        if !tags.is_empty() {
            map.insert("tag".to_owned(), Value::Array(tags));
        }
        Value::Object(map)
    }

    /// The content warning, if any.
    #[must_use]
    pub fn warning(&self) -> Option<&str> {
        (!self.summary.is_empty()).then_some(self.summary.as_str())
    }
}

fn attachments(value: Option<&Value>) -> Vec<Attachment> {
    items(value)
        .iter()
        .filter_map(|item| {
            let url = link(item.get("url"))?;
            Some(Attachment {
                kind: string(item.get("type")).unwrap_or_else(|| "Document".to_owned()),
                url,
                preview_url: item.get("icon").and_then(|icon| link(Some(icon))),
                description: string(item.get("name")),
                media_type: string(item.get("mediaType")),
                blurhash: string(item.get("blurhash")),
                focal_point: item.get("focalPoint").filter(|v| !v.is_null()).cloned(),
                width: item
                    .get("width")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok()),
                height: item
                    .get("height")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok()),
                extra: crate::extra_fields(item, ATTACHMENT_KEYS),
            })
        })
        .collect()
}

fn parse_mention(item: &Value) -> Option<Mention> {
    if item.get("type").and_then(Value::as_str) != Some("Mention") {
        return None;
    }
    Some(Mention {
        href: object_id(item.get("href"))?,
        name: string(item.get("name")),
    })
}

fn mentions(value: Option<&Value>) -> Vec<Mention> {
    items(value).iter().filter_map(parse_mention).collect()
}

fn unmodeled_tags(value: Option<&Value>) -> Vec<Value> {
    items(value)
        .iter()
        .filter(|item| parse_emoji(item).is_none() && parse_mention(item).is_none())
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::PUBLIC;

    #[test]
    fn replies_count_survives_json_round_trip() {
        let raw = json!({
            "id": "https://a.example/notes/1",
            "type": "Note",
            "content": "<p>hello</p>",
            "replies": {
                "id": "https://a.example/notes/1/replies",
                "type": "Collection",
                "totalItems": 7
            }
        });
        let note = Note::from_json(&raw).expect("parse note");
        assert_eq!(
            note.replies.as_deref(),
            Some("https://a.example/notes/1/replies")
        );
        assert_eq!(note.replies_count, 7);

        let round_tripped = Note::from_json(&note.to_json()).expect("round trip");
        assert_eq!(round_tripped.replies, note.replies);
        assert_eq!(round_tripped.replies_count, 7);

        let count_only = json!({
            "id": "https://a.example/notes/1b",
            "type": "Note",
            "content": "<p>hello</p>",
            "replies": {
                "type": "Collection",
                "totalItems": 3
            }
        });
        let count_only_note = Note::from_json(&count_only).expect("parse count-only replies");
        assert_eq!(count_only_note.replies, None);
        assert_eq!(count_only_note.replies_count, 3);
        let round_tripped_count_only =
            Note::from_json(&count_only_note.to_json()).expect("round trip count-only");
        assert_eq!(round_tripped_count_only, count_only_note);

        let zero_replies = json!({
            "id": "https://a.example/notes/1c",
            "type": "Note",
            "content": "<p>hello</p>",
            "replies": "https://a.example/notes/1c/replies"
        });
        let zero_note = Note::from_json(&zero_replies).expect("parse string replies");
        assert_eq!(
            zero_note.to_json()["replies"],
            "https://a.example/notes/1c/replies"
        );
    }

    #[test]
    fn hashtag_tags_survive_round_trip_alongside_emojis_and_mentions() {
        let raw = json!({
            "id": "https://a.example/notes/2",
            "type": "Note",
            "content": "<p>hello #rust</p>",
            "tag": [
                {
                    "type": "Emoji",
                    "name": ":ferris:",
                    "icon": { "type": "Image", "url": "https://a.example/emoji/ferris.png" }
                },
                {
                    "type": "Mention",
                    "href": "https://b.example/users/bob"
                },
                {
                    "type": "Hashtag",
                    "href": "https://a.example/tags/rust",
                    "name": "#rust"
                }
            ]
        });
        let note = Note::from_json(&raw).expect("parse note");
        assert_eq!(note.emojis.len(), 1);
        assert_eq!(
            note.mentions,
            vec![Mention {
                href: "https://b.example/users/bob".into(),
                name: None,
            }]
        );

        let serialized = note.to_json();
        let round_tripped = Note::from_json(&serialized).expect("round trip");
        assert_eq!(round_tripped, note);

        let tags = serialized["tag"].as_array().expect("tag array");
        assert!(tags.iter().any(|t| {
            t.get("type").and_then(Value::as_str) == Some("Hashtag")
                && t.get("name").and_then(Value::as_str) == Some("#rust")
        }));
    }

    #[test]
    fn embedded_reply_author_and_audience_references_use_canonical_ids() {
        let raw = json!({
            "id": "https://a.example/notes/10",
            "type": "Note",
            "content": "<p>reply</p>",
            "url": {
                "id": "https://a.example/notes/10",
                "url": "https://a.example/@alice/10"
            },
            "inReplyTo": {
                "id": "https://b.example/notes/9",
                "type": "Note",
                "url": "https://b.example/@bob/9"
            },
            "attributedTo": {
                "id": "https://a.example/users/alice",
                "type": "Person",
                "url": "https://a.example/@alice"
            },
            "replies": {
                "id": "https://a.example/notes/10/replies",
                "type": "Collection",
                "url": "https://a.example/@alice/10/replies",
                "totalItems": 4
            },
            "to": [
                {
                    "id": PUBLIC,
                    "url": "https://a.example/public"
                }
            ],
            "cc": {
                "id": "https://a.example/users/alice/followers",
                "url": "https://a.example/@alice/followers"
            },
            "tag": {
                "type": "Mention",
                "href": {
                    "id": "https://b.example/users/bob",
                    "url": "https://b.example/@bob"
                }
            }
        });
        let note = Note::from_json(&raw).expect("parse note");
        assert_eq!(note.url, "https://a.example/@alice/10");
        assert_eq!(
            note.in_reply_to.as_deref(),
            Some("https://b.example/notes/9")
        );
        assert_eq!(
            note.attributed_to.as_deref(),
            Some("https://a.example/users/alice")
        );
        assert_eq!(
            note.replies.as_deref(),
            Some("https://a.example/notes/10/replies")
        );
        assert_eq!(note.replies_count, 4);
        assert_eq!(note.to, vec![PUBLIC.to_owned()]);
        assert_eq!(
            note.cc,
            vec!["https://a.example/users/alice/followers".to_owned()]
        );
        assert_eq!(
            note.mentions,
            vec![Mention {
                href: "https://b.example/users/bob".to_owned(),
                name: None,
            }]
        );
    }

    #[test]
    fn create_with_embedded_note_uses_canonical_references() {
        let raw = json!({
            "id": "https://a.example/activities/create-1",
            "type": "Create",
            "actor": "https://a.example/users/alice",
            "object": {
                "id": "https://a.example/notes/11",
                "type": "Note",
                "content": "<p>hello</p>",
                "url": "https://a.example/@alice/11",
                "attributedTo": {
                    "id": "https://a.example/users/alice",
                    "url": "https://a.example/@alice"
                },
                "to": [
                    {
                        "id": PUBLIC,
                        "url": "https://a.example/public"
                    }
                ]
            }
        });
        let note = Note::from_json(&raw).expect("parse create note");
        assert_eq!(note.id, "https://a.example/notes/11");
        assert_eq!(note.url, "https://a.example/@alice/11");
        assert_eq!(
            note.attributed_to.as_deref(),
            Some("https://a.example/users/alice")
        );
        assert_eq!(note.to, vec![PUBLIC.to_owned()]);
    }

    #[test]
    fn note_accepts_single_object_attachment_tags_and_link_audience() {
        let raw = json!({
            "id": "https://a.example/notes/3",
            "type": "Note",
            "content": "<p>media</p>",
            "attachment": {
                "type": "Image",
                "url": "https://a.example/media/1.png",
                "name": "alt"
            },
            "tag": {
                "type": "Mention",
                "href": "https://b.example/users/bob"
            },
            "to": [
                { "type": "Link", "href": PUBLIC }
            ],
            "cc": { "id": "https://a.example/users/alice/followers" }
        });
        let note = Note::from_json(&raw).expect("parse note");
        assert_eq!(note.attachments.len(), 1);
        assert_eq!(note.attachments[0].url, "https://a.example/media/1.png");
        assert_eq!(
            note.mentions,
            vec![Mention {
                href: "https://b.example/users/bob".into(),
                name: None,
            }]
        );
        assert_eq!(note.to, vec![PUBLIC]);
        assert_eq!(note.cc, vec!["https://a.example/users/alice/followers"]);

        let emoji_single = json!({
            "id": "https://a.example/notes/4",
            "type": "Note",
            "content": "<p>:ferris:</p>",
            "tag": {
                "type": "Emoji",
                "name": ":ferris:",
                "icon": { "type": "Image", "url": "https://a.example/emoji/ferris.png" }
            }
        });
        let note_emoji = Note::from_json(&emoji_single).expect("parse emoji note");
        assert_eq!(note_emoji.emojis.len(), 1);
        assert_eq!(note_emoji.emojis[0].shortcode, ":ferris:");

        let hashtag_single = json!({
            "id": "https://a.example/notes/5",
            "type": "Note",
            "content": "<p>#rust</p>",
            "tag": {
                "type": "Hashtag",
                "href": "https://a.example/tags/rust",
                "name": "#rust"
            }
        });
        let note_hashtag = Note::from_json(&hashtag_single).expect("parse hashtag note");
        let serialized_hashtag = note_hashtag.to_json();
        assert_eq!(serialized_hashtag["tag"][0]["type"], "Hashtag");
        assert_eq!(
            Note::from_json(&serialized_hashtag).expect("round trip hashtag"),
            note_hashtag
        );
    }

    #[test]
    fn question_and_article_types_survive_round_trip() {
        let question = json!({
            "id": "https://a.example/notes/poll-1",
            "type": "Question",
            "content": "<p>which?</p>",
            "oneOf": [
                { "type": "Note", "name": "a" },
                { "type": "Note", "name": "b" }
            ],
            "endTime": "2026-01-08T00:00:00Z"
        });
        let note = Note::from_json(&question).expect("parse question");
        assert_eq!(note.kind, "Question");
        assert_eq!(
            note.extra.get("endTime"),
            Some(&json!("2026-01-08T00:00:00Z"))
        );
        let serialized = note.to_json();
        assert_eq!(serialized["type"], "Question");
        assert_eq!(serialized["oneOf"], question["oneOf"]);
        assert_eq!(Note::from_json(&serialized).expect("round trip"), note);

        let article = json!({
            "id": "https://a.example/notes/article-1",
            "type": "Article",
            "content": "<p>long form</p>"
        });
        let note = Note::from_json(&article).expect("parse article");
        assert_eq!(note.kind, "Article");
        assert_eq!(note.to_json()["type"], "Article");
        assert_eq!(
            Note::from_json(&note.to_json()).expect("round trip article"),
            note
        );
    }

    #[test]
    fn update_activity_object_is_unwrapped_and_round_trips() {
        let raw = json!({
            "id": "https://a.example/activities/update-1",
            "type": "Update",
            "actor": "https://a.example/users/alice",
            "object": {
                "id": "https://a.example/notes/1",
                "type": "Note",
                "content": "<p>edited</p>"
            }
        });
        let note = Note::from_json(&raw).expect("parse update note");
        assert_eq!(note.id, "https://a.example/notes/1");
        assert_eq!(note.content, "<p>edited</p>");
        assert_eq!(note.kind, "Note");
        assert_eq!(Note::from_json(&note.to_json()).expect("round trip"), note);
    }

    #[test]
    fn attachment_metadata_survives_round_trip() {
        let raw = json!({
            "id": "https://a.example/notes/media-1",
            "type": "Note",
            "content": "<p>media</p>",
            "attachment": [{
                "type": "Document",
                "url": "https://a.example/media/1.mp3",
                "mediaType": "audio/mpeg",
                "blurhash": "LEHV6nWB2yk8pyo0adR*.7kCMdnj",
                "focalPoint": [-0.5, 0.5],
                "name": "episode",
                "width": 640,
                "height": 480,
                "custom": "kept"
            }]
        });
        let note = Note::from_json(&raw).expect("parse note");
        let attachment = &note.attachments[0];
        assert_eq!(attachment.kind, "Document");
        assert_eq!(attachment.media_type.as_deref(), Some("audio/mpeg"));
        assert_eq!(
            attachment.blurhash.as_deref(),
            Some("LEHV6nWB2yk8pyo0adR*.7kCMdnj")
        );
        assert_eq!(attachment.focal_point, Some(json!([-0.5, 0.5])));
        assert_eq!(attachment.extra.get("custom"), Some(&json!("kept")));

        let serialized = note.to_json();
        let serialized_attachment = &serialized["attachment"][0];
        assert_eq!(serialized_attachment["mediaType"], "audio/mpeg");
        assert_eq!(
            serialized_attachment["blurhash"],
            "LEHV6nWB2yk8pyo0adR*.7kCMdnj"
        );
        assert_eq!(serialized_attachment["focalPoint"], json!([-0.5, 0.5]));
        assert_eq!(serialized_attachment["custom"], "kept");
        assert_eq!(Note::from_json(&serialized).expect("round trip"), note);
    }

    #[test]
    fn mention_name_survives_round_trip() {
        let raw = json!({
            "id": "https://a.example/notes/mention-1",
            "type": "Note",
            "content": "<p>@bob@remote hi</p>",
            "tag": [{
                "type": "Mention",
                "href": "https://remote.example/users/bob",
                "name": "@bob@remote"
            }]
        });
        let note = Note::from_json(&raw).expect("parse note");
        assert_eq!(
            note.mentions,
            vec![Mention {
                href: "https://remote.example/users/bob".into(),
                name: Some("@bob@remote".into()),
            }]
        );
        let serialized = note.to_json();
        assert_eq!(serialized["tag"][0]["name"], "@bob@remote");
        assert_eq!(Note::from_json(&serialized).expect("round trip"), note);
    }

    #[test]
    fn attachment_explicit_null_focal_point_is_dropped() {
        let raw = json!({
            "id": "https://a.example/notes/media-2",
            "type": "Note",
            "attachment": [{
                "type": "Image",
                "url": "https://a.example/media/2.png",
                "focalPoint": null
            }]
        });
        let note = Note::from_json(&raw).expect("parse note");
        assert_eq!(note.attachments[0].focal_point, None);
        let serialized = note.to_json();
        assert!(serialized["attachment"][0].get("focalPoint").is_none());
        assert_eq!(Note::from_json(&serialized).expect("round trip"), note);
    }

    #[test]
    fn mention_displays_its_href() {
        let mention = Mention {
            href: "https://remote.example/users/bob".into(),
            name: Some("@bob@remote".into()),
        };
        assert_eq!(mention.to_string(), "https://remote.example/users/bob");
    }

    #[test]
    fn note_canonical_fields_win_over_extra() {
        let raw = json!({
            "id": "https://a.example/notes/canonical-1",
            "type": "Note",
            "content": "<p>safe</p>"
        });
        let mut note = Note::from_json(&raw).expect("parse note");
        note.extra
            .insert("id".to_owned(), json!("https://evil.example/note"));
        note.extra.insert("type".to_owned(), json!("Evil"));
        note.extra
            .insert("@context".to_owned(), json!("https://evil.example/context"));
        let serialized = note.to_json();
        assert_eq!(serialized["id"], "https://a.example/notes/canonical-1");
        assert_eq!(serialized["type"], "Note");
        assert!(serialized["@context"].is_array());
    }
}
