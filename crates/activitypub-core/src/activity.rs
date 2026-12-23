//! Activities an instance sends to an inbox and receives from one.
//!
//! This is the protocol vocabulary, not a delivery mechanism. A server builds an
//! `Activity`, signs the request with `nodus-federation`, and posts it to a peer's
//! inbox; the peer parses the same document with [`Activity::from_json`].

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::Error;
use crate::actor::{audience, object_id, string};
use crate::context::activity_context;

/// The activity verbs this crate can represent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActivityKind {
    /// A new object was published.
    Create,
    /// Follow an actor.
    Follow,
    /// Accept a follow or another activity.
    Accept,
    /// Reject a follow or another activity.
    Reject,
    /// Undo a previous activity.
    Undo,
    /// Delete an object.
    Delete,
    /// Replace an object.
    Update,
    /// Share another object.
    Announce,
    /// Like an object.
    Like,
    /// React to an object with a custom emoji, as Misskey, Sharkey, Pleroma and
    /// Akkoma federate it instead of `Like`.
    EmojiReact,
    /// Block an actor.
    Block,
    /// Report an actor or object.
    Flag,
    /// Move an account to a new actor id.
    Move,
    /// Add an object to a collection.
    Add,
    /// Remove an object from a collection.
    Remove,
}

impl ActivityKind {
    /// The ActivityStreams `type`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "Create",
            Self::Follow => "Follow",
            Self::Accept => "Accept",
            Self::Reject => "Reject",
            Self::Undo => "Undo",
            Self::Delete => "Delete",
            Self::Update => "Update",
            Self::Announce => "Announce",
            Self::Like => "Like",
            Self::EmojiReact => "EmojiReact",
            Self::Block => "Block",
            Self::Flag => "Flag",
            Self::Move => "Move",
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    /// Parses a verb, returning `None` for an activity this crate does not model.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "Create" => Self::Create,
            "Follow" => Self::Follow,
            "Accept" => Self::Accept,
            "Reject" => Self::Reject,
            "Undo" => Self::Undo,
            "Delete" => Self::Delete,
            "Update" => Self::Update,
            "Announce" => Self::Announce,
            "Like" => Self::Like,
            "EmojiReact" => Self::EmojiReact,
            "Block" => Self::Block,
            "Flag" => Self::Flag,
            "Move" => Self::Move,
            "Add" => Self::Add,
            "Remove" => Self::Remove,
            _ => return None,
        })
    }
}

/// What an activity acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivityObject {
    /// A bare id, as sent by Follow, Like, Announce and Delete.
    Id(String),
    /// An embedded object, as sent by Create and Update, or a list of ids and
    /// objects, as a `Flag` report sends to name every reported actor, status and
    /// the evidence for them.
    Value(Value),
    /// An embedded activity, as sent by Undo and Accept.
    Activity(Box<Activity>),
}

impl ActivityObject {
    /// The JSON form: a string for an id, an object for an embedded document, or
    /// whatever document [`Self::Value`] holds, including an array.
    #[must_use]
    pub fn to_json(&self) -> Value {
        match self {
            Self::Id(id) => json!(id),
            Self::Value(value) => value.clone(),
            Self::Activity(activity) => activity.to_json(),
        }
    }

    /// Parses an activity object from JSON: a string URI, an embedded activity, an
    /// embedded object (such as a Note or Tombstone), or an array of ids and objects
    /// (such as the `Flag` a Mastodon, Pleroma, Akkoma or Misskey report carries).
    ///
    /// An array is kept as sent, so the report round-trips unchanged.
    ///
    /// # Errors
    /// [`Error::Object`] when the value is not a string, object or array.
    pub fn from_json(value: &Value) -> Result<Self, Error> {
        match value {
            Value::String(id) => Ok(Self::Id(id.clone())),
            Value::Array(_) => Ok(Self::Value(value.clone())),
            Value::Object(_) => {
                if value
                    .get("type")
                    .and_then(Value::as_str)
                    .and_then(ActivityKind::parse)
                    .is_some()
                    && value.get("actor").is_some()
                {
                    if let Ok(activity) = Activity::from_json(value) {
                        return Ok(Self::Activity(Box::new(activity)));
                    }
                }
                Ok(Self::Value(value.clone()))
            }
            _ => Err(Error::Object(
                "activity object is not an id, object or array".into(),
            )),
        }
    }
}

impl From<String> for ActivityObject {
    fn from(value: String) -> Self {
        Self::Id(value)
    }
}

impl From<&str> for ActivityObject {
    fn from(value: &str) -> Self {
        Self::Id(value.to_owned())
    }
}

impl From<Value> for ActivityObject {
    fn from(value: Value) -> Self {
        Self::Value(value)
    }
}

impl From<Activity> for ActivityObject {
    fn from(value: Activity) -> Self {
        Self::Activity(Box::new(value))
    }
}

impl From<Box<Activity>> for ActivityObject {
    fn from(value: Box<Activity>) -> Self {
        Self::Activity(value)
    }
}

impl Serialize for ActivityObject {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.to_json().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ActivityObject {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Self::from_json(&value).map_err(serde::de::Error::custom)
    }
}

/// One ActivityPub activity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activity {
    /// Activity id. Most activities have one; a bare Follow from some servers does not.
    pub id: Option<String>,
    /// The verb.
    pub kind: ActivityKind,
    /// Actor performing the activity.
    pub actor: String,
    /// Object or embedded activity.
    pub object: ActivityObject,
    /// Primary audience.
    pub to: Vec<String>,
    /// Secondary audience.
    pub cc: Vec<String>,
    /// Properties this crate does not model, preserved for a lossless round trip.
    pub extra: Map<String, Value>,
}

const ACTIVITY_KEYS: &[&str] = &["@context", "id", "type", "actor", "object", "to", "cc"];

impl Activity {
    /// Builds an activity without an id; [`Self::with_id`] adds one.
    #[must_use]
    pub fn new(
        kind: ActivityKind,
        actor: impl Into<String>,
        object: impl Into<ActivityObject>,
    ) -> Self {
        Self {
            id: None,
            kind,
            actor: actor.into(),
            object: object.into(),
            to: Vec::new(),
            cc: Vec::new(),
            extra: Map::new(),
        }
    }

    /// Adds the activity id an outbox entry needs.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Sets `to` and `cc`.
    #[must_use]
    pub fn addressed_to(mut self, to: Vec<String>, cc: Vec<String>) -> Self {
        self.to = to;
        self.cc = cc;
        self
    }

    /// A `Create` for a local note.
    #[must_use]
    pub fn create(actor: impl Into<String>, note: &crate::note::Note) -> Self {
        Self::new(ActivityKind::Create, actor, note.to_json())
            .addressed_to(note.to.clone(), note.cc.clone())
            .with_id(format!("{}/activity", note.id.trim_end_matches('/')))
    }

    /// Builds an `Accept` whose object is the original `Follow`.
    #[must_use]
    pub fn accept(actor: impl Into<String>, follow: &Self) -> Self {
        Self::new(
            ActivityKind::Accept,
            actor,
            ActivityObject::Activity(Box::new(follow.clone())),
        )
    }

    /// The actor that performed the activity.
    #[must_use]
    pub fn actor(&self) -> &str {
        &self.actor
    }

    /// Parses an inbox/outbox document.
    ///
    /// # Errors
    /// [`Error::Object`] when the type is missing or unknown, or the actor/object is
    /// absent. An unknown verb is rejected rather than silently dropped: a server that
    /// accepts it cannot later decide it was not allowed.
    pub fn from_json(value: &Value) -> Result<Self, Error> {
        let raw = string(value.get("type"))
            .ok_or_else(|| Error::Object("activity has no type".into()))?;
        let kind = ActivityKind::parse(&raw)
            .ok_or_else(|| Error::Object(format!("unsupported activity type: {raw}")))?;
        let actor = object_id(value.get("actor"))
            .ok_or_else(|| Error::Object("activity has no actor".into()))?;
        let object_value = value
            .get("object")
            .ok_or_else(|| Error::Object("activity has no object".into()))?;
        let object = ActivityObject::from_json(object_value)?;
        Ok(Self {
            id: string(value.get("id")),
            kind,
            actor,
            object,
            to: audience(value.get("to")),
            cc: audience(value.get("cc")),
            extra: crate::extra_fields(value, ACTIVITY_KEYS),
        })
    }

    /// The outbox document. `@context` is included because an outbox page is consumed
    /// outside the context of the page that contains it.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.extend(
            self.extra
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        map.insert("@context".to_owned(), activity_context());
        map.insert("type".to_owned(), json!(self.kind.as_str()));
        map.insert("actor".to_owned(), json!(self.actor));
        map.insert("object".to_owned(), self.object.to_json());
        if let Some(id) = &self.id {
            map.insert("id".to_owned(), json!(id));
        }
        if !self.to.is_empty() {
            map.insert("to".to_owned(), json!(self.to));
        }
        if !self.cc.is_empty() {
            map.insert("cc".to_owned(), json!(self.cc));
        }
        Value::Object(map)
    }
}

impl Serialize for Activity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.to_json().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Activity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Self::from_json(&value).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::PUBLIC;

    #[test]
    fn follow_serializes_with_its_type_tag() {
        let value = Activity::new(
            ActivityKind::Follow,
            "https://a.example/users/a",
            "https://b.example/users/b",
        )
        .to_json();
        assert_eq!(value["type"], "Follow");
        assert_eq!(value["actor"], "https://a.example/users/a");
        assert_eq!(value["object"], "https://b.example/users/b");
        assert!(value["@context"].is_array());
    }

    #[test]
    fn activity_canonical_fields_win_over_extra() {
        let raw = json!({
            "id": "https://a.example/activities/1",
            "type": "Create",
            "actor": "https://a.example/users/a",
            "object": "https://a.example/notes/1"
        });
        let mut activity = Activity::from_json(&raw).expect("parse activity");
        activity
            .extra
            .insert("id".to_owned(), json!("https://evil.example/activities/1"));
        activity.extra.insert("type".to_owned(), json!("Delete"));
        activity
            .extra
            .insert("actor".to_owned(), json!("https://evil.example/users/a"));
        activity
            .extra
            .insert("@context".to_owned(), json!("https://evil.example/context"));
        let serialized = activity.to_json();
        assert_eq!(serialized["id"], "https://a.example/activities/1");
        assert_eq!(serialized["type"], "Create");
        assert_eq!(serialized["actor"], "https://a.example/users/a");
        assert!(serialized["@context"].is_array());
    }

    #[test]
    fn a_create_round_trips_through_json() {
        let note = crate::note::Note {
            id: "https://a.example/statuses/1".into(),
            kind: "Note".into(),
            url: "https://a.example/@a/1".into(),
            content: "<p>hello</p>".into(),
            published: "2026-01-01T00:00:00Z".into(),
            sensitive: false,
            summary: String::new(),
            attachments: Vec::new(),
            emojis: Vec::new(),
            in_reply_to: None,
            replies: None,
            replies_count: 0,
            attributed_to: Some("https://a.example/users/a".into()),
            to: vec![PUBLIC.into()],
            cc: Vec::new(),
            mentions: Vec::new(),
            extra: Map::new(),
        };
        let activity = Activity::create("https://a.example/users/a", &note);
        let parsed = Activity::from_json(&activity.to_json()).expect("round trip");
        assert_eq!(parsed.kind, ActivityKind::Create);
        assert_eq!(parsed.actor, "https://a.example/users/a");
        assert_eq!(parsed.to, vec![PUBLIC]);
    }

    #[test]
    fn an_unknown_verb_is_rejected() {
        let value = json!({
            "type": "Question",
            "actor": "https://a.example/users/a",
            "object": "https://b.example/statuses/1"
        });
        assert!(Activity::from_json(&value).is_err());
    }

    #[test]
    fn an_embedded_follow_inside_accept_is_parsed() {
        let value = json!({
            "type": "Accept",
            "actor": "https://b.example/users/b",
            "object": {
                "type": "Follow",
                "actor": "https://a.example/users/a",
                "object": "https://b.example/users/b"
            }
        });
        let parsed = Activity::from_json(&value).expect("accept");
        assert!(matches!(parsed.object, ActivityObject::Activity(_)));
    }

    #[test]
    fn every_kind_round_trips_its_name() {
        for kind in [
            ActivityKind::Create,
            ActivityKind::Follow,
            ActivityKind::Accept,
            ActivityKind::Reject,
            ActivityKind::Undo,
            ActivityKind::Delete,
            ActivityKind::Update,
            ActivityKind::Announce,
            ActivityKind::Like,
            ActivityKind::EmojiReact,
            ActivityKind::Block,
            ActivityKind::Flag,
            ActivityKind::Move,
            ActivityKind::Add,
            ActivityKind::Remove,
        ] {
            assert_eq!(ActivityKind::parse(kind.as_str()), Some(kind));
        }
    }

    #[test]
    fn emoji_react_uses_its_wire_spelling() {
        assert_eq!(ActivityKind::EmojiReact.as_str(), "EmojiReact");
        assert_eq!(
            ActivityKind::parse("EmojiReact"),
            Some(ActivityKind::EmojiReact)
        );
        assert_eq!(
            serde_json::to_value(ActivityKind::EmojiReact).expect("serialize kind"),
            json!("EmojiReact")
        );
    }

    #[test]
    fn flag_with_array_object_round_trips() {
        let object = json!([
            "https://remote.example/users/troll",
            "https://remote.example/users/troll/statuses/42",
            "https://remote.example/users/troll/statuses/43"
        ]);
        let raw = json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": "https://mastodon.social/users/alice#reports/1",
            "type": "Flag",
            "actor": "https://mastodon.social/users/alice",
            "content": "Harassment",
            "object": object,
            "to": ["https://remote.example/users/admin"]
        });
        let activity = Activity::from_json(&raw).expect("flag report");
        assert_eq!(activity.kind, ActivityKind::Flag);
        assert_eq!(activity.object, ActivityObject::Value(object.clone()));
        assert_eq!(activity.to, vec!["https://remote.example/users/admin"]);
        assert_eq!(activity.extra.get("content"), Some(&json!("Harassment")));

        let serialized = activity.to_json();
        assert_eq!(serialized["object"], object);
        assert_eq!(
            serialized["to"],
            json!(["https://remote.example/users/admin"])
        );
        assert_eq!(serialized["content"], "Harassment");
        assert_eq!(
            Activity::from_json(&serialized).expect("round trip"),
            activity
        );
    }

    #[test]
    fn an_array_object_of_ids_and_objects_is_kept_as_sent() {
        let object = json!([
            "https://remote.example/users/troll",
            { "type": "Note", "id": "https://remote.example/notes/1" }
        ]);
        let parsed = ActivityObject::from_json(&object).expect("array object");
        assert_eq!(parsed, ActivityObject::Value(object.clone()));
        assert_eq!(parsed.to_json(), object);
    }

    #[test]
    fn a_non_text_object_value_is_still_rejected() {
        for value in [json!(7), json!(null), json!(true)] {
            assert!(
                ActivityObject::from_json(&value).is_err(),
                "{value} is not an id, object or array"
            );
        }
    }

    #[test]
    fn emoji_react_parses_and_round_trips() {
        let raw = json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": "https://misskey.example/users/bob#reactions/1",
            "type": "EmojiReact",
            "actor": "https://misskey.example/users/bob",
            "object": "https://a.example/notes/1",
            "content": "🎉",
            "_misskey_reaction": "🎉",
            "to": ["https://a.example/users/a"]
        });
        let activity = Activity::from_json(&raw).expect("emoji react");
        assert_eq!(activity.kind, ActivityKind::EmojiReact);
        assert_eq!(
            activity.object,
            ActivityObject::Id("https://a.example/notes/1".into())
        );
        assert_eq!(activity.extra.get("content"), Some(&json!("🎉")));
        assert_eq!(activity.extra.get("_misskey_reaction"), Some(&json!("🎉")));

        let serialized = activity.to_json();
        assert_eq!(serialized["type"], "EmojiReact");
        assert_eq!(serialized["content"], "🎉");
        assert_eq!(
            Activity::from_json(&serialized).expect("round trip"),
            activity
        );
    }

    #[test]
    fn undo_of_emoji_react_round_trips_as_an_embedded_activity() {
        let raw = json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": "https://misskey.example/users/bob#reactions/1/undo",
            "type": "Undo",
            "actor": "https://misskey.example/users/bob",
            "object": {
                "id": "https://misskey.example/users/bob#reactions/1",
                "type": "EmojiReact",
                "actor": "https://misskey.example/users/bob",
                "object": "https://a.example/notes/1",
                "content": "🎉"
            }
        });
        let activity = Activity::from_json(&raw).expect("undo emoji react");
        assert_eq!(activity.kind, ActivityKind::Undo);
        let ActivityObject::Activity(inner) = &activity.object else {
            panic!("undo of EmojiReact should embed the activity");
        };
        assert_eq!(inner.kind, ActivityKind::EmojiReact);
        assert_eq!(inner.extra.get("content"), Some(&json!("🎉")));

        assert_eq!(
            Activity::from_json(&activity.to_json()).expect("round trip"),
            activity
        );
    }

    #[test]
    fn delete_with_embedded_tombstone_parses_and_round_trips() {
        let tombstone = json!({
            "id": "https://mastodon.social/users/alice/statuses/123",
            "type": "Tombstone",
            "atomUri": "https://mastodon.social/users/alice/statuses/123"
        });
        let raw = json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": "https://mastodon.social/users/alice/statuses/123/activity",
            "type": "Delete",
            "actor": "https://mastodon.social/users/alice",
            "to": [PUBLIC],
            "object": tombstone
        });
        let activity = Activity::from_json(&raw).expect("parse delete");
        assert_eq!(activity.kind, ActivityKind::Delete);
        assert_eq!(activity.actor, "https://mastodon.social/users/alice");
        assert_eq!(
            activity.id.as_deref(),
            Some("https://mastodon.social/users/alice/statuses/123/activity")
        );
        assert_eq!(activity.to, vec![PUBLIC]);
        assert_eq!(activity.object, ActivityObject::Value(tombstone));

        let serialized: Value = serde_json::to_value(&activity).expect("serialize");
        let deserialized: Activity = serde_json::from_value(serialized).expect("deserialize");
        assert_eq!(deserialized, activity);
    }

    #[test]
    fn delete_with_bare_string_id_parses_and_round_trips() {
        let raw = json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "type": "Delete",
            "actor": "https://mastodon.social/users/alice",
            "object": "https://mastodon.social/users/alice/statuses/123"
        });
        let activity: Activity = serde_json::from_value(raw).expect("parse delete");
        assert_eq!(activity.kind, ActivityKind::Delete);
        assert_eq!(
            activity.object,
            ActivityObject::Id("https://mastodon.social/users/alice/statuses/123".into())
        );
        let serialized = serde_json::to_value(&activity).expect("serialize");
        let deserialized: Activity = serde_json::from_value(serialized).expect("deserialize");
        assert_eq!(deserialized, activity);
    }

    #[test]
    fn an_embedded_like_inside_undo_is_parsed() {
        let value = json!({
            "type": "Undo",
            "actor": "https://a.example/users/a",
            "object": {
                "type": "Like",
                "actor": "https://a.example/users/a",
                "object": "https://b.example/notes/1"
            }
        });
        let parsed = Activity::from_json(&value).expect("undo");
        assert!(matches!(parsed.object, ActivityObject::Activity(_)));
    }

    #[test]
    fn undo_of_like_announce_and_block_round_trip_as_activities() {
        for inner_type in ["Like", "Announce", "Block"] {
            let raw = json!({
                "@context": "https://www.w3.org/ns/activitystreams",
                "id": format!("https://a.example/activities/undo-{inner_type}"),
                "type": "Undo",
                "actor": "https://a.example/users/a",
                "object": {
                    "id": format!("https://a.example/activities/{inner_type}-1"),
                    "type": inner_type,
                    "actor": "https://a.example/users/a",
                    "object": "https://b.example/notes/1"
                }
            });
            let parsed = Activity::from_json(&raw).expect("parse undo");
            assert!(
                matches!(parsed.object, ActivityObject::Activity(_)),
                "{inner_type} should parse as ActivityObject::Activity"
            );
            let round_tripped = Activity::from_json(&parsed.to_json()).expect("round trip");
            assert_eq!(round_tripped, parsed);
        }

        let undo_with_object_actor = json!({
            "type": "Undo",
            "actor": { "id": "https://a.example/users/a", "type": "Person" },
            "object": {
                "type": "Announce",
                "actor": { "id": "https://a.example/users/a", "type": "Person" },
                "object": "https://b.example/notes/1"
            }
        });
        let parsed = Activity::from_json(&undo_with_object_actor).expect("undo with object actor");
        assert_eq!(parsed.actor, "https://a.example/users/a");
        assert!(matches!(parsed.object, ActivityObject::Activity(_)));
    }

    #[test]
    fn embedded_actor_and_audience_objects_use_canonical_ids_not_html_urls() {
        let raw = json!({
            "id": "https://a.example/activities/1",
            "type": "Create",
            "actor": {
                "id": "https://a.example/users/alice",
                "type": "Person",
                "url": "https://a.example/@alice"
            },
            "object": "https://a.example/notes/1",
            "to": [
                {
                    "id": PUBLIC,
                    "url": "https://a.example/public"
                },
                {
                    "type": "Link",
                    "href": "https://a.example/users/bob",
                    "url": "https://a.example/@bob"
                }
            ],
            "cc": {
                "id": "https://a.example/users/alice/followers",
                "type": "OrderedCollection",
                "url": "https://a.example/@alice/followers"
            }
        });
        let activity = Activity::from_json(&raw).expect("parse activity");
        assert_eq!(activity.actor, "https://a.example/users/alice");
        assert_eq!(
            activity.to,
            vec![PUBLIC.to_owned(), "https://a.example/users/bob".to_owned()]
        );
        assert_eq!(
            activity.cc,
            vec!["https://a.example/users/alice/followers".to_owned()]
        );

        let accept = json!({
            "type": "Accept",
            "actor": {
                "id": "https://b.example/users/b",
                "url": "https://b.example/@b"
            },
            "object": {
                "type": "Follow",
                "actor": {
                    "id": "https://a.example/users/alice",
                    "url": "https://a.example/@alice"
                },
                "object": {
                    "id": "https://b.example/users/b",
                    "url": "https://b.example/@b"
                }
            }
        });
        let parsed = Activity::from_json(&accept).expect("parse accept");
        assert_eq!(parsed.actor, "https://b.example/users/b");
        let ActivityObject::Activity(follow) = parsed.object else {
            panic!("embedded Follow must parse as an activity");
        };
        assert_eq!(follow.actor, "https://a.example/users/alice");
    }

    #[test]
    fn activity_from_json_accepts_object_and_link_actor_and_audience() {
        let with_object_actor = json!({
            "type": "Like",
            "actor": { "id": "https://a.example/users/a", "type": "Person" },
            "object": "https://b.example/notes/1",
            "to": [
                { "type": "Link", "href": PUBLIC },
                { "id": "https://b.example/users/b" }
            ],
            "cc": { "type": "Link", "href": "https://a.example/users/a/followers" }
        });
        let parsed = Activity::from_json(&with_object_actor).expect("actor object");
        assert_eq!(parsed.actor, "https://a.example/users/a");
        assert_eq!(
            parsed.to,
            vec![PUBLIC.to_owned(), "https://b.example/users/b".to_owned()]
        );
        assert_eq!(
            parsed.cc,
            vec!["https://a.example/users/a/followers".to_owned()]
        );

        let with_link_actor = json!({
            "type": "Follow",
            "actor": { "type": "Link", "href": "https://a.example/users/a" },
            "object": "https://b.example/users/b"
        });
        let parsed_link = Activity::from_json(&with_link_actor).expect("actor link");
        assert_eq!(parsed_link.actor, "https://a.example/users/a");
    }
}
