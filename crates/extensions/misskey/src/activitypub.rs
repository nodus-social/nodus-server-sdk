//! Misskey's ActivityPub dialect.
//!
//! Misskey federation is ActivityPub, but notes carry properties the standard
//! model does not define. The core crate preserves them in [`Note::extra`]; this
//! module gives those fields names and keeps them out of the protocol core.
//! Renotes are standard `Announce` activities and reactions are `Like` or
//! `EmojiReact` activities, so they are read from an activity, not a note field.

use nodus_activitypub_core::{Activity, ActivityKind, Note};
use serde_json::{Map, Value};

use crate::reaction::Reaction;

/// Misskey-specific properties on an ActivityPub note.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MisskeyExtensions {
    /// `_misskey_content`: plain-text source alongside the HTML `content`.
    pub content: Option<String>,
    /// Poll fields of a `Question` object (`oneOf`/`anyOf`, `endTime`, `closed`).
    pub question: Option<Value>,
    /// Quote target from `_misskey_quote` or Pleroma/Akkoma's `quoteUrl`.
    pub quote: Option<String>,
}

/// Fields that belong to an ActivityStreams `Question` poll object.
const QUESTION_KEYS: &[&str] = &["oneOf", "anyOf", "endTime", "closed", "votersCount"];

impl MisskeyExtensions {
    /// Reads the Misskey fields preserved on a parsed note.
    #[must_use]
    pub fn from_note(note: &Note) -> Self {
        Self {
            content: note
                .extra
                .get("_misskey_content")
                .and_then(Value::as_str)
                .map(str::to_owned),
            question: question_fields(&note.extra),
            quote: note
                .extra
                .get("_misskey_quote")
                .and_then(Value::as_str)
                .or_else(|| note.extra.get("quoteUrl").and_then(Value::as_str))
                .map(str::to_owned),
        }
    }

    /// The validated reaction carried by a `Like` or `EmojiReact` activity.
    ///
    /// Misskey writes `_misskey_reaction`; Pleroma, Akkoma and Sharkey also put
    /// the value in `content`. A plain Mastodon `Like` carries neither and is a
    /// favourite, not a reaction. Values [`Reaction`] rejects are ignored.
    #[must_use]
    pub fn reaction(activity: &Activity) -> Option<Reaction> {
        if !matches!(activity.kind, ActivityKind::Like | ActivityKind::EmojiReact) {
            return None;
        }
        let raw = activity
            .extra
            .get("_misskey_reaction")
            .or_else(|| activity.extra.get("content"))
            .and_then(Value::as_str)?;
        Reaction::parse(raw).ok()
    }

    /// Writes the fields back onto an outbound note document.
    ///
    /// A poll turns the document into an ActivityStreams `Question`; the quote
    /// is written under both Misskey's `_misskey_quote` and `quoteUrl` so older
    /// peers that only read one of the two names both see it.
    pub fn apply(&self, note: &mut Value) {
        let Some(map) = note.as_object_mut() else {
            return;
        };
        if let Some(content) = &self.content {
            map.insert(
                "_misskey_content".to_owned(),
                Value::String(content.clone()),
            );
        }
        if let Some(question) = self.question.as_ref().and_then(Value::as_object) {
            map.insert("type".to_owned(), Value::String("Question".to_owned()));
            for key in QUESTION_KEYS {
                if let Some(value) = question.get(*key) {
                    map.insert((*key).to_owned(), value.clone());
                }
            }
        }
        if let Some(quote) = &self.quote {
            let quote = Value::String(quote.clone());
            map.insert("_misskey_quote".to_owned(), quote.clone());
            map.insert("quoteUrl".to_owned(), quote);
        }
    }
}

fn question_fields(extra: &Map<String, Value>) -> Option<Value> {
    let has_choices = ["oneOf", "anyOf"]
        .iter()
        .any(|key| extra.get(*key).is_some_and(Value::is_array));
    if !has_choices {
        return None;
    }
    let mut fields = Map::new();
    for key in QUESTION_KEYS {
        if let Some(value) = extra.get(*key).filter(|value| !value.is_null()) {
            fields.insert((*key).to_owned(), value.clone());
        }
    }
    Some(Value::Object(fields))
}

#[cfg(test)]
mod tests;
