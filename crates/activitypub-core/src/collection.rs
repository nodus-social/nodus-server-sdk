//! Ordered and unordered ActivityPub collections.
//!
//! The reader and the server share these types: an instance builds the same
//! `Collection` and `CollectionPage` documents a peer parses, so a round trip through
//! JSON cannot drift into two subtly different shapes.

use serde_json::{Value, json};

use crate::Error;
use crate::actor::{items, object_id, string, total_items};
use crate::context::activity_context;

/// A collection's header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collection {
    /// Canonical collection id.
    pub id: String,
    /// Number of members when the origin publishes it.
    pub total_items: u64,
    /// First page URL.
    pub first: Option<String>,
}

impl Collection {
    /// Parse a collection header.
    ///
    /// # Errors
    /// [`Error::Object`] when there is no id.
    pub fn from_json(value: &Value) -> Result<Self, Error> {
        let id =
            string(value.get("id")).ok_or_else(|| Error::Object("collection has no id".into()))?;
        Ok(Self {
            id,
            total_items: total_items(Some(value)),
            first: object_id(value.get("first")),
        })
    }

    /// An `OrderedCollection` document. Mastodon and Misskey both accept this shape
    /// for followers, following and outbox.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut value = json!({
            "@context": activity_context(),
            "id": self.id,
            "type": "OrderedCollection",
            "totalItems": self.total_items,
        });
        if let Some(first) = &self.first {
            value
                .as_object_mut()
                .expect("collection is an object")
                .insert("first".to_owned(), json!(first));
        }
        value
    }
}

/// One page of a collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionPage {
    /// Raw members. Callers know whether they are actors, notes or URLs.
    pub items: Vec<Value>,
    /// Next page URL, when the origin publishes one.
    pub next: Option<String>,
    /// Total across the whole collection, when present.
    pub total_items: u64,
}

impl CollectionPage {
    /// Parse a collection page, or a collection that carries items inline.
    ///
    /// `items` and `orderedItems` may be an array or a single object, the latter being a
    /// valid JSON-LD way to publish one member.
    ///
    /// # Errors
    /// [`Error::Object`] when neither `orderedItems` nor `items` is an array or object.
    pub fn from_json(value: &Value) -> Result<Self, Error> {
        let raw = value.get("orderedItems").or_else(|| value.get("items"));
        if !matches!(raw, Some(Value::Array(_) | Value::Object(_))) {
            return Err(Error::Object("collection page has no items".into()));
        }
        Ok(Self {
            items: items(raw).to_vec(),
            next: object_id(value.get("next")),
            total_items: total_items(Some(value)),
        })
    }

    /// The page document an instance serves when a client follows `first`.
    ///
    /// `id` is the page's own URL and `part_of` the collection header, which is what
    /// tells a consumer that this page is not the whole collection.
    #[must_use]
    pub fn to_json(&self, id: &str, part_of: &str) -> Value {
        let mut value = json!({
            "@context": activity_context(),
            "id": id,
            "type": "OrderedCollectionPage",
            "partOf": part_of,
            "totalItems": self.total_items,
            "orderedItems": self.items,
        });
        if let Some(next) = &self.next {
            value
                .as_object_mut()
                .expect("collection page is an object")
                .insert("next".to_owned(), json!(next));
        }
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_page_references_use_canonical_ids() {
        let collection = Collection::from_json(&json!({
            "id": "https://a.example/users/alice/outbox",
            "type": "OrderedCollection",
            "first": {
                "id": "https://a.example/users/alice/outbox?page=1",
                "url": "https://a.example/@alice/outbox?page=1"
            }
        }))
        .expect("parse collection");
        assert_eq!(
            collection.first.as_deref(),
            Some("https://a.example/users/alice/outbox?page=1")
        );

        let page = CollectionPage::from_json(&json!({
            "id": "https://a.example/users/alice/outbox?page=1",
            "type": "OrderedCollectionPage",
            "orderedItems": [],
            "next": {
                "id": "https://a.example/users/alice/outbox?page=2",
                "url": "https://a.example/@alice/outbox?page=2"
            }
        }))
        .expect("parse page");
        assert_eq!(
            page.next.as_deref(),
            Some("https://a.example/users/alice/outbox?page=2")
        );
    }

    #[test]
    fn collection_page_accepts_array_and_single_object_members() {
        let member = json!({"id": "https://example.test/notes/1", "type": "Note"});
        for key in ["items", "orderedItems"] {
            let mut single = json!({"next": "https://example.test/page?2"});
            single[key] = member.clone();
            let page = CollectionPage::from_json(&single).expect("single object member must parse");
            assert_eq!(page.items, vec![member.clone()]);
            assert_eq!(page.next.as_deref(), Some("https://example.test/page?2"));

            let mut many = json!({"totalItems": 2});
            many[key] = json!([member.clone(), member.clone()]);
            let page = CollectionPage::from_json(&many).expect("array members must parse");
            assert_eq!(page.items.len(), 2);
            assert_eq!(page.total_items, 2);
        }
    }

    #[test]
    fn collection_page_requires_an_array_or_object_member_list() {
        let empty = json!({"items": [], "orderedItems": []});
        assert_eq!(
            CollectionPage::from_json(&empty)
                .expect("empty array must parse")
                .items,
            Vec::<Value>::new()
        );

        for value in [
            json!({}),
            json!({"items": null}),
            json!({"orderedItems": "https://example.test/notes/1"}),
        ] {
            let error = CollectionPage::from_json(&value).expect_err("non-members must fail");
            assert!(
                matches!(&error, Error::Object(message) if message.contains("no items")),
                "expected a missing-items error, got: {error:?}"
            );
        }
    }
}
