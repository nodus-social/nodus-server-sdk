//! `first_page` and `replies` must read a `CollectionPage` embedded in a collection's `first`.
//!
//! Mastodon's `Note.replies` carries its first page inline, sometimes without an `id`, and a
//! collection page carrying `first` as a URL still has to be fetched. The mock HTTPS server
//! records every request, so a test can check both the page returned and that no page already
//! present in the response was fetched again.

use std::net::SocketAddr;

use nodus_activitypub_client::ActivityPub;

mod common;

use common::{MockServer, Reply};

const MASTODON_NOTE_JSON: &str = include_str!("fixtures/mastodon_note.json");
const MASTODON_REPLIES_JSON: &str = include_str!("fixtures/mastodon_replies_collection.json");

/// A client that reaches `addresses` and accepts the mock certificate.
fn mock_client(addresses: &[(&str, SocketAddr)]) -> ActivityPub {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .tls_danger_accept_invalid_certs(true);
    for (domain, addr) in addresses {
        builder = builder.resolve(domain, *addr);
    }
    ActivityPub::from_client(builder.build().expect("test client"))
}

fn reply_ids(page: &nodus_activitypub_client::core::CollectionPage) -> Vec<&str> {
    page.items
        .iter()
        .map(|item| item["id"].as_str().expect("reply id"))
        .collect()
}

#[tokio::test]
async fn first_page_reads_mastodon_inline_replies_without_refetching() {
    let server = MockServer::start(vec![(
        "/users/alice/statuses/1/replies",
        Reply::Json(MASTODON_REPLIES_JSON),
    )])
    .await;
    let client = mock_client(&[("mastodon.example", server.addr)]);

    let page = client
        .first_page("https://mastodon.example/users/alice/statuses/1/replies")
        .await
        .expect("inline first page");

    assert_eq!(
        reply_ids(&page),
        [
            "https://mastodon.example/users/bob/statuses/2",
            "https://mastodon.example/users/carol/statuses/3",
        ]
    );
    assert_eq!(
        page.next.as_deref(),
        Some("https://mastodon.example/users/alice/statuses/1/replies?page=true")
    );
    let requests = server.take();
    assert_eq!(
        requests.len(),
        1,
        "the collection was already the first page"
    );
    assert_eq!(requests[0].target, "/users/alice/statuses/1/replies");
}

#[tokio::test]
async fn replies_reads_the_inline_first_page_that_a_mastodon_note_embeds() {
    let server = MockServer::start(vec![
        ("/users/alice/statuses/1", Reply::Json(MASTODON_NOTE_JSON)),
        (
            "/users/alice/statuses/1/replies",
            Reply::Json(MASTODON_REPLIES_JSON),
        ),
    ])
    .await;
    let client = mock_client(&[("mastodon.example", server.addr)]);

    let note = client
        .note("https://mastodon.example/users/alice/statuses/1")
        .await
        .expect("Mastodon note");
    let page = client.replies(&note).await.expect("inline replies page");

    assert_eq!(reply_ids(&page).len(), 2);
    assert_eq!(
        page.next.as_deref(),
        Some("https://mastodon.example/users/alice/statuses/1/replies?page=true")
    );
    let requests = server.take();
    assert_eq!(
        requests
            .iter()
            .map(|request| request.target.as_str())
            .collect::<Vec<_>>(),
        ["/users/alice/statuses/1", "/users/alice/statuses/1/replies",]
    );
}

#[tokio::test]
async fn first_page_does_not_fetch_an_inline_first_page_that_has_an_id() {
    const COLLECTION_JSON: &str = r#"{
        "id": "https://mastodon.example/users/alice/outbox",
        "type": "Collection",
        "first": {
            "id": "https://mastodon.example/users/alice/outbox?page=true",
            "type": "CollectionPage",
            "items": [{"id": "https://mastodon.example/users/alice/statuses/1"}],
            "next": "https://mastodon.example/users/alice/outbox?page=2"
        }
    }"#;
    let server =
        MockServer::start(vec![("/users/alice/outbox", Reply::Json(COLLECTION_JSON))]).await;
    let client = mock_client(&[("mastodon.example", server.addr)]);

    let page = client
        .first_page("https://mastodon.example/users/alice/outbox")
        .await
        .expect("inline first page with id");

    assert_eq!(
        reply_ids(&page),
        ["https://mastodon.example/users/alice/statuses/1"]
    );
    assert_eq!(
        page.next.as_deref(),
        Some("https://mastodon.example/users/alice/outbox?page=2")
    );
    let requests = server.take();
    assert_eq!(
        requests.len(),
        1,
        "the inline page's id must not be fetched"
    );
    assert_eq!(requests[0].target, "/users/alice/outbox");
}

#[tokio::test]
async fn first_page_follows_a_linked_first_page() {
    const COLLECTION_JSON: &str = r#"{
        "id": "https://mastodon.example/users/alice/outbox",
        "type": "Collection",
        "first": "https://mastodon.example/users/alice/outbox?page=true"
    }"#;
    const PAGE_JSON: &str = r#"{
        "id": "https://mastodon.example/users/alice/outbox?page=true",
        "type": "CollectionPage",
        "items": [{"id": "https://mastodon.example/users/alice/statuses/1"}]
    }"#;
    let server = MockServer::start(vec![
        ("/users/alice/outbox", Reply::Json(COLLECTION_JSON)),
        ("/users/alice/outbox?page=true", Reply::Json(PAGE_JSON)),
    ])
    .await;
    let client = mock_client(&[("mastodon.example", server.addr)]);

    let page = client
        .first_page("https://mastodon.example/users/alice/outbox")
        .await
        .expect("linked first page");

    assert_eq!(
        reply_ids(&page),
        ["https://mastodon.example/users/alice/statuses/1"]
    );
    let requests = server.take();
    assert_eq!(
        requests
            .iter()
            .map(|request| request.target.as_str())
            .collect::<Vec<_>>(),
        ["/users/alice/outbox", "/users/alice/outbox?page=true",]
    );
}
